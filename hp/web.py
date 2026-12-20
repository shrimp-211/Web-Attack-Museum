"""Local web console (bound to 127.0.0.1; access through an SSH tunnel)."""
from __future__ import annotations

import base64
import hashlib
import heapq
import json
import logging
import re
import secrets
import shutil
import sqlite3
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .console_events import PREVIEW, event_page
from .console_reports import REPORT_NAME, list_reports, open_report, verify_report
from .guard_log import note
from .guards import BoundedHTTPServer as ThreadingHTTPServer, busy
from .reader import ReadBudgetExceeded
from .util import canonical, ct_equal, now, sha256_hex

log = logging.getLogger("hp.web")


# Bundle only the installed console assets once. No request path is used for
# file access. The script hash covers exactly the text inside the script tag.
_CONSOLE = Path(__file__).with_name("console")
LOGIN_HTML = (_CONSOLE / "login.html").read_text(encoding="utf-8")
_SCRIPT = (_CONSOLE / "app.js").read_text(encoding="utf-8")
_SCRIPT_HASH = base64.b64encode(hashlib.sha256(_SCRIPT.encode()).digest()).decode("ascii")
APP_HTML = ((_CONSOLE / "index.html").read_text(encoding="utf-8")
            .replace("__STYLE__", (_CONSOLE / "app.css").read_text(encoding="utf-8"))
            .replace("__SCRIPT__", _SCRIPT))
_APP_BYTES = APP_HTML.encode()


def verify_chain(paths, max_files: int = 2, max_lines: int = 20000) -> dict:
    files = heapq.nlargest(max_files, Path(paths.events).glob("events-*.jsonl"))
    lines = deque()
    remaining = 8*1024*1024
    truncated = False
    valid = True
    # Read only the latest complete rows. Never read a whole daily journal.
    for f in files:
        if not remaining or len(lines) >= max_lines:
            truncated = True
            break
        try:
            with f.open("rb") as fh:
                start = max(0, fh.seek(0, 2)-remaining)
                fh.seek(start)
                chunk = fh.read(remaining)
            remaining -= len(chunk)
            if start:
                truncated = True
                chunk = chunk.partition(b"\n")[2]
            for raw in reversed(chunk.splitlines()):
                if len(lines) >= max_lines:
                    truncated = True
                    break
                if raw.strip():
                    lines.appendleft(raw)
        except OSError:
            valid = False
    if not lines:
        valid = False
    count = 0
    last_hash = ""
    expected_prev = None
    errors = []
    for line in lines:
        try:
            obj = json.loads(line)
            evt = obj["event"]
            body = {k: v for k, v in evt.items() if k != "evidence_hash"}
            digest = hashlib.sha256((obj["prev_hash"] + canonical(body).decode()).encode()).hexdigest()
            if expected_prev is not None and obj["prev_hash"] != expected_prev:
                valid = False
                errors.append("chain_break")
            if digest != obj["hash"] or digest != evt.get("evidence_hash"):
                valid = False
                errors.append("hash_mismatch")
            expected_prev = obj["hash"]
            last_hash = obj["hash"]
            count += 1
        except Exception as exc:
            valid = False
            errors.append(str(exc)[:80])
    return {"valid": valid, "checked": count, "last_hash": last_hash,
            "files": [f.name for f in reversed(files)], "errors": errors[:5], "truncated": truncated}


def _backend_kind(name: str, image: str) -> str:
    """Display labels for both manager service keys and standalone containers."""
    key = name.lower().removeprefix("hp-dyn-").removeprefix("hp-")
    from .labpolicy import lab_image
    if key.startswith("lab-") or lab_image(image):
        return "lab"
    repository = image.rsplit("/", 1)[-1].split(":", 1)[0].split("@", 1)[0]
    if key == "lumen" or repository == "hp-lumen":
        return "lumen"
    return ""


def _backend_snapshot(manager) -> dict:
    # stats() normally includes status() under the same manager lock. Do not
    # serialize definitions or pass through newly added, potentially private fields.
    stats = manager.stats()
    rows = stats["services"] if "services" in stats else manager.status()
    services = []
    for row in rows:
        item = {key: row.get(key) for key in (
            "service", "image", "running", "pinned", "endpoint", "last_used", "container_port",
            "enabled", "connections", "ports", "ttl", "retry_in")}
        item["kind"] = _backend_kind(item["service"], item["image"] or "")
        services.append(item)
    return {
        "enabled": manager.enabled,
        "services": services,
        "running": sum(bool(s["running"]) for s in services),
        "pinned": sum(bool(s["pinned"]) for s in services),
        **{key: stats.get(key, 0) for key in ("starts_total", "stops_total", "errors_total")},
    }


class WebConsole:
    def __init__(self, core):
        self.core = core
        self.host = core.settings["web"].get("host", "127.0.0.1")
        self.port = int(core.settings["web"].get("port", 8787))
        self.token = core.settings.web_token
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def start(self):
        handler = make_handler(self.core, self.token)
        try:
            self.httpd = ThreadingHTTPServer((self.host, self.port), handler,
                on_busy=lambda: note(self.core, "console_busy", "tcp", self.port))
            self.httpd.daemon_threads = True
            self.thread = threading.Thread(target=self.httpd.serve_forever, name="hp-web", daemon=True)
            self.thread.start()
            log.info("web console on http://%s:%d", self.host, self.port)
        except (OSError, RuntimeError) as exc:
            log.warning("web console failed: %s", exc)
            if self.httpd:
                self.httpd.server_close()
            self.httpd = None

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None


def make_handler(core, token):
    reader = core.reader
    sessions: dict[str, float] = {}
    failures = {}
    auth_lock = threading.Lock()
    heavy_job = threading.Lock()
    cookie_lifetime = 8 * 3600
    secure = "; Secure" if getattr(core, "settings", {}).get("web", {}).get("secure_cookie") else ""

    class RequestError(ValueError):
        def __init__(self, status):
            self.status = status

    overview_lock = threading.Lock()
    overview_expires = 0.0
    overview_data = None

    def dashboard():
        nonlocal overview_expires, overview_data
        # Coalesce simultaneous polls without holding the lock during socket I/O.
        if not overview_lock.acquire(timeout=2):
            raise RequestError(503)
        try:
            if overview_data is None or time.monotonic() >= overview_expires:
                host = core.personas[0].hostname if core.personas else "honeypot"
                overview_data = dict(reader.overview(), host=host, persona_count=len(core.personas))
                overview_expires = time.monotonic() + 5
            return overview_data
        finally:
            overview_lock.release()

    class Handler(BaseHTTPRequestHandler):
        server_version = "hp-console/1.0"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        # ---- plumbing ----------------------------------------------------
        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None, *, app=False):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            scripts = f"'sha256-{_SCRIPT_HASH}'" if app else "'none'"
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
                             "connect-src 'self'; form-action 'self'; style-src 'unsafe-inline'; "
                             f"script-src {scripts}; script-src-attr 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj):
            self._send(code, json.dumps(obj, ensure_ascii=False, default=str).encode(), "application/json")

        def _session(self):
            with auth_lock:
                t = time.monotonic()
                for part in self.headers.get("Cookie", "").split(";"):
                    name, _, key = part.strip().partition("=")
                    if name == "hp_session" and sessions.get(key, 0) > t:
                        return key
            return None

        def _verify(self, supplied):
            if not token:
                return False
            with auth_lock:
                t = time.monotonic()
                peer = self.client_address[0]
                if peer not in failures:
                    if len(failures) >= 256:
                        failures.pop(next(iter(failures)))
                    failures[peer] = deque(maxlen=30)
                recent = failures[peer]
                while recent and recent[0] <= t-60:
                    recent.popleft()
                if len(recent) >= recent.maxlen:
                    raise RequestError(429)
                if supplied and ct_equal(supplied, token):
                    return True
                recent.append(t)
                return False

        def _login(self, supplied):
            if not self._verify(supplied):
                note(core, "console_auth", "tcp", self.server.server_port)
                self._send(401, LOGIN_HTML.replace("__ERROR__", '<div class="err">Token 无效</div>').encode(),
                           "text/html; charset=utf-8")
                return
            sid = secrets.token_urlsafe(32)
            with auth_lock:
                if len(sessions) >= 128:
                    sessions.pop(next(iter(sessions)))
                sessions[sid] = time.monotonic() + cookie_lifetime
            self._send(302, b"", "text/html", {"Location": "/", "Set-Cookie":
                       f"hp_session={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={cookie_lifetime}{secure}"})

        def _body(self, size):
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise RequestError(400)
            return raw.decode("utf-8")

        def _dispatch(self, post):
            self.close_connection = True
            if len(self.path) > 8192:
                raise RequestError(414)
            u = urlparse(self.path)
            if u.scheme or u.netloc or len(self.headers.get_all("Host", [])) != 1:
                raise RequestError(400)
            for header in ("Authorization", "X-Token", "Origin", "Sec-Fetch-Site", "Content-Type"):
                if len(self.headers.get_all(header, [])) > 1:
                    raise RequestError(400)
            q = parse_qs(u.query, max_num_fields=64)
            lengths = self.headers.get_all("Content-Length", [])
            if ("Transfer-Encoding" in self.headers or len(lengths)>1 or
                    lengths and not re.fullmatch(r"[0-9]{1,10}", lengths[0])):
                raise RequestError(400)
            n = int(lengths[0]) if lengths else 0
            if n > (4096 if u.path == "/login" else 1_000_000):
                raise RequestError(413)
            if post:
                origin = self.headers.get("Origin")
                host = self.headers["Host"]
                if (self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none")
                        or origin is not None and origin not in ("http://"+host, "https://"+host)):
                    raise RequestError(403)
                if u.path == "/login":
                    fields = parse_qs(self._body(n), max_num_fields=8)
                    return self._login(fields.get("token", [""])[0])
            elif n:
                raise RequestError(400)
            elif u.path == "/" and q.get("token"):
                if not getattr(core, "settings", {}).get("web", {}).get("allow_query_login", False):
                    raise RequestError(403)
                return self._login(q["token"][0])

            sid = self._session()
            auth = self.headers.get("Authorization", "")
            hdr = self.headers.get("X-Token") or (auth[7:] if auth.startswith("Bearer ") else "")
            authed = sid or (hdr and self._verify(hdr.strip()))
            if not post and u.path == "/":
                page = _APP_BYTES if authed else LOGIN_HTML.replace("__ERROR__", "").encode()
                return self._send(200, page, "text/html; charset=utf-8", app=bool(authed))
            if not authed:
                note(core, "console_auth", "tcp", self.server.server_port)
                return self._json(401, {"ok": False, "error": "unauthorized"})
            if "limit" in q and not 1 <= int(q["limit"][0]) <= 3000:
                raise RequestError(400)
            if not post:
                if u.path in ("/api/integrity", "/api/graph", "/api/diff", "/api/minecraft"):
                    return self._exclusive(self._api_get, u.path, q)
                return self._api_get(u.path, q)
            if (n or sid) and self.headers.get_content_type() != "application/json":
                raise RequestError(415)
            body = json.loads(self._body(n)) if n else {}
            if not isinstance(body, dict):
                raise RequestError(400)
            if u.path == "/api/logout":
                with auth_lock:
                    sessions.pop(sid, None)
                return self._send(200, b'{"ok":true}', "application/json", {"Set-Cookie":
                                  f"hp_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"})
            if u.path in ("/api/report", "/api/analyze", "/api/ai"):
                if busy(core):
                    raise RequestError(503)
                return self._exclusive(self._api_post, u.path, body, q)
            self._api_post(u.path, body, q)

        def _exclusive(self, action, *args):
            if not heavy_job.acquire(blocking=False):
                raise RequestError(503)
            try:
                return action(*args)
            finally:
                heavy_job.release()

        def do_GET(self):
            try:
                self._dispatch(self.command == "POST")
            except RequestError as exc:
                reason = {403: "console_forbidden", 429: "console_rate", 503: "console_busy"}
                note(core, reason.get(exc.status, "console_invalid"), "tcp", self.server.server_port)
                self._json(exc.status, {"ok": False, "error": "request rejected"})
            except (ValueError, RecursionError, OverflowError):
                note(core, "console_invalid", "tcp", self.server.server_port)
                self._json(400, {"ok": False, "error": "invalid request"})
            except ReadBudgetExceeded:
                note(core, "console_busy", "tcp", self.server.server_port)
                self._json(413, {"ok": False, "error": "结果过大，请缩小查询范围"})
            except sqlite3.DatabaseError:
                self._json(503, {"ok": False, "error": "query unavailable"})
            except (ConnectionError, TimeoutError):
                return
            except Exception:
                log.exception("console request failed")
                self._json(500, {"ok": False, "error": "request failed"})

        do_POST = do_GET

        # ---- API ---------------------------------------------------------
        def _api_get(self, path: str, q: dict):
            if path == "/api/guards":
                guards = getattr(getattr(core, "bus", None), "guards", None)
                if guards is None:
                    return self._json(503, {"error": "guard log unavailable"})
                self._json(200, guards.snapshot())
            elif path == "/api/overview":
                self._json(200, dashboard())
            elif path == "/api/series":
                hours = int(q.get("hours", ["24"])[0])
                self._json(200, {"series": reader.series(max(1, min(hours, 24 * 7)))})
            elif path == "/api/sessions":
                limit = min(int(q.get("limit", ["200"])[0]), 1000)
                ip = q.get("ip", [""])[0]
                if ip:
                    rows = reader.q("SELECT * FROM sessions WHERE source_ip=? ORDER BY started DESC LIMIT ?",
                                    (ip, limit))
                else:
                    rows = reader.q("SELECT * FROM sessions ORDER BY started DESC LIMIT ?", (limit,))
                self._json(200, {"sessions": rows})
            elif path == "/api/session":
                sid = q.get("id", [""])[0]
                s = reader.one("SELECT * FROM sessions WHERE session_id=?", (sid,))
                after = q.get("after", ["0"])[0]
                if not after.isascii() or not after.isdigit() or len(after) > 18:
                    self._json(400, {"error": "invalid cursor"})
                    return
                ev = reader.q(PREVIEW + " WHERE session_id=? AND rowid>? ORDER BY rowid LIMIT 251",
                              (sid, int(after)))
                self._json(200, {"session": s, "events": ev[:250],
                                 "next": str(ev[249]["cursor"]) if len(ev)>250 else None})
            elif path == "/api/minecraft":
                from .mc_activity import activity
                try:
                    payload = activity(reader, q)
                except ValueError:
                    self._json(400, {"error": "invalid filter"})
                except sqlite3.Error:
                    self._json(503, {"error": "query unavailable"})
                else:
                    self._json(200, payload)
            elif path == "/api/events":
                self._json(200, event_page(reader, q))
            elif path == "/api/credentials":
                limit = min(int(q.get("limit", ["200"])[0]), 2000)
                rows = reader.q(
                    "SELECT credential_id,capture_ts,source_ip,username,service_id,credential_type,"
                    "password_hmac,synthetic,source_lure,session_id,campaign_id FROM credentials "
                    "ORDER BY synthetic ASC, capture_ts DESC LIMIT ?", (limit,))
                for r in rows:
                    r["password_fingerprint"] = (r.pop("password_hmac") or "")[:16]
                    r["masked"] = "********" if r["password_fingerprint"] else ""
                self._json(200, {"credentials": rows})
            elif path == "/api/decoys":
                self._json(200, {
                    "decoys": reader.q("SELECT * FROM decoys ORDER BY persona_id, path"),
                    "triggers": reader.q("SELECT * FROM decoy_triggers ORDER BY ts DESC LIMIT 300"),
                })
            elif path == "/api/findings":
                self._json(200, {"findings": reader.q("SELECT * FROM findings ORDER BY created DESC LIMIT 300")})
            elif path == "/api/campaigns":
                rows = reader.q(
                    """SELECT campaign_id, source_ip, COUNT(*) sessions,
                              COUNT(DISTINCT dest_port) ports, COUNT(DISTINCT service_id) services,
                              MIN(started) first_ts, MAX(COALESCE(ended, started)) last_ts
                       FROM sessions GROUP BY campaign_id, source_ip
                       ORDER BY last_ts DESC LIMIT 100""")
                self._json(200, {"campaigns": rows})
            elif path == "/api/reports":
                self._json(200, {"reports": list_reports(core.paths)})
            elif path == "/api/download":
                name = q.get("name", [""])[0]
                if not REPORT_NAME.fullmatch(name):
                    raise RequestError(400)
                try:
                    source, size = open_report(core.paths, name)
                except OSError:
                    return self._json(404, {"ok": False})
                with source:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Length", str(size))
                    self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    shutil.copyfileobj(source, self.wfile, length=65536)
            elif path == "/api/graph":
                from .graph import campaign_graph
                cid = q.get("campaign", [""])[0]
                if not cid:
                    row = reader.one(
                        "SELECT campaign_id, COUNT(*) n FROM sessions WHERE campaign_id IS NOT NULL "
                        "GROUP BY campaign_id ORDER BY n DESC LIMIT 1")
                    cid = row["campaign_id"] if row else ""
                self._json(200, campaign_graph(reader, cid) if cid else
                           {"campaign_id": "", "nodes": [], "edges": [], "summary": {}})
            elif path == "/api/diff":
                from .graph import behavior_diff
                cid = q.get("campaign", [""])[0]
                if not cid:
                    row = reader.one(
                        "SELECT campaign_id, COUNT(*) n FROM sessions WHERE campaign_id IS NOT NULL "
                        "GROUP BY campaign_id ORDER BY n DESC LIMIT 1")
                    cid = row["campaign_id"] if row else ""
                self._json(200, behavior_diff(reader, cid) if cid else {"error": "no campaign"})
            elif path == "/api/process":
                from .graph import process_tree
                sid = q.get("session", [""])[0]
                self._json(200, process_tree(reader, sid) if sid else {"error": "session required"})
            elif path == "/api/personas":
                out = []
                for p in core.personas:
                    out.append({
                        "id": p.id, "name": p.name, "env_type": p.env_type,
                        "hostname": p.hostname, "domain": p.domain, "network": p.network,
                        "os": f"{p.os_name} {p.os_version}", "shell_mode": p.shell_mode,
                        "users": [{"name": u["name"], "uid": u["uid"],
                                   "groups": u.get("groups", []), "home": u["home"],
                                   "desc": u.get("desc", "")} for u in p.users],
                        "hosts": p.hosts, "services": p.services, "dns": p.dns,
                        "topology": p.topology,
                        "decoys": len(p.decoys),
                        "files": len([e for e in p.fs.entries.values() if e["type"] == "file"]),
                    })
                self._json(200, {"personas": out})
            elif path == "/api/simulators":
                from .sdk import catalog
                self._json(200, {"simulators": catalog(reader)})
            elif path == "/api/ai":
                cid = q.get("campaign", [""])[0]
                row = reader.one(
                    "SELECT * FROM ai_reports WHERE campaign_id=? ORDER BY created DESC LIMIT 1",
                    (cid,)) if cid else None
                if row:
                    try:
                        row["content"] = json.loads(row["content"])
                    except Exception:
                        row["content"] = {}
                self._json(200, {"report": row})
            elif path == "/api/cross-instance":
                from .graph import cross_instance_candidates
                self._json(200, {"instance_id": core.settings.get("instance_id", ""),
                                 "candidates": cross_instance_candidates(reader)})
            elif path == "/api/llm":
                limit = min(int(q.get("limit", ["100"])[0]), 1000)
                rows = reader.q("SELECT * FROM llm_unknown ORDER BY ts DESC LIMIT ?", (limit,))
                stats = core.llm_unknown.stats() if core.llm_unknown else {}
                self._json(200, {"records": rows, "stats": stats})
            elif path == "/api/llm/config":
                from . import llm_client, ai as ai_mod
                cfg = llm_client.describe()
                cfg["stats"] = core.llm_unknown.stats() if core.llm_unknown else {}
                cfg["ai_model"] = ai_mod.MODEL
                cfg["env_file"] = str(core.paths.config / "ai.env")
                cfg["allow_server_first"] = bool(
                    core.llm_unknown.allow_server_first) if core.llm_unknown else False
                self._json(200, cfg)
            elif path == "/api/integrity":
                chain = verify_chain(core.paths)
                name = q.get("name", [""])[0]
                rep = verify_report(core.paths, name) if name else None
                self._json(200, {"event_chain": chain, "report": rep,
                                 "instance_id": core.settings.get("instance_id", "")})
            elif path == "/api/auth/policy":
                cfg = core.settings.get("auth", {}) or {}
                try:
                    prob = float(cfg.get("success_probability", 0.35))
                except (TypeError, ValueError):
                    prob = 0.35
                self._json(200, {"ok": True, "success_probability": prob,
                                 "honeytoken_always_succeeds": bool(
                                     cfg.get("honeytoken_always_succeeds", True)),
                                 "single_password_per_ip_service": bool(
                                     cfg.get("single_password_per_ip_service", True)),
                                 "per_service": cfg.get("per_service") or {}})
            elif path == "/api/ports":
                query = q.get("q", [""])[0]
                limit = q.get("limit", ["120"])[0]
                try:
                    limit = int(limit)
                except Exception:
                    limit = 120
                cat = core.port_catalog
                results = cat.search(query, limit)
                rows = reader.q(
                    "SELECT dest_port, service_id, COUNT(*) n, "
                    "COUNT(DISTINCT source_ip) ips FROM sessions "
                    "WHERE started > ? GROUP BY dest_port, service_id "
                    "ORDER BY n DESC LIMIT 200",
                    (now() - 86400,))
                agg = {}
                for r in rows:
                    p = int(r["dest_port"])
                    a = agg.setdefault(p, {"port": p, "hits": 0, "ips": 0,
                                           "observed_service": "", "_best": 0})
                    a["hits"] += r["n"]
                    a["ips"] = max(a["ips"], r["ips"])
                    if r["n"] > a["_best"]:
                        a["_best"] = r["n"]
                        a["observed_service"] = r["service_id"]
                mgr = getattr(core, "dynbackends", None)
                dyn_status = {}
                try:
                    dyn_status = {x.get("service"): x for x in (mgr.status() if mgr else [])}
                except Exception:
                    dyn_status = {}
                hot = []
                for p, a in sorted(agg.items(), key=lambda kv: -kv[1]["hits"])[:20]:
                    info = cat.lookup(p)
                    backend = "simulated"
                    pinned = False
                    if p in (49, 1433, 1521) or 65530 <= p <= 65533:
                        backend = "dedicated-real"
                    else:
                        for cand in (a.get("observed_service", ""), info["service"]):
                            resolved = (mgr.resolve(p, cand) if mgr else cand)
                            if mgr and not mgr.enabled_for(resolved, p):
                                continue
                            st = dyn_status.get(resolved)
                            if st:
                                backend = ("dynamic-real:" + resolved +
                                           ("" if st.get("running") else " (stopped)"))
                                pinned = bool(st.get("pinned"))
                                break
                    hot.append({**{k: v for k, v in a.items() if k != "_best"},
                                "service": info["service"],
                                "software": info["software"],
                                "backend": backend, "pinned": pinned})
                self._json(200, {"summary": cat.summary(), "results": results,
                                 "hot": hot})
            elif path == "/api/software":
                qq = q.get("q", [""])[0]
                category = q.get("category", [""])[0]
                verified = q.get("verified", ["0"])[0] in ("1", "true", "yes")
                try:
                    limit = int(q.get("limit", ["200"])[0])
                except Exception:
                    limit = 200
                sc = core.software_catalog
                self._json(200, {"summary": sc.summary(),
                                 "results": sc.search(qq, limit, category, verified)})
            elif path == "/api/undeployed":
                try:
                    limit = max(1, min(int(q.get("limit", ["500"])[0]), 3000))
                except Exception:
                    limit = 500
                cat = core.port_catalog
                sc = core.software_catalog
                mgr = getattr(core, "dynbackends", None)
                port_map = dict(getattr(mgr, "port_map", {}) or {})
                defs = dict(getattr(mgr, "defs", {}) or {})
                dedicated = {49, 1433, 1521}
                items, covered, with_candidates = [], 0, 0
                assigned = 0
                for port in sorted(cat.by_port):
                    info = cat.lookup(port)
                    if not info["assigned"]:
                        continue
                    assigned += 1
                    if port in dedicated or 65530 <= port <= 65533:
                        covered += 1
                        continue
                    resolved = (mgr.resolve(port, info["service"]) if mgr else info["service"])
                    if resolved in defs:
                        covered += 1
                        continue
                    cands = sc.for_port(port)
                    if cands:
                        with_candidates += 1
                    items.append({
                        "port": port,
                        "service": info["service"],
                        "software": info["software"],
                        "note": info["note"],
                        "candidates": [{
                            "name": c.get("name"), "image": c.get("image", ""),
                            "image_exists": bool(c.get("image_exists")),
                            "memory": c.get("memory", ""),
                            "auth_capture": c.get("auth_capture", ""),
                            "notes": (c.get("notes") or "")[:240],
                        } for c in cands[:5]],
                    })
                self._json(200, {
                    "summary": {"assigned_ports": assigned, "covered_ports": covered,
                                "undeployed_ports": len(items),
                                "with_candidate_projects": with_candidates,
                                "note": "covered = dedicated real ports or a configured dynamic backend definition/port_map"},
                    "items": items[:limit],
                })
            elif path == "/api/routing":
                try:
                    routes = core.router.list()
                except Exception:
                    routes = []
                detections = reader.q(
                    "SELECT * FROM protocol_detections ORDER BY ts DESC LIMIT 100")
                self._json(200, {"routes": routes, "detections": detections,
                                 "ttl": core.settings.get("dynamic_route_ttl", 300)})
            elif path == "/api/monitor":
                import urllib.request as _ur
                def _prom(path):
                    with _ur.urlopen("http://127.0.0.1:9090" + path, timeout=6) as r:
                        return json.loads(r.read())
                targets, alerts, err = [], [], ""
                try:
                    t = _prom("/api/v1/targets?state=active")
                    for x in t.get("data", {}).get("activeTargets", []):
                        targets.append({"job": x.get("labels", {}).get("job"),
                                        "url": x.get("scrapeUrl"),
                                        "health": x.get("health"),
                                        "error": (x.get("lastError") or "")[:160]})
                    a = _prom("/api/v1/alerts")
                    alerts = [{"name": y.get("labels", {}).get("alertname"),
                               "state": y.get("state"),
                               "severity": y.get("labels", {}).get("severity"),
                               "summary": (y.get("annotations") or {}).get("summary", "")}
                              for y in a.get("data", {}).get("alerts", [])]
                except Exception as exc:
                    err = str(exc)[:200]
                host = core.settings.get("public_ip", "")
                self._json(200, {"targets": targets, "alerts": alerts, "error": err,
                                 "grafana_url": f"http://{host}:65533/d/hp-overview/honeypot-and-host-overview",
                                 "prometheus_url": "http://127.0.0.1:9090"})
            elif path == "/api/backends/policy":
                self._backend_policy()
            elif path == "/api/backends":
                mgr = getattr(core, "dynbackends", None)
                if mgr is None:
                    self._json(503, {"ok": False, "error": "backend manager unavailable"})
                    return
                try:
                    snapshot = _backend_snapshot(mgr)
                except Exception:
                    log.exception("backend snapshot failed")
                    self._json(503, {"ok": False, "error": "backend status unavailable"})
                    return
                self._json(200, snapshot)
            elif path == "/api/audit":
                try:
                    actions = reader.q("SELECT ts, action FROM audit ORDER BY id DESC LIMIT 20")
                except Exception:
                    log.exception("audit lookup failed")
                    self._json(503, {"ok": False, "error": "audit unavailable"})
                    return
                self._json(200, {"actions": actions})
            elif path == "/api/real":
                import subprocess
                rows = []
                try:
                    out = subprocess.run(
                        ["docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}"],
                        capture_output=True, text=True, timeout=6, check=True)
                    for line in out.stdout.splitlines():
                        parts = line.split("|")
                        if len(parts) >= 3:
                            rows.append({"name": parts[0], "image": parts[1],
                                         "kind": _backend_kind(parts[0], parts[1]),
                                         "status": parts[2],
                                         "ports": parts[3] if len(parts) > 3 else ""})
                except (OSError, subprocess.SubprocessError, UnicodeError):
                    self._json(503, {"ok": False, "error": "Docker unavailable", "containers": []})
                    return
                self._json(200, {"containers": rows,
                                 "host": core.settings.get("public_ip", "")})
            elif path == "/api/status":
                counts = core.sessions.counts()
                self._json(200, {
                    "uptime_seconds": int(now() - core.started_at),
                    "active_sessions": counts["active"],
                    "rejected_sessions": counts["rejected"],
                    "total_sessions": counts["total"],
                    "bus_queue": core.bus.q.qsize(),
                    "bus_queue_bytes": core.bus.q.bytes_used,
                    "guard_pending": core.bus.guards.snapshot()["pending"],
                    "bus_queue_capacity": core.bus.q.maxsize,
                    "bus_bytes_capacity": core.bus.q.capacity,
                    "udp_throttled": getattr(getattr(core.dispatcher, "_udp", None), "throttled", 0),
                    "admission_paused": core.bus.pressured,
                    "disk_low": core.bus.disk_low(),
                    "writer_failures": core.bus.failures,
                    "events_written": core.bus.written,
                    "events_dropped": core.bus.dropped,
                    "analyzer_last_run": core.analyzer.last_run if core.analyzer else None,
                    "findings_created": core.analyzer.findings_created if core.analyzer else 0,
                    "tcp_proxy_port": core.settings["tcp_proxy_port"],
                    "udp_proxy_port": core.settings["udp_proxy_port"],
                    "admin_ssh_port": core.settings["admin_ssh_port"],
                    "ssh_direct_ports": core.settings["ssh_direct_ports"],
                    "personas": [p.id for p in core.personas],
                    "instance_id": core.settings.get("instance_id", ""),
                    "synwatch": core.synwatch.stats() if core.synwatch else {},
                    "db": str(core.paths.db),
                })
            elif path == "/api/uploads":
                rows = reader.q("SELECT * FROM uploads ORDER BY created DESC LIMIT 300")
                for r in rows:
                    try:
                        meta = json.loads(r.get("meta") or "{}")
                    except Exception:
                        meta = {}
                    if not isinstance(meta, dict):
                        meta = {}
                    r["analysis"] = meta.get("analysis") or {}
                    r["meta"] = meta
                self._json(200, {"uploads": rows})
            else:
                self._json(404, {"ok": False, "error": "not found"})

        def _backend_policy(self, body=None, *, write=False):
            from .backend_profiles import PROFILES, TUNING
            mgr = getattr(core, "dynbackends", None)
            if mgr is None:
                self._json(503, {"error": "后端管理器不可用，请检查启动日志"})
                return
            settings = core.settings
            with settings.lock:
                previous = settings["dynamic_backends"]
                config = mgr.validate_policy(previous)
                if write:
                    if (self.headers.get_content_type() != "application/json"
                            or not isinstance(body, dict) or not isinstance(body.get("config"), dict)
                            or body["config"].keys() != config.keys()):
                        self._json(400, {"error": "配置字段不完整或包含不支持的字段"})
                        return
                    if body.get("revision") != sha256_hex(canonical(config)):
                        self._json(409, {"error": "配置已变化，请重新读取后再保存"})
                        return
                    try:
                        config = mgr.validate_policy(body["config"])
                    except ValueError as exc:
                        self._json(400, {"error": str(exc)})
                        return
                    settings.raw["dynamic_backends"] = {**previous, **config}
                    try:
                        settings.save()
                    except OSError:
                        settings.raw["dynamic_backends"] = previous
                        self._json(500, {"error": "无法写入配置，请检查目录权限和磁盘空间"})
                        return
                    core.bus.audit(f"web:{self.client_address[0]}", "backend_policy_update",
                                   "restart_required=" + str(config != mgr.policy))
            self._json(200, {
                "config": config, "revision": sha256_hex(canonical(config)),
                "enabled": mgr.enabled, "pending": config != mgr.policy, "fields": TUNING,
                "images": {key: definition["image"] for key, (_, definition) in PROFILES.items()},
            })

        def _api_post(self, path: str, body: dict, q: dict):
            if path == "/api/backends/policy":
                self._backend_policy(body, write=True)
            elif path == "/api/software/deploy":
                name = str(body.get("name", "")).strip()
                if not name:
                    self._json(400, {"ok": False, "error": "name required"})
                    return
                mgr = getattr(core, "dynbackends", None)
                if mgr is None:
                    self._json(400, {"ok": False, "error": "dynamic backends unavailable"})
                    return
                try:
                    res = mgr.deploy_catalog(name)
                except Exception as exc:
                    self._json(500, {"ok": False, "error": str(exc)[:300]})
                    return
                core.bus.audit(f"web:{self.client_address[0]}", "software_deploy",
                               f"name={name} ok={res.get('ok')} port={res.get('port')}")
                self._json(200 if res.get("ok") else 400, res)
            elif path == "/api/credential/reveal":
                cid = str(body.get("id", ""))
                row = reader.one("SELECT * FROM credentials WHERE credential_id=?", (cid,))
                if not row:
                    self._json(404, {"ok": False})
                    return
                payload = core.creds.reveal(cid, actor=f"web:{self.client_address[0]}")
                if not payload:
                    self._json(500, {"ok": False, "error": "cannot decrypt"})
                    return
                self._json(200, {"ok": True, "username": payload.get("username", ""),
                                 "password": payload.get("password", ""),
                                 "service": payload.get("service", "")})
            elif path == "/api/report":
                from .report import build_report
                campaign = body.get("campaign")
                if campaign is not None and not isinstance(campaign, str):
                    raise RequestError(400)
                campaign = (campaign or "").strip() or None
                f = build_report(core, campaign=campaign)
                self._json(200, {"ok": True, "name": f.name, "size": f.stat().st_size})
            elif path == "/api/analyze":
                if getattr(core, "analyzer", None) is None:
                    return self._json(503, {"ok": False, "error": "analyzer unavailable"})
                core.analyzer.run_once()
                self._json(200, {"ok": True})
            elif path == "/api/decoys/rotate":
                pid = str(body.get("persona_id", "")).strip()
                targets = [p for p in core.personas if not pid or p.id == pid]
                if not targets:
                    self._json(404, {"ok": False, "error": "persona not found"})
                    return
                rotated = []
                for p in targets:
                    for d in p.rotate_decoys():
                        core.creds.register_decoy(p, d)
                        rotated.append({"persona_id": p.id, "path": d.path,
                                        "lure_id": d.lure_id})
                core.bus.audit(f"web:{self.client_address[0]}", "decoy_rotate",
                               f"personas={[p.id for p in targets]} count={len(rotated)}")
                self._json(200, {"ok": True, "rotated": rotated, "count": len(rotated)})
            elif path == "/api/llm/models":
                from . import llm_client
                base = str(body.get("base_url", "")).strip()
                api_key = body.get("api_key")
                if api_key is not None:
                    api_key = str(api_key).strip()
                if base and not base.lower().startswith(("http://", "https://")):
                    self._json(400, {"ok": False, "error": "base_url must be http(s)"})
                    return
                try:
                    models = llm_client.list_models(base_url=base or None,
                                                    api_key=api_key if api_key else None)
                    self._json(200, {"ok": True, "models": models,
                                     "count": len(models)})
                except Exception as exc:
                    self._json(400, {"ok": False, "error": str(exc)[:300]})
            elif path == "/api/auth/policy":
                try:
                    prob = float(body.get("success_probability", 0.35))
                except (TypeError, ValueError):
                    self._json(400, {"ok": False, "error": "success_probability must be 0..1"})
                    return
                if not 0.0 <= prob <= 1.0:
                    self._json(400, {"ok": False, "error": "success_probability must be 0..1"})
                    return
                per = body.get("per_service") or {}
                if not isinstance(per, dict):
                    self._json(400, {"ok": False, "error": "per_service must be an object"})
                    return
                clean = {}
                for k, v in per.items():
                    try:
                        f = float(v)
                    except (TypeError, ValueError):
                        self._json(400, {"ok": False, "error": f"invalid probability for {k}"})
                        return
                    if not 0.0 <= f <= 1.0:
                        self._json(400, {"ok": False, "error": f"invalid probability for {k}"})
                        return
                    clean[str(k).strip()[:64]] = f
                cfg = core.settings.raw.setdefault("auth", {})
                cfg["success_probability"] = prob
                cfg["honeytoken_always_succeeds"] = bool(
                    body.get("honeytoken_always_succeeds", True))
                cfg["single_password_per_ip_service"] = bool(
                    body.get("single_password_per_ip_service", True))
                cfg["per_service"] = clean
                core.settings.save()
                core.bus.audit(f"web:{self.client_address[0]}", "auth_policy_update",
                               f"probability={prob} services={sorted(clean)}")
                self._json(200, {"ok": True, "success_probability": prob,
                                 "honeytoken_always_succeeds":
                                     cfg["honeytoken_always_succeeds"],
                                 "single_password_per_ip_service":
                                     cfg["single_password_per_ip_service"],
                                 "per_service": clean})
            elif path == "/api/llm/config":
                from . import llm_client, ai as ai_mod
                base = str(body.get("base_url", "")).strip()
                model = str(body.get("model", "")).strip()
                api_key = body.get("api_key")
                if api_key is not None:
                    api_key = str(api_key).strip()
                existing_key = llm_client.current_key()
                effective_key = api_key if api_key else existing_key
                json_mode = bool(body.get("json_mode", True))
                allow_server_first = bool(body.get("allow_server_first", False))
                auth_header = str(body.get("auth_header", "Authorization")).strip()
                if auth_header.lower() not in ("authorization", "api-key"):
                    auth_header = "Authorization"
                if not base or not base.lower().startswith(("http://", "https://")):
                    self._json(400, {"ok": False, "error": "base_url must be http(s)"})
                    return
                if not model:
                    self._json(400, {"ok": False, "error": "model required"})
                    return
                if "\n" in base or "\n" in model or ("\n" in (effective_key or "")):
                    self._json(400, {"ok": False, "error": "invalid newline"})
                    return
                env_path = core.paths.config / "ai.env"
                llm_client.save_env(env_path, base_url=base, api_key=effective_key,
                                    model=model, json_mode=json_mode,
                                    auth_header_name=auth_header)
                llm_client.apply_config(base_url=base, api_key=effective_key,
                                        model=model, json_mode=json_mode,
                                        auth_header=auth_header)
                if core.llm_unknown:
                    core.llm_unknown.model = model
                    core.llm_unknown.allow_server_first = allow_server_first
                ai_mod.set_model(model)
                core.settings.raw.setdefault("llm_unknown", {})["model"] = model
                core.settings.raw["llm_unknown"]["allow_server_first"] = allow_server_first
                core.settings.save()
                core.bus.audit(f"web:{self.client_address[0]}", "llm_config_update",
                               f"base={base} model={model} key_set={bool(effective_key)}")
                cfg = llm_client.describe()
                cfg["stats"] = core.llm_unknown.stats() if core.llm_unknown else {}
                cfg["ai_model"] = ai_mod.MODEL
                self._json(200, {"ok": True, **cfg})
            elif path == "/api/ai":
                from .ai import analyze as ai_analyze
                cid = str(body.get("campaign", "")).strip()
                if not cid:
                    self._json(400, {"ok": False, "error": "campaign required"})
                    return
                res = ai_analyze(core, cid, bool(body.get("force")))
                self._json(200, {"ok": True, **res})
            elif path == "/api/credential/destroy":
                cid = str(body.get("id", ""))
                row = reader.one("SELECT * FROM credentials WHERE credential_id=?", (cid,))
                if not row or row.get("synthetic"):
                    self._json(404, {"ok": False, "error": "not found or synthetic"})
                    return
                ref = row.get("encrypted_ref")
                if ref:
                    try:
                        Path(ref).unlink(missing_ok=True)
                    except Exception:
                        pass
                core.bus.delete_credential(cid)
                core.bus.audit(f"web:{self.client_address[0]}", "credential_destroy", cid)
                self._json(200, {"ok": True, "destroyed": cid})
            else:
                self._json(404, {"ok": False})

    return Handler
