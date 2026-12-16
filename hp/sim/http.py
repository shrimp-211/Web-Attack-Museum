"""HTTP/HTTPS simulator: branded fake apps, login capture, decoy files, webshell."""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import re
import secrets
import time
from urllib.parse import parse_qs, unquote, urlsplit

from ..guard_log import note
from .. import mc_activity
from ..event_context import METHODS
from ..guards import BODY_SLOTS as _BODY_SLOTS, busy, http_limit
from ..persona import VFS
from ..util import b64d, rand_id, sha256_hex, sanitize_filename
from . import apps, v3apps, v3site
from .base import Ctx

MAX_HEADER = 32 * 1024


def _page(title: str, body: str, footer: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#f4f6f8;color:#222;margin:0}}
.top{{background:#24292e;color:#fff;padding:14px 28px;font-size:20px}}
.box{{max-width:420px;margin:60px auto;background:#fff;border:1px solid #ddd;border-radius:6px;padding:28px;box-shadow:0 2px 8px rgba(0,0,0,.06)}}
h1{{font-size:22px;margin:0 0 18px}} label{{display:block;margin:12px 0 5px;font-size:13px;color:#555}}
input[type=text],input[type=password]{{width:100%;padding:9px;border:1px solid #ccc;border-radius:4px;box-sizing:border-box}}
button{{margin-top:18px;width:100%;padding:10px;background:#2f81f7;border:0;color:#fff;border-radius:4px;font-size:15px;cursor:pointer}}
.err{{color:#b00020;margin-top:10px}} .foot{{margin-top:16px;font-size:12px;color:#888}}
</style></head><body><div class="top">{title}</div>{body}<div class="foot" style="text-align:center">{footer}</div></body></html>"""


def _login_page(title, action, user_field="username", pass_field="password", extra="",
                error: bool = False) -> str:
    if error:
        extra = '<div class="err">Invalid username or password.</div>' + extra
    return _page(title, f"""<div class="box"><h1>Sign in to {title}</h1>
<form method="post" action="{action}">
<label>Username</label><input type="text" name="{user_field}" autocomplete="username">
<label>Password</label><input type="password" name="{pass_field}" autocomplete="current-password">
{extra}<button type="submit">Sign in</button></form>
<div class="foot">Unauthorized access is prohibited.</div></div>""")


def _dashboard(title: str, persona, extra_rows: str = "") -> str:
    users = ", ".join(u["name"] for u in persona.users)
    return _page(title, f"""<div class="box" style="max-width:760px">
<h1>{title} — Dashboard</h1>
<p>Signed in as <b>admin</b> @ {persona.hostname}</p>
<table style="width:100%;font-size:14px;border-collapse:collapse">
<tr><td style="padding:6px 0;color:#666">Host</td><td>{persona.hostname}.{persona.domain}</td></tr>
<tr><td style="padding:6px 0;color:#666">Version</td><td>{persona.os_name} {persona.os_version}</td></tr>
<tr><td style="padding:6px 0;color:#666">Users</td><td>{users}</td></tr>
{extra_rows}
</table>
<p style="margin-top:20px"><a href="/">Home</a></p></div>""")


def _json(ctx, obj, status=200, headers=None):
    return status, "application/json", json.dumps(obj, ensure_ascii=False).encode(), headers or {}


def _resp(status: int, ctype: str, body, headers: dict | None = None):
    return status, ctype, body if isinstance(body, bytes) else str(body).encode(), headers or {}


def _parse_cookies(header: str) -> dict:
    out = {}
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _parse_multipart(body: bytes, content_type: str):
    """Return (fields, files). files: list of (filename, data, fieldname)."""
    m = re.search(r"boundary=([^;]+)", content_type or "")
    if not m:
        return {}, []
    boundary = m.group(1).strip('"').encode()
    if not 1 <= len(boundary) <= 128 or body.count(b"--"+boundary) > 65:
        return {}, []
    fields, files = {}, []
    for part in body.split(b"--" + boundary):
        if b"\r\n\r\n" not in part:
            continue
        head, data = part.split(b"\r\n\r\n", 1)
        data = data.rstrip(b"\r\n--")
        hs = head.decode("utf-8", "replace")
        nm = re.search(r'name="([^"]*)"', hs)
        fn = re.search(r'filename="([^"]*)"', hs)
        name = nm.group(1) if nm else ""
        if fn:
            files.append((fn.group(1), data, name))
        elif name:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files


def request_target(target: str) -> tuple[str, str]:
    u = urlsplit(target)
    return unquote(u.path or "/"), u.query


def _body_text(body: bytes) -> str | None:
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _emit_raw_http(ctx: Ctx, app: str, req: dict):
    """Keep the complete request (raw target, headers and exact body bytes)."""
    return ctx.session.emit("PROBE", {
        "protocol": "http", "detail": "raw_request", "app": app,
        "method": req["method"], "raw_target": req.get("raw_target", req["target"]),
        "target": req["target"], "path": req["path"], "query": req["query"],
        "headers": req["headers"], "raw_headers": req.get("raw_headers", []),
        "host": req["host"], "body_bytes": len(req["body"]),
        "body_text": _body_text(req["body"]),
        "body_b64": base64.b64encode(req["body"]).decode("ascii"),
        "body_truncated": bool(req.get("body_truncated")),
    })


class RequestError(Exception):
    def __init__(self, code=400):
        self.code = code



def _release_body(ctx):
    if getattr(ctx, "body_slot", False):
        ctx.body_slot = False
        _BODY_SLOTS.release()


async def _read_request(ctx: Ctx):
    line = await ctx.readline(limit=MAX_HEADER)
    if not line:
        return None
    parts = line.split()
    if (len(parts) != 3 or parts[2] not in (b"HTTP/1.0", b"HTTP/1.1")
            or not re.fullmatch(rb"[a-zA-Z_-]{1,32}", parts[0])):
        raise RequestError()
    method = parts[0].decode().upper()
    target = parts[1].decode("utf-8", "replace")
    raw_target = parts[1].decode("latin-1")
    headers, raw_headers = {}, []
    total = len(line)
    while True:
        hl = await ctx.readline(limit=MAX_HEADER)
        if not ctx.line_complete:
            raise RequestError()
        total += len(hl)+2
        if total > MAX_HEADER or len(raw_headers) > 100:
            raise RequestError(431)
        if not hl:
            break
        raw_headers.append(hl.decode("latin-1"))
        k, sep, v = hl.partition(b":")
        if not sep or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", k):
            raise RequestError()
        key = k.decode().lower()
        value = v.decode("utf-8", "replace").strip()
        if key in ("content-length", "transfer-encoding", "host") and key in headers:
            raise RequestError()
        headers[key] = (headers[key]+", "+value) if key in headers else value
    length, enc = headers.get("content-length"), headers.get("transfer-encoding")
    if enc is not None and (enc.lower() != "chunked" or length is not None):
        raise RequestError()
    if length is not None and not re.fullmatch("[0-9]{1,10}", length):
        raise RequestError()
    size, limit = int(length or 0), http_limit(ctx.limits)
    if size > limit:
        raise RequestError(413)
    if size > 65536 or enc:
        if not _BODY_SLOTS.acquire(blocking=False):
            raise RequestError(503)
        ctx.body_slot = True
    if headers.get("expect", "").lower() == "100-continue":
        await ctx.send(b"HTTP/1.1 100 Continue\r\n\r\n")
    if enc:
        buf = bytearray()
        for _ in range(1024):
            token = (await ctx.readline(limit=256)).partition(b";")[0]
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", token):
                raise RequestError()
            n = int(token, 16)
            if n+len(buf) > limit:
                raise RequestError(413)
            if not n:
                if await ctx.read_exact(2) != b"\r\n":
                    raise RequestError()
                break
            chunk = await ctx.read_exact(n+2)
            if len(chunk) != n+2 or not chunk.endswith(b"\r\n"):
                raise RequestError()
            buf.extend(chunk[:-2])
        else:
            raise RequestError(413)
        body = bytes(buf)
    else:
        body = await ctx.read_exact(size, timeout=20)
        if len(body) != size:
            raise RequestError()
    try:
        reqpath, query = request_target(target)
        fields = parse_qs(query, keep_blank_values=True, max_num_fields=256)
    except ValueError:
        raise RequestError() from None
    return {
        "method": method, "target": reqpath+("?"+query if query else ""), "path": reqpath,
        "raw_target": raw_target, "query": fields, "headers": headers, "raw_headers": raw_headers,
        "body": body, "host": headers.get("host", ""), "body_truncated": False,
    }


def _extract_creds(req) -> list[tuple[str, str, str]]:
    """Return [(username, password, source)] from a request."""
    found = []
    auth = req["headers"].get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            raw = b64d(auth.split(None, 1)[1]).decode("utf-8", "replace")
            if ":" in raw:
                u, p = raw.split(":", 1)
                found.append((u, p, "basic"))
        except Exception:
            pass
    ctype = req["headers"].get("content-type", "")
    fields = {}
    if "application/json" in ctype:
        try:
            obj = json.loads(req["body"].decode("utf-8", "replace") or "{}")
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, str):
                        fields[k.lower()] = v
                    elif isinstance(v, dict):
                        for k2, v2 in v.items():
                            if isinstance(v2, str):
                                fields[k2.lower()] = v2
        except Exception:
            pass
    elif "multipart/form-data" in ctype:
        f, files = _parse_multipart(req["body"], ctype)
        fields = {k.lower(): v for k, v in f.items()}
    else:
        try:
            parsed = parse_qs(req["body"].decode("utf-8", "replace"), keep_blank_values=True, max_num_fields=512)
            fields = {k.lower(): v[0] for k, v in parsed.items()}
        except Exception:
            pass
    for k, v in req["query"].items():
        fields.setdefault(k.lower(), v[0] if v else "")
    unames = ("username", "user", "user_name", "uname", "login", "email", "account",
              "j_username", "luci_username", "pma_username", "log", "identifier",
              "name", "auth[username]", "user[login]", "os_username", "_user",
              "principal", "accesskey", "access_key", "userid")
    pnames = ("password", "pass", "passwd", "pwd", "pw", "pass_word", "j_password",
              "luci_password", "pma_password", "user_password", "secret",
              "auth[password]", "credential", "user[password]", "os_password",
              "_pass", "secretkey", "secret_key")
    user = next((fields[k] for k in unames if k in fields and fields[k]), "")
    pw = next((fields[k] for k in pnames if k in fields and fields[k]), "")
    if not user and not pw:
        for k, v in fields.items():
            if "user" in k and "name" not in k:
                user = user or v
            if "pass" in k or "pwd" in k:
                pw = pw or v
    if user or pw:
        found.append((user, pw, "form"))
    return found


async def _store_upload(ctx: Ctx, filename: str, data: bytes, extra: dict | None = None) -> dict:
    if busy(ctx.core):
        ctx.closed = True
        return {}
    filename = sanitize_filename(filename)
    sha = sha256_hex(data)
    uid = rand_id("upl_", 16)
    dest = ctx.core.paths.quarantine / f"{uid}.bin"
    try:
        dest.write_bytes(data)
        import os
        os.chmod(dest, 0o600)
    except Exception:
        pass
    ctx.session.upload(filename, data, sha, str(dest), extra or {})
    try:
        tmp = ctx.persona.fs if False else None
        sh = ctx.session.meta.setdefault("uploads", [])
        sh.append(filename)
        ctx.session.meta["uploads"] = sh[-20:]
    except Exception:
        pass
    return {"upload_id": uid, "sha256": sha, "filename": filename, "size": len(data)}


DECOY_MAP = {
    "/.env": "docroot:.env",
    "/.git/config": "docroot:.git/config",
    "/config.php.bak": "docroot:config.php.bak",
    "/backup.zip": "docroot:backup.zip",
    "/robots.txt": "docroot:robots.txt",
    "/passwords.txt": "home:passwords.txt",
    "/.aws/credentials": "home:.aws/credentials",
    "/.ssh/id_rsa": "home:.ssh/id_rsa",
    "/db.sql": "root:/var/backups/mysql/all_databases.sql",
    "/all_databases.sql": "root:/var/backups/mysql/all_databases.sql",
    "/database.env": "root:/opt/backup/database.env",
    "/vpn_config.ovpn": "home:Downloads/vpn_config.ovpn",
    "/.kube/config": "home:.kube/config",
    "/.vault-token": "home:.vault-token",
    "/.docker/config.json": "home:.docker/config.json",
}


def _resolve_decoy(ctx: Ctx, path: str) -> tuple[str, dict] | None:
    spec = DECOY_MAP.get(path)
    if not spec:
        return None
    kind, rel = spec.split(":", 1)
    if kind == "docroot":
        vpath = ctx.persona.docroot + "/" + rel
    elif kind == "home":
        admin = ctx.persona.users[0]
        home = admin["home"] if admin["home"].startswith("/") else f"{ctx.persona.home_root}/{admin['name']}"
        vpath = home + "/" + rel
    else:
        vpath = rel
    e = ctx.persona.fs.entries.get(vpath)
    return (vpath, e) if e else None


async def _serve_decoy(ctx: Ctx, path: str, req) -> bool:
    hit = _resolve_decoy(ctx, path)
    if not hit:
        return False
    vpath, e = hit
    data = e.get("content", b"")
    ctx.session.file_access(vpath, "read", lure_id=e.get("lure_id"), size=len(data),
                            content_sha256=sha256_hex(data))
    ctype = "application/octet-stream"
    if path.endswith(".env") or path.endswith(".txt") or path.endswith(".sql") or path.endswith(".ovpn"):
        ctype = "text/plain"
    elif path.endswith(".json"):
        ctype = "application/json"
    elif path.endswith(".png"):
        ctype = "image/png"
    elif path.endswith(".zip"):
        ctype = "application/zip"
        await _send(ctx, 200, ctype, data, {"Content-Disposition": 'attachment; filename="backup.zip"'})
        return True
    await _send(ctx, 200, ctype, data)
    return True


async def _send(ctx: Ctx, status: int, ctype: str, body, headers: dict | None = None):
    body = body if isinstance(body, bytes) else str(body).encode("utf-8", "replace")
    if ctype.startswith("text/") and "charset" not in ctype:
        ctype += "; charset=utf-8"
    reasons = {101: "Switching Protocols", 204: "No Content", 200: "OK", 201: "Created", 302: "Found", 400: "Bad Request",
               401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
               405: "Method Not Allowed", 408: "Request Timeout", 413: "Content Too Large",
               431: "Request Header Fields Too Large", 422: "Unprocessable Content",
               500: "Internal Server Error", 503: "Service Unavailable"}
    hdrs = {
        "Server": ctx.persona.http_server,
        "Date": time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()),
        "Content-Type": ctype,
        "Content-Length": str(len(body)),
        "Connection": "keep-alive",
        "X-Content-Type-Options": "nosniff",
    }
    if headers:
        hdrs.update(headers)
    if status in (101, 204):
        hdrs.pop("Content-Length", None)
    if status in (101, 204) or getattr(ctx, "http_head", False):
        body = b""
    mc_activity.web_finish(ctx, status, len(body))
    close = status != 101 and getattr(ctx, "http_close", False)
    if close:
        hdrs["Connection"] = "close"
    head = f"HTTP/1.1 {status} {reasons.get(status, 'OK')}\r\n"
    head += "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
    await ctx.send(head.encode() + b"\r\n" + body)
    if getattr(ctx, "http_trace", None):
        start, parent, index, method, size, truncated = ctx.http_trace
        ctx.http_trace = None
        ctx.session.emit("HTTP_RESULT", {
            "request_index": index, "method": method, "status": status,
            "request_bytes": size, "response_bytes": len(body), "body_truncated": truncated,
            "handler_ms": int((time.monotonic()-start)*1000), "tls": bool(ctx.tls),
            "keep_alive": not close and status != 101 and not ctx.closed,
            "result": "error" if ctx.closed else "failed" if status >= 400 else "success",
        }, parent=parent)
    if close:
        ctx.closed = True


def _basic_challenge(ctx: Ctx, realm: str):
    return 401, "text/html", b"<html><body><h1>401 Unauthorized</h1></body></html>", {
        "WWW-Authenticate": f'Basic realm="{realm}"'}


async def _handle_webshell(ctx: Ctx, req) -> bool:
    if not re.search(r"(shell|cmd|webshell|exec|upload_file|uploadfile)\.php$", req["path"]):
        return False
    if "upload" in req["path"] and req["method"] == "POST":
        ctype = req["headers"].get("content-type", "")
        files = []
        if "multipart/form-data" in ctype:
            _, files = _parse_multipart(req["body"], ctype)
        if files:
            results = []
            for name, data, _field in files:
                results.append(await _store_upload(ctx, name, data, {"via": "webshell"}))
            await _send(ctx, 200, "text/html", _page("Upload", "<pre>" + json.dumps(results, indent=2) + "</pre>"))
        else:
            fn = req["headers"].get("x-filename", "upload.bin")
            results = await _store_upload(ctx, fn, req["body"], {"via": "webshell"})
            await _send(ctx, 200, "text/html", _page("Upload", "<pre>" + json.dumps(results, indent=2) + "</pre>"))
        return True
    cmd = ""
    for k in ("cmd", "command", "exec", "c"):
        if k in req["query"] and req["query"][k]:
            cmd = req["query"][k][0]
            break
    if not cmd and req["body"]:
        try:
            fields = {k: v[0] for k, v in parse_qs(req["body"].decode("utf-8", "replace"), max_num_fields=512).items()}
            cmd = fields.get("cmd") or fields.get("command") or ""
        except Exception:
            pass
    if cmd:
        from ..shell import VirtualShell
        from ..analyzer import map_attack
        sh = VirtualShell(ctx.persona, ctx.persona.users[0]["name"])
        out = sh.execute(cmd)
        ctx.session.command(cmd, out, map_attack(cmd))
        for a in sh.accesses:
            ctx.session.file_access(a["path"], a["action"], lure_id=a.get("lure_id"),
                                    size=a.get("size", 0), content_sha256=a.get("sha256"))
        page = _page("WebShell", f"<div class='box' style='max-width:900px'><h1>Command</h1><pre>{cmd}</pre>"
                                 f"<h1>Output</h1><pre style='white-space:pre-wrap'>{out}</pre></div>")
        await _send(ctx, 200, "text/html", page)
        return True
    form = _page("WebShell", """<div class="box"><h1>WebShell</h1>
<form method="post"><label>Command</label><input type="text" name="cmd" value="id">
<button type="submit">Execute</button></form></div>""")
    await _send(ctx, 200, "text/html", form)
    return True


async def _handle_api(ctx: Ctx, app: str, req) -> bool:
    p = req["path"]
    m = req["method"]
    persona = ctx.persona
    if app == "docker":
        if p in ("/version", "/v1.43/version"):
            await _send(ctx, 200, "application/json", json.dumps({
                "Platform": {"Name": "Docker Engine - Community"},
                "Version": "24.0.7", "ApiVersion": "1.43", "MinAPIVersion": "1.12",
                "Os": "linux", "Arch": "amd64", "KernelVersion": persona.kernel}))
            return True
        if p in ("/_ping",):
            await _send(ctx, 200, "text/plain", "OK")
            return True
        if p.endswith("/containers/json"):
            await _send(ctx, 200, "application/json", json.dumps([
                {"Id": hashlib.sha256(x.encode()).hexdigest(), "Names": ["/" + x.split(":")[0]],
                 "Image": x, "State": "running", "Status": "Up 2 weeks"}
                for x in persona.presence.get("docker_containers", [])]))
            return True
        if p.endswith("/info"):
            await _send(ctx, 200, "application/json", json.dumps({"Name": persona.hostname, "ServerVersion": "24.0.7",
                                                                 "NCPU": 4, "MemTotal": 8 * 1024 ** 3}))
            return True
    if app == "kubernetes":
        if p in ("/version", "/api/v1/version"):
            await _send(ctx, 200, "application/json", json.dumps({"major": "1", "minor": "29",
                                                                 "gitVersion": "v1.29.2"}))
            return True
        if p in ("/healthz", "/livez", "/readyz"):
            await _send(ctx, 200, "text/plain", "ok")
            return True
        if p.startswith("/api") or p.startswith("/apis"):
            await _send(ctx, 401, "application/json", json.dumps({"kind": "Status", "apiVersion": "v1",
                                                                 "status": "Failure", "message": "Unauthorized",
                                                                 "reason": "Unauthorized", "code": 401}))
            return True
    if app == "elasticsearch":
        if p == "/":
            await _send(ctx, 200, "application/json", json.dumps({
                "name": persona.hostname, "cluster_name": "corp-search",
                "version": {"number": "8.12.0", "build_flavor": "default"}, "tagline": "You Know, for Search"}))
            return True
        if p.startswith("/_cat/indices"):
            text = "green open logs-2026.12.12 1 1 1024 0 1.2mb 0.6mb\n" \
                   "green open users           1 1 512  0 420kb 210kb\n"
            await _send(ctx, 200, "text/plain", text)
            return True
        if p.startswith("/_cluster/health"):
            await _send(ctx, 200, "application/json", json.dumps({"cluster_name": "corp-search",
                                                                 "status": "green", "number_of_nodes": 3}))
            return True
    if app == "prometheus":
        if p in ("/-/healthy", "/-/ready"):
            await _send(ctx, 200, "text/plain", "Prometheus Server is Healthy.\n")
            return True
        if p == "/metrics":
            await _send(ctx, 200, "text/plain", "# HELP prometheus_build_info A metric with a constant '1' value labeled by version.\n"
                                             "# TYPE prometheus_build_info gauge\nprometheus_build_info{branch=\"HEAD\",version=\"2.48.1\"} 1\n")
            return True
        if p.startswith("/api/v1/targets"):
            await _send(ctx, 200, "application/json", json.dumps({"status": "success", "data": {"activeTargets": [], "droppedTargets": []}}))
            return True
    if app == "vault":
        if p == "/v1/sys/health":
            await _send(ctx, 200, "application/json", json.dumps({"initialized": True, "sealed": False,
                                                                 "standby": False, "version": "1.15.4"}))
            return True
        if p.startswith("/v1/auth/userpass/login/"):
            user = p.rsplit("/", 1)[-1]
            fields = {k: v[0] for k, v in req["query"].items()}
            try:
                fields.update({k: v[0] for k, v in parse_qs(req["body"].decode(), max_num_fields=512).items()})
            except Exception:
                pass
            pw = fields.get("password", "")
            if not pw:
                await _send(ctx, 400, "application/json", json.dumps({"errors": ["missing password"]}))
            elif ctx.session.login(user, pw, service="vault"):
                await _send(ctx, 200, "application/json", json.dumps({"auth": {"client_token": "hvs." + rand_id("", 20),
                                                                               "lease_duration": 3600}}))
            else:
                await _send(ctx, 400, "application/json",
                            json.dumps({"errors": ["invalid username or password"]}))
            return True
        if p.startswith("/v1/"):
            await _send(ctx, 403, "application/json", json.dumps({"errors": ["permission denied"]}))
            return True
    if app == "consul":
        if p == "/v1/status/leader":
            await _send(ctx, 200, "application/json", json.dumps("172.16.50.10:8300"))
            return True
        if p.startswith("/v1/catalog/nodes"):
            await _send(ctx, 200, "application/json", json.dumps([
                {"Node": h["hostname"], "Address": h["ip"]} for h in persona.hosts]))
            return True
        if p.startswith("/v1/kv"):
            await _send(ctx, 200, "application/json", json.dumps([]))
            return True
    if app == "rabbitmq":
        if p == "/api/overview":
            await _send(ctx, 200, "application/json", json.dumps({"rabbitmq_version": "3.12.12",
                                                                 "cluster_name": "rabbit@corp", "queue_totals": {"messages": 42}}))
            return True
    if app == "registry":
        if p == "/v2/" or p == "/v2":
            await _send(ctx, 401, "application/json", json.dumps({"errors": [{"code": "UNAUTHORIZED"}]}),
                        {"WWW-Authenticate": 'Basic realm="Registry"'})
            return True
        if p == "/v2/_catalog":
            await _send(ctx, 200, "application/json", json.dumps({"repositories": ["corp/app", "corp/web", "library/nginx"]}))
            return True
    if app == "harbor":
        if p == "/api/v2.0/systeminfo":
            await _send(ctx, 200, "application/json", json.dumps({"harbor_version": "v2.10.1",
                                                                 "registry_url": "harbor." + persona.domain}))
            return True
    if app == "argocd":
        if p == "/api/version":
            await _send(ctx, 200, "application/json", json.dumps({"Version": "v2.9.3"}))
            return True
        if p == "/api/v1/session" and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            u, pw = obj.get("username", ""), obj.get("password", "")
            if not ctx.session.login(u or "admin", pw, service="argocd"):
                await _send(ctx, 401, "application/json",
                            json.dumps({"error": "invalid username or password", "code": 16}))
                return True
            await _send(ctx, 200, "application/json", json.dumps({"token": rand_id("", 32)}))
            return True
    if app == "grafana":
        if p == "/api/health":
            await _send(ctx, 200, "application/json", json.dumps({"commit": "abc123", "database": "ok",
                                                                 "version": "10.2.3"}))
            return True
        if p == "/api/login" and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            if not ctx.session.login(obj.get("user", ""), obj.get("password", ""),
                                     service="grafana"):
                await _send(ctx, 401, "application/json",
                            json.dumps({"message": "Invalid username or password"}))
                return True
            await _send(ctx, 200, "application/json", json.dumps({"message": "Logged in"}),
                        {"Set-Cookie": "grafana_session=" + rand_id("", 24) + "; Path=/; HttpOnly"})
            return True
    if app == "jenkins":
        if p == "/api/json":
            await _send(ctx, 200, "application/json", json.dumps({"assignedLabels": [{"name": "master"}],
                                                                 "mode": "NORMAL", "nodeDescription": persona.hostname,
                                                                 "numExecutors": 2, "jobs": []}))
            return True
    if app == "gitea":
        if p == "/api/v1/version":
            await _send(ctx, 200, "application/json", json.dumps({"version": "1.21.4"}))
            return True
    if app == "gitlab":
        if p == "/api/v4/version":
            await _send(ctx, 200, "application/json", json.dumps({"version": "16.8.1", "revision": "abc123"}))
            return True
    if app == "minio":
        if p in ("/minio/health/live", "/minio/health/ready"):
            await _send(ctx, 200, "text/plain", "")
            return True
        if p == "/api/v1/login" and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            if not ctx.session.login(obj.get("accessKey", ""), obj.get("secretKey", ""),
                                     service="minio"):
                await _send(ctx, 401, "application/json",
                            json.dumps({"error": "invalid credentials"}))
                return True
            await _send(ctx, 200, "application/json", json.dumps({"token": rand_id("", 32)}))
            return True
    if app == "portainer":
        if p == "/api/status":
            await _send(ctx, 200, "application/json", json.dumps({"version": "2.19.4", "instanceID": "abc"}))
            return True
        if p == "/api/auth" and m == "POST":
            try:
                obj = json.loads(req["body"].decode() or "{}")
            except Exception:
                obj = {}
            if not ctx.session.login(obj.get("username", ""), obj.get("password", ""),
                                     service="portainer"):
                await _send(ctx, 401, "application/json",
                            json.dumps({"message": "Invalid username or password"}))
                return True
            await _send(ctx, 200, "application/json", json.dumps({"jwt": rand_id("", 40)}))
            return True
    if app == "nextcloud":
        if p == "/status.php":
            await _send(ctx, 200, "application/json", json.dumps({"installed": True, "version": "28.0.2.5",
                                                                 "productname": "Nextcloud"}))
            return True
    if app == "vaultwarden":
        if p == "/alive":
            await _send(ctx, 200, "text/plain", "")
            return True
        if p in ("/identity/connect/token", "/identity/connect/token/"):
            try:
                fields = {k: v[0] for k, v in parse_qs(req["body"].decode(), max_num_fields=512).items()}
            except Exception:
                fields = {}
            u, pw = fields.get("username", ""), fields.get("password", "")
            if not ctx.session.login(u, pw, service="vaultwarden"):
                await _send(ctx, 400, "application/json",
                            json.dumps({"error": "invalid_grant", "error_description": "invalid credentials"}))
                return True
            await _send(ctx, 200, "application/json", json.dumps({"access_token": rand_id("", 32),
                                                                 "token_type": "Bearer", "expires_in": 3600}))
            return True
    if app == "proxmox":
        if p == "/api2/json/version":
            await _send(ctx, 200, "application/json", json.dumps({"data": {"release": "8.1", "version": "8.1.4",
                                                                         "repoid": "9c7e6a1"}}))
            return True
        if p in ("/api2/json/access/ticket",):
            try:
                fields = {k: v[0] for k, v in parse_qs(req["body"].decode(), max_num_fields=512).items()}
            except Exception:
                fields = {}
            if not ctx.session.login(fields.get("username", ""), fields.get("password", ""),
                                     service="proxmox"):
                await _send(ctx, 401, "application/json",
                            json.dumps({"data": None, "errors": {"password": "invalid credentials"}}))
                return True
            await _send(ctx, 200, "application/json", json.dumps({"data": {"username": fields.get("username", "root@pam"),
                                                                           "ticket": "PVE:" + rand_id("", 30),
                                                                           "CSRFPreventionToken": rand_id("", 20)}}))
            return True
    if app == "iis":
        if p == "/":
            await _send(ctx, 200, "text/html", _page("IIS Windows Server",
                                                     "<div style='text-align:center;margin-top:80px;font-family:Segoe UI'>"
                                                     "<h1>IIS Windows Server</h1><img alt=''></div>"))
            return True
    if app == "owa":
        pass
    return False


def _issue_web_token(ctx: Ctx, app: str) -> str:
    store = getattr(ctx.core, "_web_tokens", None)
    if store is None:
        store = {}
        ctx.core._web_tokens = store
    now = time.time()
    while store:
        key = next(iter(store))
        if len(store) < 512 and store[key][1] > now:
            break
        store.pop(key)
    tok = secrets.token_urlsafe(24)
    store[tok] = (app, now + 3600)
    return tok


def _web_authed(ctx: Ctx, app: str, req) -> bool:
    store = getattr(ctx.core, "_web_tokens", {}) or {}
    for part in req["headers"].get("cookie", "").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip() != f"{app}_session":
            continue
        rec = store.get(v.strip())
        return bool(rec and rec[0] == app and rec[1] > time.time())
    return False


async def _handle_login(ctx: Ctx, app: str, req) -> bool:
    """Handle branded login pages and POST capture."""
    p = req["path"]
    is_login_path = bool(re.search(r"(login|signin|sign_in|auth|session|token|ticket|connect)", p, re.I)) or p == "/"
    if req["method"] == "POST":
        creds = _extract_creds(req)
        ctype = req["headers"].get("content-type", "")
        if "multipart/form-data" in ctype:
            _, files = _parse_multipart(req["body"], ctype)
            for name, data, _f in files:
                await _store_upload(ctx, name, data, {"via": app})
        if creds:
            u, pw, src = creds[0]
            ok = ctx.session.login(u, pw, service=app)
            cookie = f"{app}_session={_issue_web_token(ctx, app)}; Path=/; HttpOnly"
            wants_json = ("application/json" in ctype or p.startswith("/api")
                          or p.startswith("/identity") or p.startswith("/v1/")
                          or p.startswith("/api2/"))
            if not ok:
                if wants_json:
                    await _send(ctx, 401, "application/json",
                                json.dumps({"ok": False, "error": "invalid username or password"}))
                else:
                    title, action, uf, pf = LOGIN_FORMS.get(app, (app.title(), p, "username", "password"))
                    await _send(ctx, 401, "text/html",
                                _login_page(title, action, uf, pf, error=True))
                return True
            if wants_json:
                await _send(ctx, 200, "application/json", json.dumps({"ok": True, "message": "Logged in"}),
                            {"Set-Cookie": cookie})
            else:
                await _send(ctx, 302, "text/html", b"", {"Location": "/dashboard", "Set-Cookie": cookie})
            return True
    if req["method"] == "GET" and (is_login_path or p == "/dashboard"):
        if p == "/dashboard":
            if not _web_authed(ctx, app, req):
                await _send(ctx, 302, "text/html", b"", {"Location": "/"})
                return True
            await _send(ctx, 200, "text/html", _dashboard(app.title(), ctx.persona))
            return True
        title, action, uf, pf = LOGIN_FORMS.get(app, (app.title(), p, "username", "password"))
        await _send(ctx, 200, "text/html", _login_page(title, action, uf, pf))
        return True
    return False


LOGIN_FORMS = {
    **apps.APP_LOGIN,
    "gitea": ("Gitea", "/user/login", "user_name", "password"),
    "jenkins": ("Jenkins", "/j_spring_security_check", "j_username", "j_password"),
    "grafana": ("Grafana", "/login", "user", "password"),
    "phpmyadmin": ("phpMyAdmin", "/index.php", "pma_username", "pma_password"),
    "adminer": ("Adminer", "/adminer.php", "auth[username]", "auth[password]"),
    "proxmox": ("Proxmox VE", "/", "username", "password"),
    "portainer": ("Portainer", "/", "username", "password"),
    "dsm": ("Synology DiskStation", "/webapi/auth.cgi", "account", "passwd"),
    "truenas": ("TrueNAS", "/", "username", "password"),
    "homeassistant": ("Home Assistant", "/auth/login_flow", "username", "password"),
    "minio": ("MinIO Console", "/login", "accessKey", "secretKey"),
    "vaultwarden": ("Vaultwarden", "/#/login", "email", "password"),
    "nextcloud": ("Nextcloud", "/login", "user", "password"),
    "vault": ("HashiCorp Vault", "/ui/vault/auth", "username", "password"),
    "rabbitmq": ("RabbitMQ Management", "/#/login", "username", "password"),
    "harbor": ("Harbor", "/c/login", "principal", "password"),
    "argocd": ("Argo CD", "/login", "username", "password"),
    "sonarqube": ("SonarQube", "/sessions/new", "login", "password"),
    "jira": ("Jira", "/login.jsp", "os_username", "os_password"),
    "confluence": ("Confluence", "/login.action", "os_username", "os_password"),
    "owa": ("Outlook Web App", "/owa/auth.owa", "username", "password"),
    "router": ("OpenWrt", "/cgi-bin/luci", "luci_username", "luci_password"),
    "camera": ("IP Camera", "/cgi-bin/login.cgi", "username", "password"),
    "nvr": ("NVR", "/login", "username", "password"),
    "wordpress": ("WordPress", "/wp-login.php", "log", "pwd"),
    "tomcat": ("Tomcat Manager", "/manager/html", "username", "password"),
    "gitlab": ("GitLab", "/users/sign_in", "user[login]", "user[password]"),
    "registry": ("Docker Registry", "/v2/", "username", "password"),
    "jellyfin": ("Jellyfin", "/web/index.html", "username", "password"),
    "webmail": ("Webmail", "/?_task=login", "_user", "_pass"),
    "iis": ("IIS Windows Server", "/", "username", "password"),
}

BASIC_APPS = {"tomcat", "registry", "camera", "nvr", "owa"}


SPECIAL_APPS = v3apps.MC_APPS | v3apps.AI_APPS | v3apps.QQ_APPS | v3apps.OI_APPS
DEDICATED = {port: app for port, app in apps.PORT_APP.items()
             if app in SPECIAL_APPS or app in ("harbor-notes", "lumen")}
SHARED = {80, 443, 3000, 8000, 8080, 8123, 8443}


def special_app(port: int, path: str) -> str | None:
    """Same selection before backend dispatch and on each HTTP request."""
    if port == 7860 and path.startswith("/sdapi/"):
        return "a1111"
    if port in DEDICATED:
        return DEDICATED[port]
    if port == 8123 and path.startswith(("/up/", "/tiles/", "/standalone/dynmap_")):
        return "dynmap"
    if port == 3000:
        if path.startswith(("/api/v1/auths", "/api/models", "/ollama")):
            return "openwebui"
        if path.startswith(("/api/v1/chatflows", "/api/v1/prediction")):
            return "flowise"
        if path.startswith(("/api/public/", "/api/auth/")):
            return "langfuse"
        if path.startswith(("/api/user/", "/api/token", "/v1/")):
            return "newapi"
    if port in (8000, 8080) and path.startswith(("/api/v1/heartbeat", "/api/v1/collections")):
        return "chroma"
    if port == 8000:
        if path.startswith("/v2/"):
            return "triton"
        if (path.startswith(("/v1/", "/tokenize", "/detokenize", "/pooling", "/score", "/rerank"))
                or path in ("/health", "/healthz", "/health_generate", "/version", "/load")):
            return "vllm"
    if port == 8080:
        if path.startswith(("/v1/models", "/v1/chat", "/v1/completions", "/v1/embeddings")):
            return "openai"
        if path.startswith(("/v1/meta", "/v1/schema", "/v1/objects")):
            return "weaviate"
    if port in (80, 443, 8080, 8443, 8000):
        if path.startswith("/API/") or path == "/APIBrowser.html":
            return "amp"
        if path.startswith(("/api/client", "/api/application")):
            return "pterodactyl"
        if path.startswith(("/api/system", "/api/servers", "/api/update")):
            return "pterodactyl-wings"
        if path.startswith(("/api/v2/", "/api/v1/")):
            return "crafty"
    return None


async def http_handler(ctx: Ctx):
    try:
        await _http_loop(ctx)
    finally:
        _release_body(ctx)


async def _http_loop(ctx: Ctx):
    app = ctx.persona.app_for(ctx.dest_port)
    # path-prefix apps (e.g. /gitea on port 80)
    prefix_apps = []
    for a in ctx.persona.http_apps:
        path = a.get("path", "/")
        if path not in ("/", "") and path.rstrip("/") != "":
            prefix_apps.append((path.rstrip("/"), a["app"]))
    prefix_apps.sort(key=lambda x: -len(x[0]))
    requests = 0
    while not ctx.closed and requests < 200:
        _release_body(ctx)
        req = None
        try:
            req = await asyncio.wait_for(_read_request(ctx), 30)
        except (RequestError, asyncio.TimeoutError) as exc:
            status = getattr(exc, "code", 408)
            reason = {408: "http_timeout", 413: "http_size", 431: "http_size", 503: "body_busy"}
            note(ctx.core, reason.get(status, "http_invalid"), "tcp", ctx.dest_port)
            ctx.session.emit("ERROR", {"detail": "http_request_rejected", "status": status})
            ctx.http_close = True
            await _send(ctx, status, "text/plain", "Request rejected")
            return
        if req is None:
            break
        requests += 1
        ctx.session.touch()
        ctx.http_head = req["method"] == "HEAD"
        ctx.http_close = req["headers"].get("connection", "").lower() == "close"
        path = req["path"]
        cur_app = special_app(ctx.dest_port, path)
        if not cur_app:
            cur_app = next((pa for pref, pa in prefix_apps
                            if path == pref or path.startswith(pref + "/")), app)
        # Full retention: every HTTP request is journaled verbatim before any
        # simulator branch (including auth headers, query and body bytes).
        parent = _emit_raw_http(ctx, cur_app, req)
        ctx.http_trace = (time.monotonic(), parent, requests,
                          req["method"] if req["method"] in METHODS else "OTHER",
                          len(req["body"]), bool(req.get("body_truncated")))
        mc_activity.web_start(ctx, cur_app, req)
        # These ports must never fall through to legacy login, upload, WebSocket
        # or command handlers, even for unknown paths or unsupported methods.
        if cur_app == "harbor-notes":
            await v3site.handle(ctx, req)
            continue
        if cur_app == "lumen":
            await _send(ctx, 503, "text/plain", "Lumen not connected")
            return
        if req["method"] not in ("GET", "POST", "HEAD", "PUT", "OPTIONS", "PATCH", "DELETE"):
            await _send(ctx, 405, "text/plain", "Method Not Allowed")
            continue
        if req["method"] == "OPTIONS":
            await _send(ctx, 200, "text/plain", "")
            continue
        if req["headers"].get("upgrade", "").lower() == "websocket":
            if await apps.handle_websocket(ctx, cur_app, req):
                return
        if cur_app in SPECIAL_APPS:
            if not await v3apps.handle(ctx, cur_app, req):
                await _send(ctx, 404, "application/json", '{"error":"not found"}')
            continue
        ua = req["headers"].get("user-agent", "")
        if ua:
            ctx.set_client_fp(ua)
        if path not in ("/favicon.ico",) and not re.search(r"\.(css|js|png|jpg|gif|svg|woff2?)$", path):
            ctx.session.emit("PROBE", {"method": req["method"], "path": path,
                                       "user_agent": ua, "app": cur_app,
                                       "host": req["host"]})
        if ctx.dest_port in (5985, 5986):
            auth = req["headers"].get("authorization", "")
            if auth.lower().startswith("basic "):
                ok = False
                for u, pw, src in _extract_creds(req):
                    ok = ctx.session.login(u, pw, service="winrm")
                if ok:
                    await _send(ctx, 200, "application/soap+xml",
                                b"<s:Envelope><s:Body/></s:Envelope>")
                else:
                    await _send(ctx, 401, "text/html", b"<html><body>401</body></html>",
                                {"WWW-Authenticate": 'Negotiate, Basic realm="WSMAN"'})
            else:
                await _send(ctx, 401, "text/html", b"<html><body>401</body></html>",
                            {"WWW-Authenticate": 'Negotiate, Basic realm="WSMAN"'})
            continue
        # Legacy applications only.
        if await _serve_decoy(ctx, path, req):
            continue
        if await _handle_webshell(ctx, req):
            continue
        # basic auth apps
        if cur_app in BASIC_APPS:
            auth = req["headers"].get("authorization", "")
            if not auth:
                st, ct, body, hd = _basic_challenge(ctx, cur_app.title())
                await _send(ctx, st, ct, body, hd)
                continue
            ok = False
            for u, pw, src in _extract_creds(req):
                ok = ctx.session.login(u, pw, service=cur_app)
            if not ok:
                st, ct, body, hd = _basic_challenge(ctx, cur_app.title())
                await _send(ctx, st, ct, body, hd)
                continue
            await _send(ctx, 200, "text/html", _dashboard(cur_app.title(), ctx.persona))
            continue
        if await _handle_api(ctx, cur_app, req):
            continue
        if await apps.handle_api(ctx, cur_app, req):
            continue
        if cur_app in ("nginx", "generic") and path in ("/", "/index.html"):
            e = ctx.persona.fs.entries.get(ctx.persona.docroot + "/index.html")
            body = e.get("content", b"<h1>It works!</h1>") if e else b"<h1>It works!</h1>"
            await _send(ctx, 200, "text/html", body)
            continue
        if await _handle_login(ctx, cur_app, req):
            continue
        # generic well-known probes
        if path == "/actuator/env":
            db_users = ctx.persona.db.get("users") or [{}]
            data = {"activeProfiles": ["prod"], "propertySources": [{
                "name": "systemEnvironment",
                "properties": {
                    "DB_HOST": {"value": "127.0.0.1"},
                    "DB_USER": {"value": db_users[-1].get("user", "root")},
                    "DB_PASSWORD": {"value": db_users[-1].get("password", "")},
                },
            }]}
            ctx.session.emit("DECEPTION", {"kind": "actuator_env", "path": path}, confidence=0.6)
            await _send(ctx, 200, "application/json", json.dumps(data))
            continue
        if path == "/server-status":
            await _send(ctx, 403, "text/html", _page("403 Forbidden", "<h1>Forbidden</h1>"))
            continue
        if path in ("/health", "/healthz", "/status", "/ping"):
            await _send(ctx, 200, "application/json", json.dumps({"status": "ok", "host": ctx.persona.hostname}))
            continue
        if path == "/robots.txt":
            await _send(ctx, 200, "text/plain", "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n")
            continue
        # default page for root / unknown
        if path == "/" or path == "":
            await _send(ctx, 200, "text/html", _dashboard(cur_app.title(), ctx.persona))
            continue
        await _send(ctx, 404, "text/html", _page("404 Not Found",
                                                 "<div class='box'><h1>404 Not Found</h1><p>The requested URL was not found on this server.</p></div>"))


def register(reg):
    for port in (80, 443, 18089, 631, 8000, 8006, 8080, 8081, 8082, 8083, 8085, 8086, 8088,
                 8089, 8090, 8096, 8123, 8181, 8443, 8888, 8920, 8983, 4443, 4646,
                 5001, 5601, 5984, 6080, 6443, 7001, 7474, 7547, 8006, 8200, 8500,
                 8880, 9000, 9001, 9002, 9090, 9091, 9093, 9200, 9300, 9323, 9443, 9870,
                 10000, 10250, 10255, 10443, 15672, 15692, 18080, 2375, 2376,
                 2377, 2379, 2380, 3000, 3001, 32400, 5000, 5001, 5050, 50070,
                 11434, 6099, 5140, 6185, 6199, 2536, 50831, 8188, 7860, 23333,
                 8100, 8804, 2358, 3080, 3081, 5700, 5712, 6700, 7700, 8099, 9999,
                 4000, 5678, 6333, 6334, 19530, 30000):
        reg.register(port, http_handler, "http")
