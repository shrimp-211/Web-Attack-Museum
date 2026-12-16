"""Collector for real-service container logs (Gitea/Grafana) into the event bus."""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import subprocess
import threading
import time
from collections import defaultdict, deque

from .guard_log import note
from .util import campaign_id, event_id, iso, now

log = logging.getLogger("hp.real")

CONTAINERS = {
    "hp-gitea": ("real-gitea", 65532),
    "hp-grafana": ("real-grafana", 65533),
    "hp-tacacs": ("real-tacacs", 49),
    "hp-mssql": ("real-mssql", 1433),
    "hp-oracle": ("real-oracle", 1521),
    "hp-lumen": ("real-lumen", 8099),
}
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HTTP_RE = re.compile(r"\b(GET|POST|PUT|DELETE|PATCH|HEAD)\b")
TACACS_LOGIN_RE = re.compile(
    r"login query for '(?P<user>[^']*)' port (?P<port>\S+) from (?P<ip>[\d.]+)"
    r"(?: \[[^\]]+\])? (?P<result>accepted|rejected)")
TACACS_CONNECT_RE = re.compile(r"connect from (?P<ip>[\d.]+)")
MSSQL_PREFIX_RE = re.compile(
    r"^\S+ \S+ \S+ \[(?P<pid>\d+)\] (?P<ip>\S+) (?P<user>\S+)@(?P<db>\S+) ")
MSSQL_AUTH_OK_RE = re.compile(r"connection authorized: user=(?P<user>\S+),")
MSSQL_AUTH_FAIL_RE = re.compile(r'Login failed for user "(?P<user>[^"]+)"')


def _lumen_event(line: str):
    """Forward every Lumen log field verbatim; derive routing metadata if possible."""
    data = {'container': 'hp-lumen', 'line': line}
    try:
        obj = json.loads(line)
    except (ValueError, TypeError, RecursionError):
        obj = None
    if not isinstance(obj, dict):
        return '', 'PROBE', data
    for key, value in obj.items():
        data[key] = value
    data['container'] = 'hp-lumen'
    kind, event = str(obj.get('kind') or ''), str(obj.get('event') or '')
    ip = ''
    raw_ip = obj.get('client_ip')
    if isinstance(raw_ip, str) and raw_ip:
        try:
            ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            ip = ''
    if kind == 'security' and event in ('login.succeeded', 'login.failed'):
        data['success'] = event == 'login.succeeded'
        return ip, 'AUTH', data
    if kind == 'raw' or kind == 'access' or event == 'http.raw_request':
        return ip, 'ACCESS', data
    if kind == 'security':
        return ip, 'PROBE', data
    return ip, 'PROBE', data


class RealServiceCollector(threading.Thread):
    def __init__(self, core):
        super().__init__(name="hp-real-logs", daemon=True)
        self.core = core
        self.stop_event = threading.Event()
        self.procs: dict[str, subprocess.Popen] = {}
        self.rate: dict[str, deque] = defaultdict(deque)
        self.started: dict[str, float] = {}
        self.skipped = 0

    def run(self):
        while not self.stop_event.is_set():
            try:
                out = subprocess.run(
                    ["docker", "ps", "--format", "{{.Names}}"],
                    capture_output=True, text=True, timeout=8)
                names = [n.strip() for n in out.stdout.splitlines() if n.strip()]
            except Exception:
                names = []
            for name in names:
                if name not in CONTAINERS:
                    continue
                p = self.procs.get(name)
                if p is None or p.poll() is not None:
                    self._start(name)
            for name, p in list(self.procs.items()):
                if p.poll() is not None:
                    self.procs.pop(name, None)
            self.stop_event.wait(10)
        for p in self.procs.values():
            try:
                p.terminate()
            except Exception:
                pass

    def _start(self, name: str):
        try:
            since_file = self.core.paths.logs / f"real-{name}.since"
            since = ""
            try:
                since = since_file.read_text(encoding="utf-8").strip()
            except OSError:
                pass
            # Resume from the previous collector start so lines written while
            # hp-core was restarting are still forwarded into the event bus.
            args = ["docker", "logs", "-f"]
            args += ["--since", since] if since else ["--tail", "0"]
            args.append(name)
            try:
                since_file.parent.mkdir(parents=True, exist_ok=True)
                since_file.write_text(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                      encoding="utf-8")
            except OSError:
                pass
            p = subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1)
            self.procs[name] = p
            threading.Thread(target=self._pump, args=(name, p), daemon=True).start()
        except Exception as exc:
            log.warning("real log start %s failed: %s", name, exc)

    def _pump(self, name: str, proc: subprocess.Popen):
        try:
            while not self.stop_event.is_set():
                line = proc.stdout.readline(65537)
                if not line:
                    break
                if len(line) > 65536:
                    while line and not line.endswith("\n") and not self.stop_event.is_set():
                        line = proc.stdout.readline(65537)
                    self.core.bus.dropped += 1
                    note(self.core, "log_line")
                    continue
                self._handle(name, line)
        except Exception:
            pass

    def _handle(self, name: str, line: str):
        line = (line or "").rstrip("\r\n")
        if not line.strip():
            return
        t = time.time()
        svc, port = CONTAINERS.get(name, (f"real-{name}", 0))
        ip = ""
        event_type = "ACCESS" if HTTP_RE.search(line) else "PROBE"
        if name == "hp-lumen":
            ip, event_type, data = _lumen_event(line)
        else:
            data = {"container": name, "line": line}
        if name == "hp-tacacs":
            m = TACACS_LOGIN_RE.search(line)
            if m:
                ip = m.group("ip")
                ok = m.group("result") == "accepted"
                event_type = "AUTH"
                data.update({"username": m.group("user"), "success": ok,
                             "service": svc, "result": m.group("result"),
                             "port": m.group("port")})
            else:
                m = TACACS_CONNECT_RE.search(line)
                if m:
                    ip = m.group("ip")
                    event_type = "CONNECT"
                else:
                    event_type = "PROBE"
        elif name == "hp-mssql":
            m = MSSQL_PREFIX_RE.search(line)
            if m:
                ip = m.group("ip")
                data.update({"user": m.group("user"), "database": m.group("db"),
                             "pid": m.group("pid")})
                m = MSSQL_AUTH_OK_RE.search(line)
                if m:
                    event_type = "AUTH"
                    data.update({"username": m.group("user"), "success": True})
                else:
                    m = MSSQL_AUTH_FAIL_RE.search(line)
                    if m:
                        event_type = "AUTH"
                        data.update({"username": m.group("user"), "success": False})
                    elif " QUERY:  " in line:
                        event_type = "ACCESS"
                        data["query"] = line.split(" QUERY:  ", 1)[1]
                    elif "sql_batch statement: " in line:
                        event_type = "ACCESS"
                        data["query"] = line.split("sql_batch statement: ", 1)[1]
                    elif "message_type: TDS7 Login" in line:
                        event_type = "PROBE"
                        data["detail"] = "tds_login"
                    else:
                        event_type = "PROBE"
            else:
                event_type = "PROBE"
        elif name == "hp-oracle":
            try:
                import json as _json
                obj = _json.loads(line)
            except Exception:
                obj = None
            if isinstance(obj, dict):
                ip = str(obj.get("src") or obj.get("ip") or "")
                # Keep every field emitted by the Oracle listener, not a subset.
                data.update(obj)
                ev = str(obj.get("event", ""))
                if ev in ("login", "auth"):
                    event_type = "AUTH"
                elif ev in ("connect",):
                    event_type = "CONNECT"
                elif ev in ("data", "accept", "refuse"):
                    event_type = "PROBE"
                else:
                    event_type = "PROBE"
            else:
                event_type = "PROBE"
        elif name != "hp-lumen":
            m = IP_RE.search(line)
            if m:
                ip = m.group(0)
            event_type = "ACCESS" if HTTP_RE.search(line) else "PROBE"
        # Lumen may receive traffic via a local proxy, so retain the socket
        # peer as-is. Never trust a client-supplied forwarding header.
        persona = self.core.persona_for(ip) if ip else None
        if event_type == "AUTH" and "success" not in data:
            data["success"] = False
        if event_type == "AUTH" and data.get("username"):
            # Real backends generally do not expose plaintext passwords in
            # their logs.  Still capture the requested account and service;
            # password-aware protocols (PAM proxies) write a separate full
            # credential record.
            try:
                self.core.creds.capture(
                    username=str(data.get("username", "")), password="",
                    service=svc, session_id=None,
                    campaign_id=campaign_id(ip) if ip else None,
                    source_ip=ip or None, credential_type="username_only",
                    meta={"via": "real-log", "container": name,
                          "success": data.get("success")})
            except Exception:
                pass
        # Admission and storage budgets are shared with simulated events.
        try:
            self.core.bus.emit({
                "event_id": event_id(), "ts": t, "ts_iso": iso(t),
                "session_id": None,
                "campaign_id": campaign_id(ip) if ip else "cmp_real",
                "source_ip": ip, "source_port": 0, "dest_port": port,
                "protocol": "tcp", "service_id": svc,
                "persona_id": persona.id if persona else "REAL",
                "host_id": "real-service",
                "event_type": event_type, "phase": "access",
                "origin": "REAL", "confidence": 0.8, "seq": 0,
                "parent_event_id": None,
                "data": data,
            })
        except Exception:
            pass
