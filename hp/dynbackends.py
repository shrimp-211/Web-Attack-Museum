"""On-demand Dockerized real backends.

A port mapped to a catalog/detected service starts the matching lightweight
container on first request, is held for a TTL, and the hottest services are
prestarted/pinned.  Docker operations are blocking and must be called from a
worker thread (backendproxy.try_backend does that).
"""
from __future__ import annotations

import json
import logging
import re
import socket
import subprocess
import threading
import time
from pathlib import Path

from . import backend_profiles, labpolicy
from .util import event_id, iso, now

log = logging.getLogger("hp.dynbackends")

ALIASES = {
    "www": "http", "www-http": "http", "http-alt": "http",
    "http-proxy": "http", "ftp-data": "ftp", "smtps": "smtp",
    "submission": "smtp", "imaps": "imap", "pop3s": "pop3",
    "domain": "dns", "postgres": "postgresql", "pgsql": "postgresql",
    "mariadb": "mysql", "memcache": "memcached", "mongo": "mongodb",
    "ms-sql-s": "mssql", "microsoft-ds": "smb", "netbios-ssn": "smb",
    "ldaps": "ldap", "docker-registry": "registry",
}


class DynamicBackends:
    def __init__(self, core):
        self.core = core
        self.cfg = core.settings.get("dynamic_backends", {}) or {}
        self.enabled = bool(self.cfg.get("enabled", True))
        self.max_running = max(1, int(self.cfg.get("max_running", 6)))
        self.max_pinned = max(0, int(self.cfg.get("max_pinned", 2)))
        self.pin_hot = bool(self.cfg.get("pin_hot", True))
        self.default_ttl = max(60, int(self.cfg.get("ttl", 1800)))
        self.start_timeout = max(3, int(self.cfg.get("start_timeout", 20)))
        self.lock = threading.RLock()
        self.per_lock: dict[str, threading.Lock] = {}
        self.defs, self.port_map = self._load_defs()
        self.base_defs, self.base_ports = self.defs.copy(), self.port_map.copy()
        self.policy = self.validate_policy(self.cfg)
        backend_profiles.install(self.policy, self.defs, self.port_map)
        self.connections: dict[str, int] = {}
        self.starting: set[str] = set()
        self.reserved: set[str] = set()
        self.stopping: set[str] = set()
        self.retry_at: dict[str, float] = {}
        self.running: dict[str, dict] = {}
        self.started_at: dict[str, float] = {}
        self.last_used: dict[str, float] = {}
        self.pinned: set[str] = set()
        self.starts_total = 0
        self.stops_total = 0
        self.errors_total = 0
        self._stop = threading.Event()
        self._thread = None

    # ---- config ----------------------------------------------------------
    def validate_policy(self, cfg):
        return backend_profiles.options(cfg, self.core.settings, self.base_defs, self.base_ports)

    def mapped_service(self, port: int) -> str:
        service = self.port_map.get(port)
        return service if service and self.enabled_for(service, port) else ""

    def acquire(self, service: str) -> bool:
        with self.lock:
            limit = self.policy["max_connections_per_service"]
            count = self.connections.get(service, 0)
            if (service in self.stopping or (limit and count >= limit)
                    or self.retry_at.get(service, 0) > time.monotonic()):
                return False
            self.connections[service] = count + 1
            return True

    def release(self, service: str):
        with self.lock:
            self.connections[service] -= 1
            if not self.connections[service]:
                del self.connections[service]
            if service in self.running:
                self.touch(service)

    def _load_defs(self) -> tuple[dict, dict]:
        candidates = []
        try:
            candidates.append(Path(self.core.paths.config) / "dyn_backends.json")
            candidates.append(Path(self.core.paths.config) / "dyn_backends.template.json")
        except Exception:
            pass
        candidates.append(Path(__file__).resolve().parent.parent / "config" / "dyn_backends.json")
        candidates.append(Path(__file__).resolve().parent.parent / "config" / "dyn_backends.template.json")
        for p in candidates:
            try:
                if p.exists():
                    raw = json.loads(p.read_text(encoding="utf-8"))
                    port_map = {}
                    for k, v in (raw.pop("port_map", {}) or {}).items():
                        try:
                            port_map[int(k)] = str(v)
                        except Exception:
                            continue
                    defs = {k: v for k, v in raw.items()
                            if not k.startswith("_") and isinstance(v, dict)
                            and k != "port_map"}
                    # Retain old definitions for the read-only inventory, not for starts.
                    for key, definition in defs.items():
                        if labpolicy.restricted(key, definition):
                            definition.update(enabled=False, pinned=False)
                    return defs, port_map
            except Exception as exc:
                raise ValueError(f"invalid backend file: {p}") from exc
        return {}, {}

    @staticmethod
    def _name(service: str) -> str:
        return "hp-dyn-" + re.sub(r"[^a-zA-Z0-9_.-]", "-", service)[:48]

    def normalize(self, service: str) -> str:
        s = str(service or "").strip().lower()
        return ALIASES.get(s, s)

    def definition(self, service: str) -> dict | None:
        return self.defs.get(self.normalize(service))

    def resolve(self, port: int, service: str = "") -> str:
        """Map a port to a configured backend key (port_map wins)."""
        mapped = self.port_map.get(int(port))
        if mapped and mapped in self.defs:
            return mapped
        return self.normalize(service)

    def enabled_for(self, service: str, port: int | None = None) -> bool:
        if port is not None:
            if str(port) in labpolicy.PORTS:
                return False
            service = self.resolve(port, service)
        d = self.definition(service)
        if not (self.enabled and d and d.get("enabled", True)) or labpolicy.restricted(service, d):
            return False
        allowed = d.get("ports")
        if port is not None and allowed:
            try:
                if int(port) not in {int(x) for x in allowed}:
                    return False
            except Exception:
                return False
        return True

    # ---- docker helpers --------------------------------------------------
    def _docker(self, args: list[str], timeout: float = 30) -> subprocess.CompletedProcess:
        return subprocess.run(["docker"] + args, capture_output=True,
                              text=True, timeout=timeout)

    @staticmethod
    def _inspect_result(text: str) -> dict:
        rows = json.loads(text)
        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
            raise ValueError("invalid Docker inspect response")
        return rows[0]

    def _inspect(self, name: str) -> dict | None:
        # A network may have the same name. Never treat it as a stopped container.
        out = self._docker(["container", "inspect", name], timeout=10)
        if out.returncode:
            if "no such container" in out.stderr.lower() or "no such object" in out.stderr.lower():
                return None
            raise ValueError("container lookup failed")
        info = self._inspect_result(out.stdout)
        if not all(isinstance(info.get(key), dict) for key in ("Config", "State", "NetworkSettings")):
            raise ValueError("incomplete container metadata")
        if not isinstance(info["State"].get("Running"), bool):
            raise ValueError("unknown container state")
        return info

    def _ip(self, name: str) -> str:
        try:
            out = self._docker(
                ["container", "inspect", "-f",
                 "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name],
                timeout=10)
            return out.stdout.strip() if out.returncode == 0 else ""
        except Exception:
            return ""

    @staticmethod
    def _ready(host: str, port: int, timeout: float) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            try:
                with socket.create_connection((host, int(port)), timeout=1.0):
                    return True
            except OSError:
                time.sleep(0.25)
        return False

    def _event(self, event_type: str, service: str, data: dict):
        try:
            self.core.bus.emit({
                "event_id": event_id(), "ts": now(), "ts_iso": iso(),
                "session_id": None, "campaign_id": "cmp_dynamic",
                "source_ip": "", "source_port": 0, "dest_port": 0,
                "protocol": "tcp", "service_id": service,
                "persona_id": "DYNAMIC", "host_id": "dynamic-backend",
                "event_type": event_type,
                "phase": "recon" if event_type == "PROBE" else "other",
                "origin": "CONTROL", "confidence": 1.0, "seq": 0,
                "parent_event_id": None, "data": data,
            })
        except Exception:
            pass

    # ---- lifecycle -------------------------------------------------------
    def _lock_for(self, service: str) -> threading.Lock:
        with self.lock:
            return self.per_lock.setdefault(service, threading.Lock())

    def ensure(self, service: str) -> dict | None:
        service = self.normalize(service)
        if not self.enabled_for(service):
            return None
        d = self.defs[service]
        with self._lock_for(service):
            if self.retry_at.get(service, 0) > time.monotonic():
                return None
            with self.lock:
                if service in self.stopping:
                    return None
                self.starting.add(service)
            try:
                ep = self._ensure_locked(service, d)
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                self.errors_total += 1
                self._event("ERROR", service, {"action": "docker_error", "type": type(exc).__name__})
                ep = None
            finally:
                with self.lock:
                    self.starting.discard(service)
                    self.reserved.discard(service)
            if ep:
                self.retry_at.pop(service, None)
            else:
                self.retry_at[service] = time.monotonic() + self.policy["failure_cooldown"]
            return ep

    def _ensure_locked(self, service: str, d: dict) -> dict | None:
        name = self._name(service)
        insp = self._inspect(name)
        net = str(d.get("network", "hp-real"))
        networks = insp["NetworkSettings"].get("Networks") if insp else {}
        if not isinstance(networks, dict) or not isinstance(networks.get(net, {}), dict):
            raise ValueError("invalid container network metadata")
        host = networks.get(net, {}).get("IPAddress", "")
        if not isinstance(host, str):
            raise ValueError("invalid container address")
        if d.get("profile"):
            check = self._docker(["network", "inspect", net], timeout=10)
            if check.returncode:
                self._docker(["network", "create", "--internal", net], timeout=15)
                check = self._docker(["network", "inspect", net], timeout=10)
            if check.returncode or self._inspect_result(check.stdout).get("Internal") is not True:
                self.errors_total += 1
                self._event("ERROR", service, {"action": "network_not_internal"})
                return None
            if insp and (not isinstance(insp["Config"].get("Labels"), dict)
                         or insp["Config"]["Labels"].get("hp.profile") != service
                         or insp["Config"].get("Image") != d["image"]
                         or set(networks) != {net}):
                self.errors_total += 1
                self._event("ERROR", service, {"action": "profile_conflict"})
                return None
        running = bool(insp and insp.get("State", {}).get("Running"))
        if not running:
            with self.lock:
                self.running.pop(service, None)
                self.started_at.pop(service, None)
                self.last_used.pop(service, None)
            image = str(d.get("image", ""))
            if not image:
                return None
            chk = self._docker(["image", "inspect", image], timeout=10)
            if chk.returncode != 0:
                if not self.cfg.get("auto_pull", False):
                    self.errors_total += 1
                    self._event("ERROR", service,
                                {"action": "image_missing", "image": image})
                    return None
                pull = self._docker(["pull", image], timeout=300)
                if pull.returncode != 0:
                    self.errors_total += 1
                    self._event("ERROR", service,
                                {"action": "pull_failed", "image": image,
                                 "error": (pull.stderr or pull.stdout)[-400:]})
                    return None
            if not self._reserve(service):
                self._event("ERROR", service, {"action": "capacity_exhausted"})
                return None
            if insp:
                self._docker(["rm", "-f", name], timeout=15)
            if not d.get("profile") and net.startswith("hp-") and net != "hp-real":
                if self._docker(["network", "inspect", net], timeout=10).returncode:
                    self._docker(["network", "create", "--internal", net], timeout=15)
            args = ["run", "-d", "--name", name,
                    "--network", net,
                    "--restart", "no",
                    "--memory", str(d.get("memory", "96m")),
                    "--memory-swap", str(d.get("memory", "96m")),
                    "--cpus", str(d.get("cpus", "0.3")),
                    "--pids-limit", str(d.get("pids", 128)),
                    "--cap-drop", "ALL"]
            if d.get("profile"):
                args += ["--label", "hp.profile=" + service]
                if d.get("user"):
                    args += ["--user", d["user"]]
            if d.get("read_only"):
                args += ["--read-only"]
            for t in d.get("tmpfs", []) or []:
                args += ["--tmpfs", str(t)]
            for u in d.get("ulimits", []) or []:
                args += ["--ulimit", str(u)]
            for so in d.get("security_opt", []) or []:
                args += ["--security-opt", str(so)]
            if d.get("runtime"):
                args += ["--runtime", str(d["runtime"])]
            if d.get("blkio_weight"):
                args += ["--blkio-weight", str(d["blkio_weight"])]
            for cap in d.get("caps", []) or []:
                args += ["--cap-add", str(cap)]
            args += ["--security-opt", "no-new-privileges",
                     "--log-driver", "json-file",
                     "--log-opt", "max-size=10m", "--log-opt", "max-file=2"]
            for v in d.get("volumes", []) or []:
                args += ["-v", str(v)]
            for k, v in (d.get("env", {}) or {}).items():
                args += ["-e", f"{k}={v}"]
            args += [image] + [str(x) for x in (d.get("command", []) or [])]
            out = self._docker(args, timeout=60)
            if out.returncode != 0:
                self.errors_total += 1
                self._event("ERROR", service,
                            {"action": "start_failed",
                             "error": (out.stderr or out.stdout)[-400:]})
                return None
            host = ""
            insp = None
            timeout = float(d.get("readiness_timeout", self.start_timeout))
            end = time.time() + timeout
            while time.time() < end and not host:
                host = self._ip(name)
                if host:
                    break
                time.sleep(0.25)
            self.starts_total += 1
            self._event("PROBE", service,
                        {"action": "started", "container": name,
                         "image": image, "host": host})
        if running and service not in self.running and not self._reserve(service):
            return None
        port = int(d.get("container_port", 0))
        timeout = float(d.get("readiness_timeout", self.start_timeout))
        if not host or not port or not self._ready(host, port, timeout):
            if not running:
                self._docker(["rm", "-f", name], timeout=15)
            self.errors_total += 1
            self._event("ERROR", service,
                        {"action": "readiness_failed", "host": host, "port": port})
            return None
        ep = {"service": service, "host": host, "port": port,
              "container": name, "image": d.get("image", "")}
        started = 0.0
        try:
            started_s = str((insp or {}).get("State", {}).get("StartedAt", ""))
            if started_s:
                import datetime as _dt
                started = _dt.datetime.fromisoformat(
                    started_s.replace("Z", "+00:00")).timestamp()
        except Exception:
            started = 0.0
        with self.lock:
            self.running[service] = ep
            self.started_at[service] = started or time.time()
            self.last_used[service] = time.time()
        return dict(ep)

    def _reserve(self, service: str) -> bool:
        # Claim capacity before Docker run, including other in-flight starts.
        with self.lock:
            active = set(self.running) | self.reserved
            if service in active or len(active) < self.max_running:
                self.reserved.add(service)
                return True
            victims = [s for s in self.running if s not in self.starting
                       and s not in self.stopping and not self.connections.get(s)
                       and s not in self.pinned and not self.defs[s].get("pinned")]
            if not victims:
                return False
            victim = min(victims, key=lambda s: self.last_used.get(s, 0))
            self.reserved.add(service)
            self.stopping.add(victim)
        return self._remove(victim)

    def deploy_catalog(self, name: str) -> dict:
        """Register and start a catalog software entry on its internal port."""
        sc = getattr(self.core, "software_catalog", None)
        entry = None
        if sc is not None:
            for x in sc.items:
                if str(x.get("name", "")).lower() == str(name).strip().lower():
                    entry = x
                    break
        if not entry:
            return {"ok": False, "error": "software not found"}
        if not entry.get("image_exists") or not entry.get("image"):
            return {"ok": False, "error": "no verified Docker image for this software"}
        try:
            port = int(entry.get("internal_port") or
                       (entry.get("ports") or [{}])[0].get("port"))
        except Exception:
            return {"ok": False, "error": "no internal port"}
        if str(port) in labpolicy.PORTS or labpolicy.restricted(str(name), {"image": entry["image"]}):
            return {"ok": False, "error": "historical lab profiles are inventory only"}
        key = "sw-" + re.sub(r"[^a-z0-9_.-]", "-", str(name).lower())[:40]
        mapped = self.port_map.get(port)
        if mapped and mapped != key:
            return {"ok": False, "error": f"port {port} already mapped to {mapped}"}
        mem = str(entry.get("memory") or "256m")
        try:
            if mem.lower().endswith("g"):
                mem = "512m"
            elif mem.lower().endswith("m") and int(mem[:-1]) > 512:
                mem = "512m"
        except Exception:
            mem = "256m"
        defn = {
            "image": entry["image"], "container_port": port,
            "memory": mem, "cpus": "0.3", "pids": 192,
            "caps": entry.get("caps") or [], "volumes": [],
            "env": {}, "command": [], "ttl": 1800, "pinned": False,
            "readiness_timeout": 60, "enabled": True, "catalog": True,
        }
        # An explicit user deployment may pull the image even when
        # scan-triggered auto-pull is disabled.
        chk = self._docker(["image", "inspect", entry["image"]], timeout=10)
        if chk.returncode != 0:
            pull = self._docker(["pull", entry["image"]], timeout=600)
            if pull.returncode != 0:
                return {"ok": False, "error": "image pull failed",
                        "detail": (pull.stderr or pull.stdout)[-300:],
                        "service": key, "port": port}
        with self.lock:
            self.defs[key] = defn
            self.port_map[port] = key
        ep = self.ensure(key)
        if not ep:
            return {"ok": False, "error": "container failed to start/readiness",
                    "service": key, "port": port, "image": entry["image"]}
        return {"ok": True, "service": key, "port": port, **ep,
                "image": entry["image"], "name": entry.get("name")}

    def touch(self, service: str):
        self.last_used[self.normalize(service)] = time.time()

    def stop(self, service: str) -> bool:
        service = self.normalize(service)
        with self.lock:
            if (service not in self.running or self.connections.get(service)
                    or service in self.starting or service in self.stopping):
                return False
            self.stopping.add(service)
        return self._remove(service)

    def _remove(self, service: str) -> bool:
        name = self._name(service)
        try:
            out = self._docker(["rm", "-f", name], timeout=20)
            if out.returncode and "No such container" not in out.stderr:
                self.errors_total += 1
                return False
            with self.lock:
                self.stops_total += 1
                self.running.pop(service, None)
                self.started_at.pop(service, None)
                self.last_used.pop(service, None)
            self._event("EXIT", service, {"action": "stopped", "container": name})
            return True
        except (OSError, subprocess.SubprocessError):
            self.errors_total += 1
            return False
        finally:
            with self.lock:
                self.stopping.discard(service)

    def status(self) -> list[dict]:
        with self.lock:
            return self._status()

    def _status(self) -> list[dict]:
        out = []
        for service, d in self.defs.items():
            ep = self.running.get(service) or {}
            running = bool(ep)
            out.append({
                "service": service, "container": self._name(service),
                "image": d.get("image", ""), "running": running,
                "enabled": self.enabled_for(service),
                "connections": self.connections.get(service, 0),
                "ports": d.get("ports") or [p for p, key in self.port_map.items() if key == service],
                "ttl": d.get("ttl", self.default_ttl),
                "retry_in": max(0, round(self.retry_at.get(service, 0) - time.monotonic())),
                "pinned": service in self.pinned or bool(d.get("pinned")),
                "last_used": self.last_used.get(service, 0),
                "endpoint": f"{ep.get('host', '')}:{ep.get('port', '')}" if ep else "",
                "container_port": d.get("container_port"),
            })
        return out

    def stats(self) -> dict:
        with self.lock:
            return {"running": len(self.running),
                    "pinned": len(self.pinned | {s for s, d in self.defs.items() if d.get("pinned")}),
                    "starts_total": self.starts_total,
                    "stops_total": self.stops_total,
                    "errors_total": self.errors_total,
                    "services": self.status()}

    # ---- hot ports -------------------------------------------------------
    def hot_ports(self, limit: int = 20) -> list[dict]:
        try:
            rows = self.core.reader.q(
                "SELECT dest_port, service_id, COUNT(*) n, "
                "COUNT(DISTINCT source_ip) ips FROM sessions "
                "WHERE started > ? GROUP BY dest_port, service_id "
                "ORDER BY n DESC LIMIT 200", (now() - 86400,))
        except Exception:
            rows = []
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
        status = {x["service"]: x for x in self.status()}
        out = []
        try:
            cat = self.core.port_catalog
        except Exception:
            cat = None
        for p, a in sorted(agg.items(), key=lambda kv: -kv[1]["hits"])[:limit]:
            info = cat.lookup(p) if cat else {"service": "", "software": None}
            service = next((self.resolve(p, cand) for cand in
                            (a.get("observed_service", ""), info.get("service", ""))
                            if self.enabled_for(cand, p)), "")
            st = status.get(service)
            out.append({**{k: v for k, v in a.items() if k != "_best"},
                        "service": info.get("service", ""),
                        "software": info.get("software"),
                        "backend": f"dynamic-real:{service}" if st else "simulated",
                        "pinned": bool(st and st.get("pinned"))})
        return out

    # ---- background ------------------------------------------------------
    def _pin_hot_services(self):
        # Explicitly pinned definitions are always-on.
        with self.lock:
            entries = list(self.defs.items())
        for s, d in entries:
            if d.get("pinned") and d.get("enabled", True):
                self.pinned.add(s)
                try:
                    self.ensure(s)
                except Exception:
                    pass
        if not self.pin_hot:
            return
        try:
            hot = self.hot_ports(50)
        except Exception:
            return
        seen = []
        for h in hot:
            service = self.resolve(h["port"], h.get("observed_service", ""))
            if (service not in seen and service not in self.pinned
                    and self.enabled_for(service, h["port"]) and not self.defs[service].get("ports")):
                seen.append(service)
        for s in seen[:max(0, self.max_pinned - len(self.pinned))]:
            self.pinned.add(s)
            try:
                self.ensure(s)
            except Exception:
                pass
        self._event("PROBE", "scheduler",
                    {"action": "hot_pinned", "services": sorted(self.pinned)})

    def _sweep(self):
        while not self._stop.is_set():
            try:
                nowt = time.time()
                with self.lock:
                    services = list(self.running)
                for service in services:
                    d = self.defs.get(service, {})
                    reset_interval = float(d.get("reset_interval", 0) or 0)
                    if reset_interval > 0:
                        age = nowt - self.started_at.get(service, nowt)
                        if age >= reset_interval:
                            self._event("PROBE", service,
                                        {"action": "scheduled_reset",
                                         "age_seconds": int(age)})
                            if not self.stop(service):
                                continue
                            if service in self.pinned or d.get("pinned"):
                                try:
                                    self.ensure(service)
                                except Exception:
                                    pass
                            continue
                    ttl = float(d.get("ttl", self.default_ttl))
                    pinned = service in self.pinned or d.get("pinned")
                    if not pinned and nowt - self.last_used.get(service, 0) > ttl:
                        self.stop(service)
            except Exception:
                log.exception("dynamic backend sweep failed")
            self._stop.wait(self.policy["sweep_interval"])

    def start(self):
        if not self.enabled:
            return
        self._thread = threading.Thread(target=self._sweep,
                                        name="hp-dyn-sweep", daemon=True)
        self._thread.start()
        threading.Thread(target=self._pin_hot_services,
                         name="hp-dyn-pin", daemon=True).start()

    def stop_all(self):
        self._stop.set()
        with self.lock:
            ephemeral = [key for key in self.running if self.defs[key].get("profile")]
        for key in ephemeral:
            self.stop(key)
