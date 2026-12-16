"""Session lifecycle, limits and event emission."""
from __future__ import annotations

import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import TYPE_CHECKING

from .guard_log import note
from .event_context import SessionActivity
from .guards import busy
from .util import campaign_id, event_id, iso, now, rand_id

if TYPE_CHECKING:  # pragma: no cover
    from .core import Core
    from .persona import Persona

PHASE = {
    "MC_ACTIVITY": "interaction", "HTTP_RESULT": "interaction",
    "RECON": "recon", "PROBE": "recon", "CONNECT": "recon",
    "AUTH": "access", "ACCESS": "access", "EXEC": "execution",
    "PRIVILEGE": "privilege", "PERSISTENCE": "persistence",
    "FILE": "collection", "NETWORK": "command", "LATERAL": "lateral",
    "EXFILTRATION": "exfiltration", "IMPACT": "impact",
    "DECEPTION": "deception", "EXIT": "end", "UPLOAD": "collection",
    "DOWNLOAD": "exfiltration", "ERROR": "other",
}


class Session:
    def __init__(self, core: "Core", source_ip: str, source_port: int, dest_port: int,
                 protocol: str, service: str, persona: "Persona"):
        self.core = core
        self.id = rand_id("ses_", 20)
        self.campaign = campaign_id(source_ip)
        self.source_ip = source_ip
        self.source_port = source_port
        self.dest_port = dest_port
        self.protocol = protocol
        self.service = service
        self.persona = persona
        self.started = now()
        self.last_activity = self.started
        self.seq = 0
        self.event_count = 0
        self.auth_ok = 0
        self.auth_fail = 0
        self.cmd_count = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.client_fp = ""
        self.activity = SessionActivity()
        limits = getattr(getattr(core, "settings", None), "limits", {})
        self.byte_limit = max(1024, int(limits.get("session_bytes", 8388608)))
        self.event_limit = max(16, int(limits.get("session_events", 4096)))
        self.age_limit = max(10, int(limits.get("session_seconds", 900)))
        self.meta: dict = {}
        self.closed = False
        self._upsert()

    # ---- plumbing --------------------------------------------------------
    def _upsert(self):
        self.core.bus.upsert_session({
            "session_id": self.id, "campaign_id": self.campaign,
            "source_ip": self.source_ip, "source_port": self.source_port,
            "dest_port": self.dest_port, "protocol": self.protocol,
            "service_id": self.service, "persona_id": self.persona.id,
            "started": self.started, "ended": None if not self.closed else now(),
            "status": "closed" if self.closed else "active",
            "event_count": self.event_count, "auth_ok": self.auth_ok,
            "auth_fail": self.auth_fail, "cmd_count": self.cmd_count,
            "bytes_in": self.bytes_in, "bytes_out": self.bytes_out,
            "client_fp": self.client_fp, "meta": {**self.meta, "activity": self.activity.snapshot()},
        })

    @property
    def exhausted(self):
        return (self.event_count >= self.event_limit or self.bytes_in+self.bytes_out >= self.byte_limit
                or self.activity.age() >= self.age_limit*1000 or busy(self.core))

    def touch(self):
        self.last_activity = now()

    def add_bytes(self, inb: int = 0, outb: int = 0):
        self.activity.transfer(inb, outb)
        self.bytes_in += inb
        self.bytes_out += outb

    def emit(self, event_type: str, data: dict | None = None, *, service: str | None = None,
             phase: str | None = None, origin: str = "SIMULATED", confidence: float = 0.9,
             parent: str | None = None) -> str:
        terminal = event_type == "EXIT" or (event_type == "MC_ACTIVITY" and (data or {}).get("action") == "end")
        if not terminal and (self.closed or self.event_count >= self.event_limit):
            return ""
        self.seq += 1
        self.event_count += 1
        evt = {
            "event_id": event_id(), "ts": now(), "ts_iso": iso(),
            "session_id": self.id, "campaign_id": self.campaign,
            "source_ip": self.source_ip, "source_port": self.source_port,
            "dest_port": self.dest_port, "protocol": self.protocol,
            "service_id": service or self.service,
            "persona_id": self.persona.id, "host_id": self.persona.hostname,
            "event_type": event_type,
            "phase": phase or PHASE.get(event_type, "other"),
            "origin": origin, "confidence": confidence, "seq": self.seq,
            "parent_event_id": parent,
            "data": data or {},
        }
        self.touch()
        evt["context"] = self.activity.observe(self, evt)
        return self.core.bus.emit(evt)

    # ---- semantic helpers ------------------------------------------------
    def probe(self, detail: str, **extra):
        return self.emit("PROBE", {"detail": detail, **extra})

    def auth(self, username: str, password: str, success: bool, *,
             service: str | None = None, credential_type: str = "password",
             extra: dict | None = None) -> dict | None:
        service = service or self.service
        row = self.core.creds.capture(
            username=username, password=password, service=service,
            session_id=self.id, campaign_id=self.campaign, source_ip=self.source_ip,
            credential_type=credential_type, meta={"dest_port": self.dest_port})
        if success:
            self.auth_ok += 1
        else:
            self.auth_fail += 1
        fp = ((row or {}).get("password_hmac") or "") if row else ""
        data = {
            "username": username, "success": success, "service": service,
            "credential_type": credential_type,
            "credential_id": row["credential_id"] if row else None,
            "password_fingerprint": fp[:16],
            "password_present": bool(password),
        }
        if extra:
            data.update(extra)
        self.emit("AUTH", data)
        if row and password:
            self._check_honeytoken(username, password, service)
        return row

    def login(self, username: str, password: str, *, service: str | None = None,
              credential_type: str = "password", extra: dict | None = None) -> bool:
        """Record an interactive login attempt and return the simulated verdict.

        Every attempt is independently accepted with the configured probability
        (``auth.success_probability``, optionally overridden per service), so a
        brute-force client sees a realistic mix of failures and occasional
        successes instead of an always-open door. Honeytoken credentials always
        succeed when ``auth.honeytoken_always_succeeds`` is enabled so decoy
        reuse remains detectable.
        """
        service = service or self.service
        row = self.core.creds.capture(
            username=username, password=password, service=service,
            session_id=self.id, campaign_id=self.campaign, source_ip=self.source_ip,
            credential_type=credential_type, meta={"dest_port": self.dest_port})
        match = self._find_honeytoken(username, password)
        fp = ((row or {}).get("password_hmac") or "") if row else ""
        cfg = self.core.settings.get("auth", {}) or {}
        lock_state = ""
        allowed = True
        if (not match and fp
                and credential_type not in ("ssh_publickey", "rdp_cookie",
                                            "vnc_des_response", "ntlm", "sip_uri")
                and cfg.get("single_password_per_ip_service", True)):
            allowed, lock_state = self.core.password_bindings.check(
                self.source_ip, service, fp, username)
        if not allowed:
            success, decision, probability = False, "password_locked", 0.0
        else:
            success, decision, probability = self._login_verdict(
                service, password, credential_type, bool(match))
        if success:
            self.auth_ok += 1
        else:
            self.auth_fail += 1
        data = {
            "username": username, "success": success, "service": service,
            "credential_type": credential_type,
            "credential_id": row["credential_id"] if row else None,
            "password_fingerprint": fp[:16],
            "password_present": bool(password),
            "auth_decision": decision, "auth_probability": probability,
        }
        if lock_state:
            data["password_lock"] = lock_state
        if extra:
            data.update(extra)
        self.emit("AUTH", data)
        if match:
            self._trigger_honeytoken(match, username, service)
        return success

    def simulated_login(self, service: str, present: bool, credential_type: str = "password") -> bool:
        """Apply the simulator policy without receiving or persisting any credentials."""
        success, decision, probability = self._login_verdict(
            service, "present" if present else "", credential_type, False)
        if success:
            self.auth_ok += 1
        else:
            self.auth_fail += 1
        self.emit("AUTH", {"service": service, "success": success,
                           "credential_type": credential_type, "password_present": bool(present),
                           "auth_decision": decision, "auth_probability": probability,
                           "metadata_only": True}, service=service)
        return success

    def _login_verdict(self, service: str, password: str, credential_type: str,
                       honeytoken: bool) -> tuple[bool, str, float]:
        cfg = self.core.settings.get("auth", {}) or {}
        per = cfg.get("per_service", {}) or {}
        try:
            probability = float(per.get(service, cfg.get("success_probability", 0.35)))
        except (TypeError, ValueError):
            probability = 0.35
        probability = max(0.0, min(1.0, probability))
        if honeytoken and cfg.get("honeytoken_always_succeeds", True):
            return True, "honeytoken", 1.0
        if credential_type == "password" and not password:
            return False, "empty_password", probability
        if probability >= 1.0:
            return True, "always", 1.0
        if probability <= 0.0:
            return False, "never", 0.0
        roll = secrets.randbelow(10_000) / 10_000.0
        if roll < probability:
            return True, "random_success", probability
        return False, "random_failure", probability

    def _find_honeytoken(self, username: str, password: str) -> dict | None:
        candidates = self.core.creds.synthetic_candidates(password)
        if not candidates:
            return None
        match = None
        for c in candidates:
            if c["username"].lower() == (username or "").lower():
                match = c
                break
        if match is None and len(candidates) == 1:
            match = candidates[0]
        return match

    def _check_honeytoken(self, username: str, password: str, service: str):
        match = self._find_honeytoken(username, password)
        if match is None:
            return
        self._trigger_honeytoken(match, username, service)

    def _trigger_honeytoken(self, match: dict, username: str, service: str):
        self.emit("DECEPTION", {
            "kind": "credential_reuse", "lure_id": match["lure_id"],
            "decoy_path": match["path"], "synthetic_username": match["username"],
            "attempted_username": username, "service": service,
            "credential_id": match["credential_id"], "confidence": 0.95,
        }, confidence=0.95)
        self.core.bus.decoy_trigger(match["lure_id"], self.id, self.source_ip,
                                    "credential_use", {"service": service, "username": username})

    def file_access(self, path: str, action: str, *, lure_id: str | None = None,
                    size: int = 0, content_sha256: str | None = None):
        data = {"path": path, "action": action, "size": size}
        if content_sha256:
            data["sha256"] = content_sha256
        if lure_id:
            data["lure_id"] = lure_id
            self.emit("DECEPTION", {"kind": "decoy_file", "action": action, "path": path,
                                    "lure_id": lure_id}, confidence=0.95)
            self.core.bus.decoy_trigger(lure_id, self.id, self.source_ip, action,
                                        {"path": path, "size": size})
        return self.emit("FILE", data)

    def command(self, cmd: str, output: str, attack_id: str | None = None):
        self.cmd_count += 1
        self.core.bus.command(self.id, cmd, output, attack_id)
        eid = self.emit("EXEC", {"cmd": cmd, "output": output,
                                 "output_preview": output[:600], "attack_id": attack_id})
        if attack_id in ("T1485", "T1490"):
            self.emit("IMPACT", {"cmd": cmd, "attack_id": attack_id})
        if attack_id == "T1560.001" or re.search(
                r"(scp\s+\S+\s+\S+@|rsync\s+.*@|curl\s+.*(-F|--form|-T|--upload-file)|"
                r"wget\s+.*--post|base64\s+-w?\s*0?.*\|\s*(curl|nc)\b)", cmd):
            self.emit("EXFILTRATION", {"cmd": cmd})
        return eid

    def upload(self, filename: str, data: bytes, sha256: str, stored_ref: str, meta: dict | None = None):
        meta = dict(meta or {})
        try:
            from .forensics import analyze_upload
            if len(data) <= 65536:
                meta["analysis"] = analyze_upload(data, filename, meta)
            else:
                note(self.core, "analysis_skipped", self.protocol, self.dest_port)
                meta["analysis"] = {"skipped": "size_limit", "size": len(data)}
        except Exception as exc:
            meta["analysis_error"] = str(exc)
        up = {
            "upload_id": rand_id("upl_", 16), "session_id": self.id, "filename": filename,
            "size": len(data), "sha256": sha256, "stored_ref": stored_ref,
            "created": now(), "source_ip": self.source_ip, "service_id": self.service,
            "meta": meta,
        }
        self.core.bus.upload(up)
        return self.emit("UPLOAD", {"filename": filename, "size": len(data),
                                    "sha256": sha256, "upload_id": up["upload_id"]})

    def close(self, reason: str = "closed"):
        if self.closed:
            return
        if self.exhausted and reason in ("closed", "handler_end", "ssh_disconnect"):
            reason = "resource_limit"
        if reason == "resource_limit":
            cause = ("session_events" if self.event_count >= self.event_limit else
                     "session_bytes" if self.bytes_in+self.bytes_out >= self.byte_limit else
                     "session_seconds" if self.activity.age() >= self.age_limit*1000 else
                     "session_pressure")
            note(self.core, cause, self.protocol, self.dest_port)
        self.closed = True
        if getattr(self, "_mc_trace", None) is not None:
            from .mc_activity import finish
            finish(self, reason)
        self.activity.end_reason = reason if reason in (
            "closed", "handler_end", "error", "cancelled", "idle_timeout", "udp_idle",
            "shutdown", "resource_limit", "real-backend", "ssh_disconnect", "timeout", "disconnect") else "other"
        self.emit("EXIT", {"reason": reason, "duration_ms": self.activity.age(),
                           "bytes_in": self.bytes_in, "bytes_out": self.bytes_out,
                           "reads": self.activity.reads, "writes": self.activity.writes,
                           "max_gap_ms": self.activity.max_gap, "events_before_exit": self.event_count})
        self._upsert()


class SessionManager:
    def __init__(self, core: "Core"):
        self.core = core
        self.active: dict[str, Session] = {}
        self.lock = threading.Lock()
        self.active_by_ip: dict[str, int] = defaultdict(int)
        self.rate: dict[str, deque] = defaultdict(deque)
        self.port_rate: dict[tuple, deque] = defaultdict(deque)
        self.reject_stats: dict[tuple, int] = defaultdict(int)
        self._last_reject_flush = now()
        self.key_limit = max(128, int(core.settings.limits.get("rate_keys", 16384)))
        self.rejected = 0
        self.total = 0

    def _rate_ok(self, ip: str) -> bool:
        lim = self.core.settings.limits
        window = 60.0
        max_events = int(lim.get("per_ip_rate", 30))
        if ip not in self.rate and len(self.rate) >= self.key_limit:
            return False
        dq = self.rate[ip]
        t = now()
        while dq and t - dq[0] > window:
            dq.popleft()
        if len(dq) >= max_events:
            return False
        dq.append(t)
        return True

    def _port_rate_ok(self, ip: str, port: int) -> bool:
        lim = self.core.settings.limits
        limit = int(lim.get("per_ip_port_rate", 30))
        if limit <= 0:
            return True
        if (ip, int(port)) not in self.port_rate and len(self.port_rate) >= self.key_limit:
            return False
        dq = self.port_rate[(ip, int(port))]
        t = now()
        while dq and t - dq[0] > 60:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(t)
        return True

    def new_session(self, source_ip: str, source_port: int, dest_port: int, protocol: str,
                    service: str, persona: "Persona", client_fp: str = "") -> Session | None:
        lim = self.core.settings.limits
        with self.lock:
            paused = busy(self.core)
            if paused or len(self.active) >= int(lim.get("global_sessions", 300)):
                note(self.core, "admission" if paused else "global_limit", protocol, dest_port)
                self.rejected += 1
                return None
            if self.active_by_ip.get(source_ip, 0) >= int(lim.get("per_ip_sessions", 40)):
                note(self.core, "peer_limit", protocol, dest_port)
                self.rejected += 1
                return None
            if not self._rate_ok(source_ip) or not self._port_rate_ok(source_ip, dest_port):
                note(self.core, "peer_rate", protocol, dest_port)
                self.rejected += 1
                key = (source_ip, dest_port, service, protocol)
                if key in self.reject_stats or len(self.reject_stats) < min(self.key_limit, 1024):
                    self.reject_stats[key] += 1
                return None
            s = Session(self.core, source_ip, source_port, dest_port, protocol, service, persona)
            s.client_fp = client_fp
            self.active[s.id] = s
            self.active_by_ip[source_ip] += 1
            self.total += 1
        return s

    def end(self, session: Session, reason: str = "closed"):
        with self.lock:
            if session.id in self.active:
                del self.active[session.id]
                self.active_by_ip[session.source_ip] -= 1
                if self.active_by_ip[session.source_ip] <= 0:
                    self.active_by_ip.pop(session.source_ip, None)
        session.close(reason)

    def sweep(self):
        timeout = float(self.core.settings.limits.get("idle_timeout", 180))
        t = now()
        if t - self._last_reject_flush >= 60:
            self._last_reject_flush = t
            with self.lock:
                stats, self.reject_stats = self.reject_stats, defaultdict(int)
            for (ip, port, svc, proto), count in stats.items():
                if not count:
                    continue
                persona = self.core.persona_for(ip)
                self.core.bus.emit({
                    "event_id": event_id(), "ts": now(), "ts_iso": iso(),
                    "session_id": None, "campaign_id": campaign_id(ip),
                    "source_ip": ip, "source_port": 0, "dest_port": port,
                    "protocol": proto, "service_id": svc, "persona_id": persona.id,
                    "host_id": persona.hostname, "event_type": "PROBE",
                    "phase": "recon", "origin": "INFERRED", "confidence": 0.7,
                    "seq": 0, "parent_event_id": None,
                    "data": {"detail": "rate_limited", "count": count,
                             "window_seconds": 60},
                })
        with self.lock:
            for cache in (self.port_rate, self.rate):
                for key, dq in list(cache.items()):
                    if not dq or t - dq[-1] > 60:
                        cache.pop(key, None)
            active = list(self.active.values())
        for s in active:
            if s.exhausted:
                self.end(s, "resource_limit")
            elif t - s.last_activity > timeout:
                self.end(s, "idle_timeout")
        # periodic upsert keeps dashboard live counters fresh
        for s in active:
            if not s.closed and int(t) % 30 < 2:
                s._upsert()

    def close_all(self):
        for s in list(self.active.values()):
            self.end(s, "shutdown")

    def counts(self) -> dict:
        with self.lock:
            return {"active": len(self.active), "rejected": self.rejected, "total": self.total,
                    "by_ip": dict(self.active_by_ip)}
