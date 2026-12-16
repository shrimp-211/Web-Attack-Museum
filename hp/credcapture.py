"""Ingest credential attempts captured by real dynamic backends.

SSH/FTP backends run a PAM hook that appends JSON lines to a shared host
directory.  This collector tails that file, stores every attempt in the CBPI
credential store (encrypted, with HMAC fingerprint) and emits an AUTH event so
the console and evidence bundle see attempts made against real services.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path

from .guard_log import note
from .util import campaign_id, event_id, iso, now

log = logging.getLogger("hp.credcapture")


class DynamicAuthCollector(threading.Thread):
    def __init__(self, core):
        super().__init__(name="hp-dynamic-auth", daemon=True)
        self.core = core
        cfg = core.settings.get("dynamic_backends", {}) or {}
        self.path = Path(cfg.get("auth_log", "/var/lib/hp-dynamic-auth/auth.jsonl"))
        self.stop_event = threading.Event()
        # Read the existing log from the beginning so attempts captured while
        # hp-core was restarting are not lost.  The in-memory `seen` set
        # suppresses duplicates within one process.
        self.offset = 0
        self.seen: set[int] = set()

    def run(self):
        # Bound line length and per-pass work even for an existing large log.
        while not self.stop_event.is_set():
            try:
                if not self.path.exists():
                    if self.path.parent.exists():
                        self.offset = 0
                    self.stop_event.wait(2)
                    continue
                st = self.path.stat()
                if st.st_size < self.offset:
                    self.offset = 0
                with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(self.offset)
                    for _ in range(256):
                        if self.stop_event.is_set() or getattr(self.core.bus, "pressured", False) is True:
                            break
                        line = fh.readline(65537)
                        if len(line) > 65536:
                            while line and not line.endswith("\n") and not self.stop_event.is_set():
                                line = fh.readline(65537)
                            self.offset = fh.tell()
                            self.core.bus.dropped += 1
                            note(self.core, "log_line")
                            continue
                        if not line:
                            break
                        self.offset = fh.tell()
                        self._handle_line(line)
                self.stop_event.wait(1)
            except Exception as exc:
                log.warning("dynamic auth tail failed: %s", exc)
                self.stop_event.wait(3)

    def _handle_line(self, line: str):
        line = (line or "").strip()
        if not line or hash(line) in self.seen:
            return
        try:
            obj = json.loads(line)
        except Exception:
            return
        if not isinstance(obj, dict):
            return
        username = str(obj.get("username", ""))
        password = str(obj.get("password", ""))
        service = str(obj.get("service", "")).strip() or "real-service"
        src = str(obj.get("src", "") or obj.get("ip", ""))
        if not username and not password:
            return
        # Keep a bounded in-memory dedupe set for at-least-once file tails.
        if len(self.seen) > 50000:
            self.seen.clear()
        self.seen.add(hash(line))
        try:
            self.core.creds.capture(
                username=username, password=password, service=service,
                session_id=None, campaign_id=campaign_id(src) if src else None,
                source_ip=src or None, credential_type="password",
                meta={"via": "pam", "backend": "dynamic", "container": obj.get("container", "")})
        except Exception as exc:
            log.debug("capture failed: %s", exc)
        try:
            self.core.bus.emit({
                "event_id": event_id(), "ts": now(), "ts_iso": iso(),
                "session_id": None,
                "campaign_id": campaign_id(src) if src else "cmp_dynamic",
                "source_ip": src, "source_port": 0, "dest_port": 0,
                "protocol": "tcp", "service_id": service,
                "persona_id": "DYNAMIC", "host_id": "dynamic-backend",
                "event_type": "AUTH", "phase": "access", "origin": "REAL",
                "confidence": 1.0, "seq": 0, "parent_event_id": None,
                "data": {"username": username, "password_present": bool(password),
                         "success": None, "result": "pam_captured",
                         "via": "pam", "service": service,
                         "container": obj.get("container", "")},
            })
        except Exception:
            pass
