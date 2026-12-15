"""Per-(source IP, service) single-password binding.

The first non-empty password seen for a given source IP and service becomes the
only password that service will ever evaluate for that source.  Any different
password is rejected before the random login policy runs.  Bindings are kept in
memory for fast checks and persisted in the ``auth_bindings`` SQLite table so
an attacker sees the same behavior across hp-core restarts.
"""
from __future__ import annotations

import threading


class PasswordBindings:
    def __init__(self, core):
        self.core = core
        self.lock = threading.Lock()
        self.map: dict[tuple[str, str], str] = {}
        try:
            rows = core.reader.q(
                "SELECT source_ip, service, password_hmac FROM auth_bindings")
            for r in rows:
                if r.get("source_ip") and r.get("password_hmac"):
                    self.map[(r["source_ip"], r["service"])] = r["password_hmac"]
        except Exception:
            pass

    def check(self, source_ip: str, service: str, password_hmac: str,
              username: str = "") -> tuple[bool, str]:
        """Return (allowed, state).

        state is one of: unbound (nothing checked), bound (first password just
        recorded), match (same password as bound), locked (different password).
        """
        if not source_ip or not password_hmac:
            return True, "unbound"
        key = (source_ip, service or "")
        with self.lock:
            current = self.map.get(key)
            if current is None:
                self.map[key] = password_hmac
                try:
                    self.core.bus.insert_auth_binding({
                        "source_ip": source_ip, "service": service or "",
                        "password_hmac": password_hmac, "username": username,
                    })
                except Exception:
                    pass
                return True, "bound"
            if current == password_hmac:
                return True, "match"
        return False, "locked"
