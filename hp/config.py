"""Configuration and path management."""
from __future__ import annotations

import copy
import json
import os
import secrets
import tempfile
import threading
from pathlib import Path

from . import backend_profiles

DEFAULTS = {
    "admin_ssh_port": 22,
    "tcp_proxy_port": 10101,
    "udp_proxy_port": 10102,
    "net_interface": "eth0",
    "public_ip": "203.0.113.10",
    "reserved_ports": [65530, 65531, 65532, 65533, 8099],
    "dedicated_app_ports": [49, 1433, 1521],
    "ssh_direct_ports": [2222, 830],
    "ftp_pasv_ports": [50000, 50100],
    "persona_pin": None,
    "limits": {
        "global_sessions": 500,
        "per_ip_sessions": 100,
        "idle_timeout": 180,
        "handshake_timeout": 25,
        "max_line": 8192,
        "max_http_body": 1048576,
        "session_seconds": 900,
        "session_bytes": 8388608,
        "session_events": 4096,
        "rate_keys": 16384,
        "udp_per_second": 1500,
        "guard_interval": 10,
        "queue_items": 8192,
        "queue_bytes": 33554432,
        "min_free_bytes": 536870912,
        "per_ip_rate": 240,
        "per_ip_port_rate": 30,
    },
    "web": {"host": "127.0.0.1", "port": 65531, "secure_cookie": False, "allow_query_login": False, "token": ""},
    "auth": {
        "success_probability": 0.35,
        "honeytoken_always_succeeds": True,
        "single_password_per_ip_service": True,
        "per_service": {},
    },
    "dynamic_backends": {
        "enabled": True,
        "max_running": 6,
        "max_pinned": 2,
        "pin_hot": True,
        "ttl": 1800,
        "start_timeout": 20,
        "auth_log": "/var/lib/hp-dynamic-auth/auth.jsonl",
        "auto_pull": False,
        **backend_profiles.defaults(),
    },
    # 0 means never purge or prune collected evidence.
    "capture": {"pcap": True, "full": True},
    "metrics_host": "127.0.0.1",
    "metrics_port": 9101,
    "dynamic_route_ttl": 300,
    "retention_days": 0,
    "maintenance_interval": 30,
    "env_type_rotation": True,
    "instance_id": "",
    "llm_unknown": {
        "enabled": True,
        "model": "gpt-4o-mini",
        "timeout": 6.0,
        "max_calls_per_minute": 10,
        "max_calls_per_day": 500,
        "max_response_bytes": 2048,
        "max_prefix_bytes": 256,
        "max_turns": 1,
        "allow_server_first": False,
        "offline_fallback": True,
        "cache_ttl": 86400,
    },
}


class Paths:
    def __init__(self, home: str | None = None, data: str | None = None):
        self.home = Path(home or os.environ.get("HP_HOME", "/opt/honeypot"))
        self.data = Path(data or os.environ.get("HP_DATA", "/var/lib/honeypot"))
        self.config = self.home / "config"
        self.events = self.data / "events"
        self.db = self.data / "data" / "hp.db"
        self.creds = self.data / "creds"
        self.keys = self.data / "keys"
        self.quarantine = self.data / "quarantine"
        # PCAP lives outside the 0700 data root so tcpdump's dropped user can
        # create files without weakening permissions on evidence/credentials.
        self.pcap = Path(os.environ.get("HP_PCAP_DIR", "/var/lib/hp-pcap"))
        self.reports = self.data / "reports"
        self.logs = self.data / "logs"

    def ensure(self):
        for p in (self.events, self.db.parent, self.creds, self.keys,
                  self.quarantine, self.pcap, self.reports, self.logs):
            p.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.data, 0o700)
            os.chmod(self.keys, 0o700)
        except OSError:
            pass


class Settings:
    def __init__(self, paths: Paths):
        self.paths = paths
        self.file = paths.config / "settings.json"
        self.lock = threading.RLock()
        self.raw = copy.deepcopy(DEFAULTS)
        self.load()

    def load(self):
        if self.file.exists():
            try:
                user = json.loads(self.file.read_text(encoding="utf-8"))
                self._merge(self.raw, user)
            except (OSError, ValueError, AttributeError) as exc:
                raise ValueError(f"Cannot load {self.file}") from exc
        dirty = False
        if not self.raw["web"].get("token"):
            self.raw["web"]["token"] = secrets.token_urlsafe(24)
            dirty = True
        if not self.raw.get("instance_id"):
            self.raw["instance_id"] = "inst_" + secrets.token_hex(8)
            dirty = True
        if dirty:
            self.save()
        # Normalize direct-SSH port list and make sure ints are ints.
        self.raw["ssh_direct_ports"] = sorted({int(p) for p in self.raw.get("ssh_direct_ports", [])})
        for key in ("admin_ssh_port", "tcp_proxy_port", "udp_proxy_port"):
            self.raw[key] = int(self.raw[key])

    def _merge(self, base: dict, extra: dict):
        for k, v in extra.items():
            if isinstance(v, dict) and isinstance(base.get(k), dict):
                self._merge(base[k], v)
            else:
                base[k] = v

    def save(self):
        with self.lock:
            self.file.parent.mkdir(parents=True, exist_ok=True)
            fd, name = tempfile.mkstemp(dir=self.file.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as out:
                    json.dump(self.raw, out, ensure_ascii=False, indent=2)
                os.replace(name, self.file)
            finally:
                Path(name).unlink(missing_ok=True)

    def __getitem__(self, key):
        return self.raw[key]

    def get(self, key, default=None):
        return self.raw.get(key, default)

    @property
    def limits(self) -> dict:
        return self.raw["limits"]

    @property
    def web_token(self) -> str:
        return self.raw["web"]["token"]


def load_settings() -> Settings:
    paths = Paths()
    paths.ensure()
    return Settings(paths)
