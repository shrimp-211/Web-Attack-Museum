"""Shared helpers for the honeypot."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import random
import secrets
import socket
import string
import struct
import time
import uuid
from datetime import datetime, timezone

UTC = timezone.utc


def now() -> float:
    return time.time()


def iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts if ts is not None else time.time(), UTC).isoformat(timespec="milliseconds")


def rand_id(prefix: str, n: int = 12) -> str:
    return prefix + secrets.token_hex(n // 2)


def event_id() -> str:
    return "evt_" + uuid.uuid4().hex


def session_id() -> str:
    return "ses_" + uuid.uuid4().hex[:20]


def campaign_id(source_ip: str) -> str:
    # Design note: IP alone is a weak link. We keep it as a *candidate*
    # campaign with low confidence; analyzer can merge stronger evidence.
    digest = hashlib.sha1(source_ip.encode("utf-8")).hexdigest()[:16]
    return "cmp_" + digest


def canonical(data: dict) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def ct_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def random_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*_-+"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0:
            return f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}PB"


def parse_kv_lines(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def get_original_dst(sock: socket.socket) -> tuple[str, int] | None:
    """SO_ORIGINAL_DST for a NAT'ed (REDIRECT) TCP socket, IPv4."""
    try:
        raw = sock.getsockopt(socket.SOL_IP, 80, 16)
        if len(raw) < 8:
            return None
        port = struct.unpack("!H", raw[2:4])[0]
        ip = socket.inet_ntoa(raw[4:8])
        if port == 0 or ip == "0.0.0.0":
            return None
        return ip, port
    except OSError:
        return None


def sock_peer(writer) -> tuple[str, int]:
    peer = writer.get_extra_info("peername")
    if isinstance(peer, tuple) and len(peer) >= 2:
        return str(peer[0]), int(peer[1])
    return "0.0.0.0", 0


def sanitize_filename(name: str, default: str = "upload.bin") -> str:
    name = os.path.basename(name or "")
    keep = string.ascii_letters + string.digits + "._- ()[]"
    cleaned = "".join(c for c in name if c in keep).strip(" .")
    return cleaned[:120] or default


def fingerprint(data: bytes, n: int = 16) -> str:
    return hashlib.sha256(data).hexdigest()[:n]


def jitter(base: float, spread: float = 0.2) -> float:
    return max(0.0, base * (1.0 + random.uniform(-spread, spread)))
