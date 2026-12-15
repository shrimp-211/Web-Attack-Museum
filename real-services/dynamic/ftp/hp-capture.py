#!/usr/bin/env python3
"""PAM hook: append FTP login attempts to the shared honeypot JSONL."""
import json
import os
import sys
import time

try:
    password = sys.stdin.buffer.read().decode("utf-8", "replace")
except Exception:
    password = ""
record = {
    "ts": time.time(),
    "service": "ftp",
    "username": os.environ.get("PAM_USER", ""),
    "password": password,
    "src": os.environ.get("PAM_RHOST", ""),
    "pam_service": os.environ.get("PAM_SERVICE", ""),
}
try:
    path = "/var/log/hp-auth/auth.jsonl"
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8"))
    finally:
        os.close(fd)
except Exception:
    pass
sys.exit(0)
