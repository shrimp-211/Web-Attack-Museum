#!/usr/bin/env python3
"""PAM hook: append SSH/FTP login attempts to the shared honeypot JSONL.

Runs from pam_exec before pam_unix (optional), so a capture failure cannot
block authentication.  Only the honeypot container has the shared mount.
"""
import json
import os
import sys
import time

try:
    password = sys.stdin.buffer.read().decode("utf-8", "replace")
except Exception:
    password = ""
pam_service = os.environ.get("PAM_SERVICE", "")
service = "ftp" if pam_service == "vsftpd" else "ssh"
record = {
    "ts": time.time(),
    "service": service,
    "username": os.environ.get("PAM_USER", ""),
    "password": password,
    "src": os.environ.get("PAM_RHOST", ""),
    "pam_service": pam_service,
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
