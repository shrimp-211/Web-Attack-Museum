"""Shared file policy for the console's evidence listing, downloads and verification."""
from __future__ import annotations

import hashlib
import heapq
import json
import os
import re
import stat
import zipfile
from pathlib import Path

REPORT_NAME = re.compile(r"evidence-[a-zA-Z0-9._-]{1,200}\.zip")


def list_reports(paths):
    def entries():
        for path in Path(paths.reports).glob("evidence-*.zip"):
            if not REPORT_NAME.fullmatch(path.name):
                continue
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode):
                yield {"name": path.name, "size": info.st_size, "mtime": info.st_mtime}

    return heapq.nlargest(500, entries(), key=lambda row: row["mtime"])


def open_report(paths, name):
    """Return a regular file and its descriptor's size. The caller must close it."""
    if not REPORT_NAME.fullmatch(name):
        raise FileNotFoundError
    path = Path(paths.reports) / name
    expected = path.lstat()
    if not stat.S_ISREG(expected.st_mode):
        raise FileNotFoundError

    def opener(filename, flags):
        # Never wait on a FIFO or follow a replacement link on POSIX.
        return os.open(filename, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

    source = open(path, "rb", opener=opener)
    try:
        actual = os.fstat(source.fileno())
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(expected, actual):
            raise FileNotFoundError
        return source, actual.st_size
    except Exception:
        source.close()
        raise


def verify_report(paths, name: str) -> dict:
    try:
        source, size = open_report(paths, name)
    except OSError:
        return {"valid": False, "error": "not found"}
    with source:
        return _verify_archive(paths, source, size)


def _verify_archive(paths, source, size):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        # Trust only the local public key, never a key supplied by the archive.
        pub = (Path(paths.keys)/"sign_ed25519.pub.pem").read_bytes()
        key = serialization.load_pem_public_key(pub)
        if not isinstance(key, Ed25519PublicKey) or size > 128*1024*1024:
            raise ValueError()
        with zipfile.ZipFile(source) as z:
            names = set(z.namelist())
            if (len(names) != len(z.infolist()) or len(names) > 8192
                    or sum(i.file_size for i in z.infolist()) > 128*1024*1024
                    or z.getinfo("manifest.json").file_size > 2*1024*1024
                    or z.getinfo("manifest.sig").file_size != 64
                    or z.getinfo("public_key.pem").file_size != len(pub)
                    or z.read("public_key.pem") != pub):
                raise ValueError()
            data = json.loads(z.read("manifest.json"))
            key.verify(z.read("manifest.sig"), json.dumps(data, sort_keys=True, separators=(",", ":")).encode())
            if not isinstance(data, dict) or set(data) != names - {
                    "manifest.json", "manifest.sig", "public_key.pem", "signature.json"}:
                raise ValueError()
            for entry, expected in data.items():
                digest = hashlib.sha256()
                with z.open(entry) as src:
                    for block in iter(lambda: src.read(65536), b""):
                        digest.update(block)
                if digest.hexdigest() != expected:
                    raise ValueError()
        return {"valid": True, "entries": len(data), "signature": "Ed25519"}
    except Exception:
        return {"valid": False, "error": "signature, contents or size check failed"}
