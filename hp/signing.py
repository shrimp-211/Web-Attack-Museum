"""Ed25519 evidence signing helpers."""
from __future__ import annotations

import base64
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def ensure_keys(paths) -> tuple[Ed25519PrivateKey, str]:
    priv_path = Path(paths.keys) / "sign_ed25519.pem"
    pub_path = Path(paths.keys) / "sign_ed25519.pub.pem"
    if not priv_path.exists():
        key = Ed25519PrivateKey.generate()
        priv_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        pub_path.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
        try:
            os.chmod(priv_path, 0o600)
        except OSError:
            pass
    key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    pub = pub_path.read_text(encoding="utf-8")
    return key, pub


def sign(paths, data: bytes) -> tuple[str, str]:
    key, pub = ensure_keys(paths)
    sig = base64.b64encode(key.sign(data)).decode()
    return sig, pub
