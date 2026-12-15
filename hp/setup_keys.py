"""Pre-generate SSH host keys and the TLS certificate (run at install time)."""
from __future__ import annotations

import os
from pathlib import Path

import paramiko

from .config import Paths
from .persona import build_personas


def main():
    paths = Paths()
    paths.ensure()
    cfg = paths.config / "personas.json"
    if not cfg.exists():
        fallback = Path(__file__).resolve().parent.parent / "config" / "personas.json"
        cfg = fallback
    personas = build_personas(cfg)
    for p in personas:
        path = paths.keys / f"ssh_host_{p.id}.key"
        if path.exists():
            print("exists:", path)
            continue
        key = paramiko.RSAKey.generate(2048)
        tmp = path.with_suffix(".tmp")
        key.write_private_key_file(str(tmp))
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        print("generated:", path)
    from .dispatcher import _ensure_tls_cert
    cert, keyfile = _ensure_tls_cert(paths)
    print("tls:", cert, keyfile)
    from .signing import ensure_keys
    key, pub = ensure_keys(paths)
    print("signing key:", paths.keys / "sign_ed25519.pem")


if __name__ == "__main__":
    main()
