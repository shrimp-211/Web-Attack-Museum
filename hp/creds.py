"""CBPI-lite: encrypted credential capture, HMAC fingerprints, honeytoken matching."""
from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .bus import EventBus
from .util import hmac_hex, rand_id, sha256_hex


class CredStore:
    def __init__(self, paths, bus: EventBus, personas: list):
        self.paths = paths
        self.bus = bus
        self.personas = personas
        self.keydir: Path = paths.keys
        self.keydir.mkdir(parents=True, exist_ok=True)
        self.cred_dir: Path = paths.creds
        self.cred_dir.mkdir(parents=True, exist_ok=True)
        self._enc_key = self._load_or_create("cred.key", 32)
        self._hmac_key = self._load_or_create("hmac.key", 32)
        self._aes = AESGCM(self._enc_key)
        self.synthetic_by_hmac: dict[str, list[dict]] = {}
        self.synthetic_by_lure: dict[str, list[dict]] = {}
        self._synthetic_rows: list[dict] = []

    def _load_or_create(self, name: str, size: int) -> bytes:
        p = self.keydir / name
        if p.exists():
            data = p.read_bytes()
            if len(data) == size:
                return data
        data = secrets.token_bytes(size)
        p.write_bytes(data)
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return data

    # ---- synthetic / honeytoken registry --------------------------------
    def register_personas(self):
        for p in self.personas:
            for decoy in p.decoys:
                self.register_decoy(p, decoy)

    def register_decoy(self, persona, decoy):
        for c in decoy.credentials:
            if not c.get("password"):
                continue
            cid = "crd_" + sha256_hex(f"{decoy.lure_id}|{c['username']}|{c['service']}".encode())[:20]
            fp = hmac_hex(self._hmac_key, c["password"].encode())
            row = {
                "credential_id": cid,
                "session_id": None,
                "campaign_id": None,
                "source_ip": None,
                "username": c["username"],
                "service_id": c["service"],
                "credential_type": "password",
                "capture_ts": time.time(),
                "source_event_id": None,
                "password_hmac": fp,
                "encrypted_ref": self._write_payload(cid, {
                    "username": c["username"], "password": c["password"],
                    "synthetic": True, "lure_id": decoy.lure_id,
                }),
                "synthetic": 1,
                "source_lure": decoy.lure_id,
                "meta": {"host": c.get("host"), "path": decoy.path,
                         "description": decoy.description},
            }
            self.bus.insert_credential(row)
            idx = {"credential_id": cid, "username": c["username"],
                   "service": c["service"], "host": c.get("host"),
                   "lure_id": decoy.lure_id, "path": decoy.path,
                   "password": c["password"]}
            self.synthetic_by_hmac.setdefault(fp, []).append(idx)
            self.synthetic_by_lure.setdefault(decoy.lure_id, []).append(idx)
            self._synthetic_rows.append(row)
        self.bus.submit({"kind": "decoy", "row": {
            "lure_id": decoy.lure_id, "persona_id": persona.id, "path": decoy.path,
            "kind": decoy.kind, "description": decoy.description,
            "created": time.time()}})

    def _write_payload(self, credential_id: str, payload: dict) -> str:
        nonce = secrets.token_bytes(12)
        blob = nonce + self._aes.encrypt(nonce, json.dumps(payload, ensure_ascii=False).encode(), None)
        path = self.cred_dir / f"{credential_id}.bin"
        path.write_bytes(blob)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return str(path)

    def read_payload(self, credential_id: str) -> dict | None:
        path = self.cred_dir / f"{credential_id}.bin"
        if not path.exists():
            return None
        blob = path.read_bytes()
        try:
            data = self._aes.decrypt(blob[:12], blob[12:], None)
            return json.loads(data.decode("utf-8"))
        except Exception:
            return None

    # ---- capture ---------------------------------------------------------
    def capture(self, *, username: str, password: str, service: str,
                session_id: str | None, campaign_id: str | None, source_ip: str | None,
                credential_type: str = "password", source_event: str | None = None,
                meta: dict | None = None) -> dict | None:
        password = password or ""
        username = username or ""
        if getattr(self.bus, "pressured", False) is True or not (username or password):
            return None
        cid = rand_id("crd_", 20)
        fp = hmac_hex(self._hmac_key, password.encode()) if password else None
        ref = self._write_payload(cid, {
            "username": username, "password": password,
            "service": service, "captured": time.time(), "synthetic": False,
        })
        row = {
            "credential_id": cid, "session_id": session_id, "campaign_id": campaign_id,
            "source_ip": source_ip, "username": username, "service_id": service,
            "credential_type": credential_type, "capture_ts": time.time(),
            "source_event_id": source_event, "password_hmac": fp,
            "encrypted_ref": ref, "synthetic": 0, "source_lure": None,
            "meta": meta or {},
        }
        self.bus.insert_credential(row)
        return row

    def match_synthetic(self, password: str) -> dict | None:
        if not password:
            return None
        fp = hmac_hex(self._hmac_key, password.encode())
        hits = self.synthetic_by_hmac.get(fp)
        if not hits:
            return None
        # prefer exact service match at call site; here return first with all candidates
        return hits[0] if len(hits) == 1 else {"multiple": hits}

    def synthetic_candidates(self, password: str) -> list[dict]:
        if not password:
            return []
        fp = hmac_hex(self._hmac_key, password.encode())
        return list(self.synthetic_by_hmac.get(fp, []))

    def reveal(self, credential_id: str, actor: str = "console") -> dict | None:
        payload = self.read_payload(credential_id)
        self.bus.audit(actor, "credential_reveal", credential_id)
        return payload

    def masked(self, cred_id: str, username: str, service: str, pa_hmac: str | None,
               meta: dict | None = None) -> dict:
        return {
            "credential_id": cred_id, "username": username, "service_id": service,
            "password_fingerprint": (pa_hmac or "")[:16],
            "masked": "********" if pa_hmac else "",
            "meta": meta or {},
        }
