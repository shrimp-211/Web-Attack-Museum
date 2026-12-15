#!/usr/bin/env python3
"""Validate a disabled legacy inventory and optionally archive it as inert metadata."""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from hp.labpolicy import LABS, NETWORK, PORTS, restricted

INVENTORY = Path(__file__).with_name("backends.json")
KEY = "_lab_inventory"  # hp.dynbackends ignores keys beginning with '_'.
MAX_LABS = 4
MAX_MIB = 512


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate JSON key")
        result[k] = v
    return result


def parse(data: bytes) -> dict:
    raw = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(raw, dict):
        raise ValueError("JSON object required")
    json.dumps(raw, allow_nan=False)
    return raw


def load(path: Path) -> dict:
    return parse(path.read_bytes())


def check_inventory(raw: dict) -> None:
    if (set(raw) != {*LABS, "_comment", "port_map"} or raw["port_map"] != PORTS
            or not isinstance(raw["_comment"], str)):
        raise ValueError("unexpected inventory keys or historical port map")
    reviewed = []
    for name, (port, internal, repo) in LABS.items():
        d = raw[name]
        fields = {"enabled", "pinned", "read_only", "ports", "container_port", "repository",
                  "image", "network", "caps", "tmpfs", "memory", "cpus", "pids", "ttl",
                  "readiness_timeout"}
        if not isinstance(d, dict) or set(d) != fields:
            raise ValueError(f"{name}: unknown or missing fields")
        if (d["enabled"] is not False or d["pinned"] is not False or d["read_only"] is not True
                or d["caps"] != [] or d["ports"] != [port] or d["container_port"] != internal
                or d["network"] != NETWORK or d["repository"] != repo):
            raise ValueError(f"{name}: unsafe or mismatched profile")
        if d["image"] != "":
            if not re.fullmatch(re.escape(repo) + r"@sha256:[0-9a-f]{64}", str(d["image"])):
                raise ValueError(f"{name}: expected empty image or reviewed repository digest")
            reviewed.append(d)
        if (not isinstance(d["tmpfs"], list) or len(d["tmpfs"]) > 2
                or any(not re.fullmatch(r"/(tmp|run):rw,nosuid,nodev,noexec,size=(8|16|32)m", str(t))
                       for t in d["tmpfs"])):
            raise ValueError(f"{name}: unsafe tmpfs")
        if (not re.fullmatch(r"[1-9]\d{1,2}m", str(d["memory"])) or int(d["memory"][:-1]) > 384
                or not isinstance(d["cpus"], str) or not re.fullmatch(r"0\.(?:[1-3]\d|40)", d["cpus"])
                or any(type(d[k]) is not int or not 0 < d[k] <= limit
                       for k, limit in (("pids", 192), ("ttl", 1800), ("readiness_timeout", 120)))):
            raise ValueError(f"{name}: invalid resource or timeout bounds")
    if (len(reviewed) > MAX_LABS or sum(int(d["memory"][:-1]) for d in reviewed) > MAX_MIB
            or sum(int(d["cpus"][2:]) for d in reviewed) > 100
            or sum(d["pids"] for d in reviewed) > 512):
        raise ValueError("review set exceeds 4 labs / 512 MiB / 1 CPU / 512 PIDs")


def check_live(live: dict, inventory: dict) -> None:
    routes = live.get("port_map", {})
    if not isinstance(routes, dict):
        raise ValueError("invalid live port_map")
    for port, service in routes.items():
        if (not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535
                or not isinstance(service, str) or not service.strip()):
            raise ValueError("invalid live route")
        if port in PORTS or service.strip().lower().startswith("lab-"):
            raise ValueError(f"live route conflict at port {port}; review manually")
    for name, d in live.items():
        if name.startswith("_") or name == "port_map":
            continue
        if not isinstance(d, dict) or not isinstance(d.get("ports", []), list):
            raise ValueError("invalid live backend definition")
        if restricted(name, d):
            raise ValueError("live lab definition, image, network or port conflict; review manually")
    if KEY in live:
        if not isinstance(live[KEY], dict):
            raise ValueError("invalid existing lab inventory")
        check_inventory(live[KEY])
        if live[KEY] != inventory:
            raise ValueError("different inventory already archived; refusing to overwrite")


def archive(path: Path, inventory: dict, apply: bool) -> str:
    check_inventory(inventory)
    original_stat = path.lstat()
    if not stat.S_ISREG(original_stat.st_mode) or original_stat.st_nlink != 1:
        raise ValueError("target must be an existing regular, unlinked config file")
    original = path.read_bytes()
    current = parse(original)
    check_live(current, inventory)
    if KEY in current:
        return "unchanged; inventory already archived"
    if not apply:
        return "dry run: would archive disabled inventory only; no routes or services changed"
    current[KEY] = inventory
    replacement = (json.dumps(current, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    # Serialize cooperating writers without opening a predictable temp file for truncation.
    lock = path.with_name(path.name + ".labs.lock")
    with lock.open("x") as guard:
        guard.close()  # Windows disallows unlinking an open file.
        try:
            if not os.path.samestat(path.lstat(), original_stat) or path.read_bytes() != original:
                raise ValueError("config changed during validation; retry")
            with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".bak-", delete=False) as f:
                backup = f.name
                f.write(original)
                f.flush()
                os.fsync(f.fileno())
            fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".tmp-")
            try:
                with os.fdopen(fd, "wb") as f:
                    if hasattr(os, "fchown"):
                        os.fchown(fd, original_stat.st_uid, original_stat.st_gid)
                        os.fchmod(fd, original_stat.st_mode & 0o777)
                    f.write(replacement)
                    f.flush()
                    os.fsync(fd)
                if path.read_bytes() != original or path.is_symlink():
                    raise ValueError("config changed before replacement; retry")
                os.replace(tmp, path)
            finally:
                Path(tmp).unlink(missing_ok=True)
        finally:
            lock.unlink()
    return f"archived disabled inventory only; backup: {backup}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("live", type=Path)
    parser.add_argument("--apply", action="store_true", help="archive under _lab_inventory (default: dry run)")
    args = parser.parse_args()
    try:
        print(archive(args.live, load(args.inventory), args.apply))
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
