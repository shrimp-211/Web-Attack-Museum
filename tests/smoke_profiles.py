"""Opt-in Linux Docker checks for the four built-ins. No pulls or published ports."""
import secrets
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hp.backend_profiles import PROFILES
from hp.dynbackends import DynamicBackends


def check(name, endpoint):
    with socket.create_connection((endpoint["host"], endpoint["port"]), timeout=5) as sock:
        with sock.makefile("rb") as stream:
            if name == "nats":
                assert stream.readline().startswith(b"INFO ")
            elif name == "valkey":
                sock.sendall(b"PING\r\nSET sample 1\r\n")
                assert stream.readline() == b"+PONG\r\n"
                assert stream.readline().startswith(b"-NOPERM")
            else:
                sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                assert b" 200 " in stream.readline()


def run():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "dyn_backends.json").write_text("{}")
        cfg = {"profiles": {key: {"enabled": True} for key in PROFILES}, "auto_pull": False}
        mgr = DynamicBackends(SimpleNamespace(paths=SimpleNamespace(config=tmp),
                                             settings={"dynamic_backends": cfg}))
        prefix = "hp-check-" + secrets.token_hex(8) + "-"
        mgr._name = lambda key: prefix + key
        for key in PROFILES:
            network = prefix + key
            mgr.defs[key]["network"] = network
            subprocess.run(["docker", "network", "create", "--internal", network], check=True)
            try:
                ep = mgr.ensure(key)
                if not ep:
                    raise RuntimeError(f"{key} failed to start. Check local image and Docker logs.")
                check(key, ep)
                print("PASS", key)
            finally:
                subprocess.run(["docker", "rm", "-f", mgr._name(key)], check=False)
                subprocess.run(["docker", "network", "rm", network], check=True)


if __name__ == "__main__":
    run()
