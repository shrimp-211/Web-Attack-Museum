"""Opt-in Linux Docker checks for the four built-ins. No pulls or published ports."""
import argparse
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hp.backend_profiles import PROFILES
from hp.dynbackends import DynamicBackends


def request(name):
    if name == "nats":
        return b"PING\r\n"
    if name == "valkey":
        return b"PING\r\nSET sample 1\r\n"
    return b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"


def check(name, lines):
    if name == "nats":
        assert lines[0].startswith(b"INFO ")
    elif name == "valkey":
        assert lines[0] == b"+PONG\r\n"
        assert lines[1].startswith(b"-NOPERM")
    else:
        assert b" 200 " in lines[0]


def internal_probe(network, name, host, port, timeout):
    """Rootless Docker may keep bridge addresses outside the host namespace."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        probe = subprocess.run([
            "docker", "run", "--rm", "--pull=never", "-i", "--network", network, "--name", network + "-probe",
            "--read-only", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--entrypoint", "busybox",
            PROFILES["caddy"][1]["image"], "nc", "-w", "2", host, str(port)
        ], input=request(name), capture_output=True, timeout=10)
        if probe.stdout:
            check(name, probe.stdout.splitlines(keepends=True))
            return True
        if probe.returncode == 125:
            raise RuntimeError(probe.stderr.decode(errors="replace")[:300])
        time.sleep(.25)
    return False


def run(internal=False):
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
            if internal:
                mgr._ready = lambda host, port, timeout: internal_probe(network, key, host, port, timeout)
            subprocess.run(["docker", "network", "create", "--internal", network], check=True)
            try:
                ep = mgr.ensure(key)
                if not ep:
                    raise RuntimeError(f"{key} failed startup or readiness. Check local images and Docker networking.")
                # Inspect the running container again with an identically named network.
                if mgr.ensure(key) != ep:
                    raise RuntimeError(f"{key} failed container reuse")
                if not internal:
                    with socket.create_connection((ep["host"], ep["port"]), timeout=5) as sock:
                        sock.sendall(request(key))
                        with sock.makefile("rb") as stream:
                            check(key, [stream.readline() for _ in range(2 if key == "valkey" else 1)])
                print("PASS", key, "(internal network)" if internal else "(host)")
            finally:
                if internal:
                    subprocess.run(["docker", "rm", "-f", network + "-probe"], check=False, capture_output=True)
                subprocess.run(["docker", "rm", "-f", mgr._name(key)], check=False)
                subprocess.run(["docker", "network", "rm", network], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--internal-probe", action="store_true",
                        help="check responses from a disposable peer on the same internal network")
    run(parser.parse_args().internal_probe)
