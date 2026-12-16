"""Supervise the host capture process without pruning previous captures."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import threading
from pathlib import Path

DIRECTORY = Path("/var/lib/hp-pcap")


def enough_space(directory, reserve):
    try:
        return shutil.disk_usage(directory).free >= reserve
    except OSError:
        return False


def run(stop, directory=DIRECTORY):
    reserve = max(128 * 1024**2, int(os.environ.get("HP_PCAP_MIN_FREE_BYTES", 1024**3)))
    if not enough_space(directory, reserve):
        print("Capture paused: insufficient free space", file=sys.stderr)
        return 1
    child = subprocess.Popen([
        "/usr/bin/tcpdump", "-i", os.environ.get("HP_PCAP_INTERFACE", "eth0"),
        "-s", "0", "-C", "128", "-G", "3600", "-w",
        str(directory / "cap-%Y%m%d-%H%M%S.pcap"), "tcp", "or", "udp",
    ])
    try:
        while not stop.wait(0.5):
            if child.poll() is not None:
                return child.returncode
            if not enough_space(directory, reserve):
                print("Capture paused: storage reserve reached", file=sys.stderr)
                return 1
        return 0
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == "__main__":
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    sys.exit(run(stop))
