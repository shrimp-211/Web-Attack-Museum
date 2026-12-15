"""Entry point: python -m hp"""
from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import sys
import time

from .core import Core
from .dispatcher import Dispatcher
from .ssh import SSHServer


def setup_logging(paths):
    logger = logging.getLogger()
    logger.setLevel(logging.INFO)
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    try:
        fh = logging.FileHandler(paths.logs / "hp.log", encoding="utf-8")
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except Exception:
        pass


async def run(core):
    dispatcher = Dispatcher(core)
    core.dispatcher = dispatcher
    await dispatcher.start()
    core.background()
    ssh = SSHServer(core)
    ssh.start()
    core.ssh_server = ssh
    stop_event = asyncio.Event()

    def _stop(*_):
        stop_event.set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _stop)
        except NotImplementedError:
            pass
    logging.getLogger("hp").info("honeypot core started (pid=%d)", __import__("os").getpid())
    await stop_event.wait()
    logging.getLogger("hp").info("shutting down")
    ssh.stop()
    core.shutdown()


def main():
    ap = argparse.ArgumentParser(prog="hp", description="Full-Port Hybrid Honeypot")
    ap.add_argument("--test-port", type=int, help="run a single test listener mapped to this simulated port")
    ap.add_argument("--version", action="store_true")
    args = ap.parse_args()
    if args.version:
        from . import __version__
        print(__version__)
        return
    core = Core()
    setup_logging(core.paths)
    try:
        asyncio.run(run(core))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
