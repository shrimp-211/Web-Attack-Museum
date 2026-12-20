"""Entry point: python -m hp"""
from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

from .config import Paths, Settings
from .core import Core
from .dispatcher import Dispatcher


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


async def run(core, test_port=None):
    dispatcher = Dispatcher(core)
    core.dispatcher = dispatcher
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    signals = []
    log = logging.getLogger("hp")
    try:
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, stop_event.set)
                signals.append(sig)
            except NotImplementedError:
                pass
        if test_port is not None:
            port = await dispatcher.start_test_listener(test_port)
            log.info("test listener on 127.0.0.1:%d (simulated port %d)", port, test_port)
        else:
            from .ssh import SSHServer
            await dispatcher.start()
            core.background()
            core.ssh_server = SSHServer(core)
            core.ssh_server.start()
            log.info("honeypot core started")
        await stop_event.wait()
    finally:
        log.info("shutting down")
        try:
            await dispatcher.aclose()
        finally:
            for sig in signals:
                loop.remove_signal_handler(sig)
            core.shutdown()


def _test_settings(directory):
    # Keep test state away from the installed configuration and evidence.
    paths = Paths(home=directory, data=str(Path(directory) / "data"))
    paths.pcap = paths.data / "pcap"
    paths.ensure()
    settings = Settings(paths)
    settings.raw.update(public_ip="127.0.0.1", ftp_pasv_ports=[0, 0])
    settings.raw["dynamic_backends"]["enabled"] = False
    settings.raw["llm_unknown"]["enabled"] = False
    return settings


def main():
    ap = argparse.ArgumentParser(prog="hp", description="Full-Port Hybrid Honeypot")
    ap.add_argument("--test-port", type=int, help="map one simulated TCP port to a temporary loopback listener")
    ap.add_argument("--version", action="store_true")
    args = ap.parse_args()
    if args.version:
        from . import __version__
        print(__version__)
        return
    if args.test_port is not None and not 1 <= args.test_port <= 65535:
        ap.error("--test-port must be between 1 and 65535")
    with ExitStack() as stack:
        settings = None
        if args.test_port is not None:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="hp-test-"))
            settings = _test_settings(directory)
        core = Core(settings)
        setup_logging(core.paths)
        try:
            asyncio.run(run(core, args.test_port))
        except KeyboardInterrupt:
            pass
        finally:
            if settings is not None:
                logging.shutdown()


if __name__ == "__main__":
    main()
