"""Lightweight SYN-only scan observer (AF_PACKET, aggregate events)."""
from __future__ import annotations

import logging
import socket
import struct
import threading
import time

from .guard_log import note
from .util import campaign_id, event_id, iso, now

log = logging.getLogger("hp.synwatch")


def parse_syn(data: bytes):
    """Return (src_ip, dst_ip, dst_port) for a SYN-only IPv4/TCP frame, else None."""
    if len(data) < 14 + 20 + 20:
        return None
    if data[12:14] != b"\x08\x00":
        return None
    ip = data[14:]
    ihl = (ip[0] & 0x0F) * 4
    if ihl < 20 or ip[9] != 6 or len(ip) < ihl + 20:
        return None
    src = socket.inet_ntoa(ip[12:16])
    dst = socket.inet_ntoa(ip[16:20])
    tcp = ip[ihl:ihl + 20]
    sport, dport = struct.unpack("!HH", tcp[:4])
    flags = tcp[13]
    if flags & 0x02 and not flags & 0x10:  # SYN set, ACK clear
        return src, dst, dport
    return None


class SynWatcher(threading.Thread):
    def __init__(self, core):
        super().__init__(name="hp-synwatch", daemon=True)
        self.core = core
        self.stop_event = threading.Event()
        self.iface = core.settings.get("net_interface", "eth0")
        self.public_ip = core.settings.get("public_ip", "")
        self.buckets: dict[str, dict] = {}
        self.last_flush = time.time()
        self.packets = 0
        self.observed = 0
        self.available = False
        self.last_error = ""
        self.last_events = []

    def run(self):
        sock = None
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                 socket.htons(0x0800))
            sock.bind((self.iface, 0))
            sock.settimeout(1.0)
            self.available = True
        except Exception as exc:
            self.last_error = str(exc)[:200]
            log.warning("SYN watcher unavailable: %s", exc)
            return
        try:
            while not self.stop_event.is_set():
                try:
                    data = sock.recv(65535)
                except socket.timeout:
                    data = None
                except OSError:
                    break
                if data:
                    self.packets += 1
                    hit = parse_syn(data)
                    if hit:
                        self._observe(*hit)
                t = time.time()
                if t - self.last_flush >= 60:
                    self._flush(t)
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _observe(self, src: str, dst: str, dport: int):
        if not src or src == self.public_ip or src.startswith("127."):
            return
        b = self.buckets.get(src)
        if b is None:
            if len(self.buckets) >= 2048:
                note(self.core, "syn_limit", "tcp", dport)
                return
            b = {"start": time.time(), "count": 0, "ports": set()}
            self.buckets[src] = b
        b["count"] += 1
        if len(b["ports"]) < 256:
            b["ports"].add(dport)

    def _flush(self, t: float):
        self.last_flush = t
        buckets, self.buckets = self.buckets, {}
        for src, b in buckets.items():
            ports = sorted(b["ports"])
            if b["count"] < 20 and len(ports) < 8:
                continue
            persona = self.core.persona_for(src)
            eid = event_id()
            try:
                self.core.bus.emit({
                    "event_id": eid, "ts": t, "ts_iso": iso(t),
                    "session_id": None, "campaign_id": campaign_id(src),
                    "source_ip": src, "source_port": 0, "dest_port": ports[0] if ports else 0,
                    "protocol": "tcp", "service_id": "syn-scan",
                    "persona_id": persona.id, "host_id": persona.hostname,
                    "event_type": "RECON", "phase": "recon",
                    "origin": "INFERRED", "confidence": 0.85, "seq": 0,
                    "parent_event_id": None,
                    "data": {"kind": "syn_scan", "syn_count": b["count"],
                             "distinct_ports": len(ports),
                             "sample_ports": ports[:64],
                             "window_seconds": 60},
                })
                self.observed += 1
                self.last_events.append({"ts": t, "source_ip": src,
                                         "count": b["count"], "ports": len(ports)})
                self.last_events = self.last_events[-20:]
            except Exception:
                pass

    def stats(self) -> dict:
        return {"available": self.available, "packets": self.packets,
                "scan_sources": self.observed, "last_error": self.last_error,
                "last_events": self.last_events[-5:]}
