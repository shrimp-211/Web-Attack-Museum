"""Small read-only queue simulations and receive-only network telemetry decoders."""
from __future__ import annotations

import json
import struct

from ..guard_log import note


def _event(ctx, protocol, action, status, **fields):
    if status in ("invalid", "incomplete", "error"):
        note(getattr(ctx, "core", None), "protocol_invalid", getattr(ctx.session, "protocol", "system"),
             getattr(ctx.session, "dest_port", None))
    ctx.session.emit("PROBE", {"protocol": protocol, "action": action, "result": status, **fields})


async def _line(ctx, prefix=b""):
    buf = prefix
    while b"\n" not in buf and len(buf) < 512:
        chunk = await ctx.read(512-len(buf), timeout=4)
        if not chunk:
            return None
        buf += chunk
    line, sep, rest = buf.partition(b"\n")
    ctx.prefix = rest+ctx.prefix
    return line.removesuffix(b"\r") if sep else None


_TUBES = {
    b"list-tubes": b"---\n- default\n",
    b"stats": (b"---\ncurrent-jobs-ready: 0\ncurrent-jobs-reserved: 0\ncurrent-tubes: 1\n"
               b"total-jobs: 0\nversion: '1.13'\n"),
    b"stats-tube default": b"---\nname: default\ncurrent-jobs-ready: 0\ntotal-jobs: 0\n",
    b"list-tubes-watched": b"---\n- default\n",
}


async def beanstalk(ctx):
    for _ in range(16):
        line = await _line(ctx)
        if line is None:
            return
        if line == b"quit":
            _event(ctx, "beanstalkd", "quit", "closed")
            return
        if line == b"list-tube-used":
            response = b"USING default\r\n"
        elif line in _TUBES:
            data = _TUBES[line]
            response = b"OK %d\r\n" % len(data) + data + b"\r\n"
        elif line.startswith(b"stats-tube "):
            _event(ctx, "beanstalkd", "stats-tube", "missing")
            await ctx.send(b"NOT_FOUND\r\n")
            continue
        else:
            _event(ctx, "beanstalkd", "other", "denied")
            await ctx.send(b"UNKNOWN_COMMAND\r\n")
            return
        _event(ctx, "beanstalkd", line.split()[0].decode("ascii"), "reply")
        await ctx.send(response)


async def gearman(ctx):
    for _ in range(16):
        first = await ctx.read(1, timeout=4)
        if not first:
            return
        if first == b"\0":
            header = first + await ctx.read_exact(11, timeout=4)
            if len(header) != 12 or header[:4] != b"\0REQ":
                _event(ctx, "gearman", "frame", "invalid")
                return
            code, length = struct.unpack(">II", header[4:])
            if code != 16 or length > 1024:
                _event(ctx, "gearman", "other", "denied")
                return
            payload = await ctx.read_exact(length, timeout=4)
            if len(payload) != length:
                _event(ctx, "gearman", "echo", "incomplete")
                return
            _event(ctx, "gearman", "echo", "reply", size=length)
            await ctx.send(struct.pack(">4sII", b"\0RES", 17, length) + payload)
            continue
        line = await _line(ctx, first)
        if line is None:
            return
        if line not in (b"version", b"status", b"workers"):
            _event(ctx, "gearman", "other", "denied")
            await ctx.send(b"ERR unknown_command\n")
            return
        _event(ctx, "gearman", line.decode("ascii"), "reply")
        await ctx.send(b"OK 1.1.20\n" if line == b"version" else b".\n")


def semtech(data, ctx):
    # Semtech packet forwarder v2. Acknowledge bounded, valid uplinks only.
    if not 12 <= len(data) <= 8192 or data[0] != 2 or data[3] not in (0, 2, 5):
        _event(ctx, "semtech-udp", "frame", "invalid")
        return None
    action = {0: "push", 2: "pull", 5: "tx_ack"}[data[3]]
    if action == "pull" and len(data) == 12:
        _event(ctx, "semtech-udp", action, "reply")
        return data[:3]+b"\x04"
    if action == "tx_ack":
        _event(ctx, "semtech-udp", action, "seen", size=len(data))
        return None
    try:
        obj = json.loads(data[12:].decode())
    except (ValueError, RecursionError):
        obj = None
    if (action != "push" or not isinstance(obj, dict)
            or not (isinstance(obj.get("stat"), dict) or isinstance(obj.get("rxpk"), list))):
        _event(ctx, "semtech-udp", action, "invalid")
        return None
    packets = obj.get("rxpk")
    _event(ctx, "semtech-udp", action, "reply", has_status=isinstance(obj.get("stat"), dict),
           packet_count=len(packets) if isinstance(packets, list) else 0)
    return data[:3]+b"\x01"


def flow_export(data, ctx):
    """Validate envelopes, never persist addresses, templates or record contents."""
    version = int.from_bytes(data[:2], "big")
    service = {5: "netflow", 9: "netflow", 10: "ipfix"}.get(version, "flow-export")
    count = int.from_bytes(data[2:4], "big")
    if version == 5 and 1 <= count <= 30 and len(data) == 24+48*count:
        _event(ctx, service, "flows", "seen", version=5, records=count)
        return None
    if version in (9, 10):
        offset = 20 if version == 9 else 16
        templates = sets = 0
        valid = count > 0 if version == 9 else count == len(data)
        while valid and offset+4 <= len(data) and sets < 256:
            ident, size = struct.unpack_from(">HH", data, offset)
            if size < 4 or offset+size > len(data):
                break
            if ident in ((0, 1) if version == 9 else (2, 3)):
                templates += 1
            elif ident < 256:
                break
            sets += 1
            offset += size
        if sets and offset == len(data):
            _event(ctx, service, "sets", "seen", version=version, sets=sets, templates=templates)
            return None
    _event(ctx, service, "frame", "invalid", size=len(data))
    return None


TCP = {11300: (beanstalk, "beanstalkd"), 4730: (gearman, "gearman")}
UDP = {1700: (semtech, "semtech-udp"), 2055: (flow_export, "netflow"), 4739: (flow_export, "ipfix")}
