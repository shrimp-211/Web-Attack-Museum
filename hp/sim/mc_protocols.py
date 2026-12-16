"""Receive-side Minecraft extensions. No host control, forwarding or player store."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re

from ..mc_activity import record
from .apps import WS_GUID, _ws_send

_V2 = b"\r\n\r\n\x00\r\nQUIT\n"


def _v1(line):
    if not line.endswith(b"\r\n") or len(line) > 107:
        return None
    parts = line[:-2].split(b" ")
    if parts[:2] == [b"PROXY", b"UNKNOWN"]:
        return "其他"
    if len(parts) != 6 or parts[0] != b"PROXY" or parts[1] not in (b"TCP4", b"TCP6"):
        return None
    family = 4 if parts[1] == b"TCP4" else 6
    try:
        if any(ipaddress.ip_address(x.decode("ascii")).version != family for x in parts[2:4]):
            return None
    except ValueError:
        return None
    if not all(x.isdigit() and int(x) <= 65535 for x in parts[4:]):
        return None
    return "IPv" + str(family)


async def proxy_header(ctx):
    """Consume at most one header. All routing and attribution use the socket peer."""
    prefix = await ctx.peek(2, timeout=5)
    if prefix == b"PR":
        header = bytearray()
        while len(header) < 107:
            b = await ctx.read(1, timeout=3)
            if not b:
                break
            header += b
            if b == b"\n":
                break
        family = _v1(bytes(header))
        record(ctx, "proxy", "proxy_v1", "seen" if family else "invalid",
               address_family=family, request_bytes=len(header))
        return bool(family)
    if prefix != b"\r\n":
        return True
    header = await ctx.read_exact(16, timeout=3)
    size = int.from_bytes(header[14:16], "big")
    kind = header[12:14]
    local = kind[:1] == b"\x20"
    family, minimum = {b"\x21\x11": ("IPv4", 12), b"\x21\x21": ("IPv6", 36)}.get(kind, ("其他", 0))
    if (len(header) != 16 or not header.startswith(_V2) or size > 512
            or not local and (not minimum or size < minimum)):
        record(ctx, "proxy", "proxy_v2", "invalid", request_bytes=len(header), declared=size)
        return False
    body = await ctx.read_exact(size, timeout=3)
    ok = len(body) == size
    record(ctx, "proxy", "proxy_v2", "seen" if ok else "incomplete", declared=size,
           address_family="其他" if local else family, request_bytes=16+len(body),
           extra_bytes=size-minimum if ok and not local else None)
    return ok


def lan_handler(data, ctx):
    match = (re.fullmatch(rb"\[MOTD\](.{0,1024}?)\[/MOTD\]\[AD\]([0-9]{1,5})\[/AD\]", data, re.S)
             if len(data) <= 1100 else None)
    port = int(match[2]) if match else 0
    ok = 1 <= port <= 65535
    record(ctx, "lan", "announce", "seen" if ok else "invalid",
           request_bytes=len(data), port=port if ok else None, motd_bytes=len(match[1]) if ok else None)
    return None


async def classic_handler(ctx):
    # Only the packet discriminator, version and extension flag are inspected.
    packet = await ctx.read_exact(131, timeout=5)
    if len(packet) < 131 or packet[0] != 0:
        record(ctx, "classic", "identify", "incomplete" if len(packet) < 131 else "invalid",
               request_bytes=len(packet))
        return
    reply = b"\x0e" + b"Server is full".ljust(64)
    await ctx.send(reply)
    record(ctx, "classic", "identify", "denied", version=packet[1], cpe=packet[-1] == 0x42,
           request_bytes=len(packet), response_bytes=len(reply))


# Small, self-contained read-only MSMP facade. All answers are synthetic.
_METHODS = {
    "rpc.discover": ("discover", "object"),
    "minecraft:server/status": ("status", "object"),
    "minecraft:players": ("players", "array"),
}


def _answer(method):
    if method == "rpc.discover":
        return {"openrpc": "1.3.2", "info": {"title": "Minecraft", "version": "1.0.0"},
                "methods": [{"name": name, "params": [],
                             "result": {"name": action, "schema": {"type": kind}}}
                            for name, (action, kind) in _METHODS.items()]}
    if method == "minecraft:players":
        return []
    if method == "minecraft:server/status":
        return {"started": True, "players": [], "version": {"name": "1.21.9", "protocol": 773}}
    raise ValueError("unsupported method")


def _rpc(payload):
    def error(code, message, request_id=None):
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}

    try:
        obj = json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError):
        return "rpc", "invalid", error(-32700, "Parse error")
    if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0" or not isinstance(obj.get("method"), str):
        return "rpc", "invalid", error(-32600, "Invalid Request")
    rid = obj.get("id")
    if not (rid is None or type(rid) is int and abs(rid) < 2**53 or isinstance(rid, str) and len(rid) <= 128):
        return "rpc", "invalid", error(-32600, "Invalid Request")
    method = obj["method"]
    action = _METHODS.get(method, ("rpc", ""))[0]
    if method not in _METHODS:
        result, response = "denied", error(-32601, "Method not found", rid)
    elif obj.get("params", []) not in ([], {}):
        result, response = "invalid", error(-32602, "Invalid params", rid)
    else:
        result = "reply" if "id" in obj else "seen"
        response = {"jsonrpc": "2.0", "result": _answer(method), "id": rid}
    return action, result, response if "id" in obj else None


async def _upgrade(ctx):
    # No HTTP request journaling, bearer validation or token storage on this port.
    headers = {}
    size = 0
    for i in range(48):
        raw = await ctx.read(2048, timeout=5)
        if not raw:
            return False
        buf = raw
        while b"\n" not in buf and len(buf) < 2048:
            more = await ctx.read(2048-len(buf), timeout=5)
            if not more:
                break
            buf += more
        line, sep, rest = buf.partition(b"\n")
        ctx.prefix = rest + ctx.prefix
        size += len(line)+1
        if not sep or not line.endswith(b"\r") or size > 8192:
            return False
        if not i:
            if line != b"GET / HTTP/1.1\r":
                return False
        elif line == b"\r":
            break
        else:
            key, colon, value = line[:-1].partition(b":")
            key = key.lower()
            if not colon or key in headers or key in (b"origin", b"transfer-encoding", b"content-length"):
                return False
            if key in (b"upgrade", b"connection", b"sec-websocket-key", b"sec-websocket-version", b"host"):
                headers[key] = value.strip()
    else:
        return False
    key = headers.get(b"sec-websocket-key", b"")
    try:
        if len(key) != 24 or len(base64.b64decode(key, validate=True)) != 16:
            return False
    except ValueError:
        return False
    if (not headers.get(b"host") or headers.get(b"upgrade", b"").lower() != b"websocket"
            or b"upgrade" not in [x.strip() for x in headers.get(b"connection", b"").lower().split(b",")]
            or headers.get(b"sec-websocket-version") != b"13"):
        return False
    accept = base64.b64encode(hashlib.sha1(key + WS_GUID.encode()).digest())
    await ctx.send(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
    return True


async def management_handler(ctx):
    if not await _upgrade(ctx):
        record(ctx, "msmp", "upgrade", "invalid")
        await ctx.send(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        return
    record(ctx, "msmp", "upgrade", "reply", status=101)
    for _ in range(32):
        head = await ctx.read_exact(2, timeout=5)
        if not head:
            return
        if len(head) < 2:
            record(ctx, "msmp", "frame", "incomplete", phase="帧头")
            return
        opcode, n = head[0] & 15, head[1] & 127
        if (not head[1] & 128 or head[0] not in (129, 136, 137, 138)
                or n == 127 or opcode >= 8 and n > 125 or opcode == 8 and n == 1):
            record(ctx, "msmp", "frame", "invalid", opcode=opcode)
            await _ws_send(ctx, 8, (1002).to_bytes(2, "big"))
            return
        if n == 126:
            ext = await ctx.read_exact(2, timeout=5)
            n = int.from_bytes(ext, "big")
            if len(ext) != 2 or not 126 <= n <= 8192:
                record(ctx, "msmp", "frame", "invalid", declared=n)
                await _ws_send(ctx, 8, (1009 if n > 8192 else 1002).to_bytes(2, "big"))
                return
        frame = await ctx.read_exact(n+4, timeout=5)
        if len(frame) != n+4:
            record(ctx, "msmp", "frame", "incomplete", phase="载荷", declared=n)
            return
        payload = bytes(b ^ frame[i%4] for i, b in enumerate(frame[4:]))
        if opcode == 8:
            record(ctx, "msmp", "close", "closed")
            await _ws_send(ctx, 8, b"")
            return
        if opcode in (9, 10):
            if opcode == 9:
                await _ws_send(ctx, 10, payload)
            record(ctx, "msmp", "ping" if opcode == 9 else "pong", "reply" if opcode == 9 else "seen")
            continue
        action, result, response = _rpc(payload)
        body = json.dumps(response, separators=(",", ":")).encode() if response else b""
        if body:
            await _ws_send(ctx, 1, body)
        record(ctx, "msmp", action, result, request_bytes=n, response_bytes=len(body))
    await _ws_send(ctx, 8, (1000).to_bytes(2, "big"))
