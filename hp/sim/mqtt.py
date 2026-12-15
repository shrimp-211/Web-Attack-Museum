"""MQTT 3.1.1/5 broker simulator with credential capture."""
from __future__ import annotations

import struct

from .base import Ctx


async def _read_len(ctx: Ctx) -> int:
    mult = 1
    val = 0
    for _ in range(4):
        b = await ctx.read(1, timeout=120)
        if not b:
            return -1
        val += (b[0] & 0x7f) * mult
        if not b[0] & 0x80:
            break
        mult *= 128
    return val


async def mqtt_handler(ctx: Ctx):
    p = ctx.persona
    while not ctx.closed:
        first = await ctx.read(1, timeout=300)
        if not first:
            break
        b0 = first[0]
        ptype = b0 >> 4
        rl = await _read_len(ctx)
        if rl < 0:
            break
        payload = await ctx.read_exact(rl, timeout=30) if rl else b""
        if ptype == 1:  # CONNECT
            try:
                pos = 0
                plen = struct.unpack(">H", payload[pos:pos + 2])[0]; pos += 2
                proto = payload[pos:pos + plen].decode(); pos += plen
                level = payload[pos]; pos += 1
                flags = payload[pos]; pos += 1
                keepalive = struct.unpack(">H", payload[pos:pos + 2])[0]; pos += 2
                if level == 5:
                    pos += 2  # properties length (assume 0)
                cid_len = struct.unpack(">H", payload[pos:pos + 2])[0]; pos += 2
                cid = payload[pos:pos + cid_len].decode("utf-8", "replace"); pos += cid_len
                if flags & 0x04:  # will
                    wl = struct.unpack(">H", payload[pos:pos + 2])[0]; pos += 2
                    pos += wl
                    pos += 2  # will payload
                user = ""
                if flags & 0x80:
                    ul = struct.unpack(">H", payload[pos:pos + 2])[0]; pos += 2
                    user = payload[pos:pos + ul].decode("utf-8", "replace"); pos += ul
                pw = ""
                if flags & 0x40:
                    pwlen = struct.unpack(">H", payload[pos:pos + 2])[0]; pos += 2
                    pw = payload[pos:pos + pwlen].decode("utf-8", "replace"); pos += pwlen
                ctx.set_client_fp(f"mqtt:{cid[:60]}")
                ctx.session.emit("PROBE", {"protocol": "mqtt", "client_id": cid[:120],
                                           "proto": proto, "level": level,
                                           "keepalive": keepalive})
                if user or pw:
                    ok = ctx.session.login(user, pw, service="mqtt")
                else:
                    ok = True
                # CONNACK accepted / bad user name or password
                await ctx.send(b"\x20\x02\x00\x00" if ok else b"\x20\x02\x00\x04")
            except Exception:
                await ctx.send(b"\x20\x02\x00\x05")
        elif ptype == 3:  # PUBLISH
            try:
                pos = 2
                tl = struct.unpack(">H", payload[:2])[0]
                topic = payload[pos:pos + tl].decode("utf-8", "replace")
                qos = (b0 >> 1) & 3
                ctx.session.emit("PROBE", {"protocol": "mqtt", "action": "publish",
                                           "topic": topic[:200], "qos": qos})
                if qos == 1:
                    pid = payload[pos + tl:pos + tl + 2]
                    await ctx.send(b"\x40\x02" + pid)
            except Exception:
                pass
        elif ptype == 8:  # SUBSCRIBE
            try:
                pid = payload[:2]
                ctx.session.emit("PROBE", {"protocol": "mqtt", "action": "subscribe",
                                           "packet": payload[:200].hex()})
                topic_len = struct.unpack(">H", payload[2:4])[0]
                topic = payload[4:4 + topic_len].decode("utf-8", "replace")
                ctx.session.emit("PROBE", {"protocol": "mqtt", "topic": topic[:200]})
                await ctx.send(b"\x90\x03" + pid + b"\x00")
            except Exception:
                pass
        elif ptype == 12:  # PINGREQ
            await ctx.send(b"\xd0\x00")
        elif ptype == 14:  # DISCONNECT
            break
        elif ptype == 10:  # UNSUBSCRIBE
            await ctx.send(b"\xb0\x02" + payload[:2])
        else:
            ctx.session.emit("PROBE", {"protocol": "mqtt", "packet_type": ptype})
    ctx.session.emit("EXIT", {"reason": "mqtt_disconnect"})


def register(reg):
    reg.register(1883, mqtt_handler, "mqtt")
    reg.register(8883, mqtt_handler, "mqtt")
