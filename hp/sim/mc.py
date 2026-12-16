"""Minecraft ecosystem simulators.

Covers the parts the generic status-ping handler in :mod:`misc` does not:

* Java Edition status + login-start metadata (whitelist disconnect)
* legacy 0xFE ping
* RCON (TCP/25575) with auth and a small command surface
* Query protocol (UDP/25565)
* Bedrock/RakNet unconnected ping and connection handshake (UDP/19132)

Everything is fictional; no packet is forwarded anywhere.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import secrets
import struct
import time
import uuid

from .base import Ctx
from ..mc_activity import command_category, elapsed, host_kind, record

RAKNET_MAGIC = bytes.fromhex("00ffff00fefefefefdfdfdfd12345678")
SERVER_GUID = random.getrandbits(64).to_bytes(8, "big", signed=False)
MC_VERSION = "1.21.4"
MC_PROTOCOL = 769


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _varint(n: int) -> bytes:
    n &= 0xFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _string(s: str | bytes) -> bytes:
    b = s.encode("utf-8") if isinstance(s, str) else s
    return _varint(len(b)) + b


async def _read_varint(ctx: Ctx, first: int | None = None, timeout: float = 30.0):
    num = 0
    shift = 0
    if first is not None:
        num = first & 0x7F
        if not first & 0x80:
            return num
        shift = 7
    for _ in range(5 - shift // 7):
        b = await ctx.read(1, timeout=timeout)
        if not b:
            return None
        v = b[0]
        num |= (v & 0x7F) << shift
        if not v & 0x80:
            return num
        shift += 7
    return None


async def _read_packet(ctx: Ctx, first: int | None = None, timeout: float = 30.0, phase="握手"):
    ctx.mc_bad_frame = False
    if first is None:
        start = await ctx.read(1, timeout=timeout)
        if not start:
            return None
        first = start[0]
    length = await _read_varint(ctx, first, timeout)
    # Status, handshake and login-start are all small. Never buffer play data.
    if length is None or not 0 < length <= 4096:
        ctx.mc_bad_frame = True
        record(ctx, ctx.mc_channel, "frame", "invalid", phase=phase, declared=length,
               reason="无效整数" if length is None else "长度错误")
        return None
    data = await ctx.read_exact(length, timeout=timeout)
    if len(data) != length:
        ctx.mc_bad_frame = True
        record(ctx, ctx.mc_channel, "frame", "incomplete", declared=length, phase=phase,
               request_bytes=len(data), reason="包体不全")
        return None
    ctx.mc_frames += 1
    return data


def _field(packet: bytes, pos: int) -> tuple[int, int]:
    """Read a bounded VarInt from a complete packet, not across frames."""
    value = 0
    for shift in range(0, 35, 7):
        if pos == len(packet):
            break
        b = packet[pos]
        pos += 1
        if shift == 28 and b > 15:
            break
        value |= (b & 127) << shift
        if b < 128:
            return value, pos
    raise ValueError("invalid VarInt")


def _packet(pid: int, payload: bytes = b"") -> bytes:
    body = _varint(pid) + payload
    return _varint(len(body)) + body


def _offline_uuid(name: str) -> bytes:
    return uuid.UUID(bytes=hashlib.md5(("OfflinePlayer:" + name).encode()).digest()).bytes


_FAVICON = None


def _favicon() -> str:
    """A valid 64x64 PNG favicon (dark green gradient), built with stdlib only."""
    global _FAVICON
    if _FAVICON:
        return _FAVICON
    import base64
    import zlib

    def chunk(t: bytes, d: bytes) -> bytes:
        return (struct.pack(">I", len(d)) + t + d +
                struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF))

    w = h = 64
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            g = 40 + (x * 40 // w) + (y * 30 // h)
            raw += bytes((24, g, 48))
    png = (b"\x89PNG\r\n\x1a\n" +
           chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) +
           chunk(b"IDAT", zlib.compress(bytes(raw), 9)) +
           chunk(b"IEND", b""))
    _FAVICON = "data:image/png;base64," + base64.b64encode(png).decode()
    return _FAVICON


def _motd(ctx: Ctx) -> str:
    p = ctx.persona
    return f"§a{p.hostname}§r §7| {p.env_type}"


def _players(ctx: Ctx, maximum: int = 20):
    names = []
    for u in (ctx.persona.users or [])[:6]:
        n = str(u.get("user") or u.get("username") or u.get("name") or "").strip()
        if n:
            names.append(n)
    if not names:
        names = ["admin", "builder", "redstone", "moderator"]
    online = min(len(names), maximum)
    return names[:online], maximum


# ---------------------------------------------------------------------------
# Java Edition
# ---------------------------------------------------------------------------
async def _legacy_ping(ctx: Ctx):
    incoming = b""
    try:
        incoming = await ctx.read(4096, timeout=2)
    except Exception:
        pass
    names, maximum = _players(ctx, 20)
    motd = _motd(ctx).replace("§", "§")
    payload = (f"§1\x00{MC_PROTOCOL}\x00{MC_VERSION}\x00{motd}"
               f"\x00{len(names)}\x00{maximum}")
    data = payload.encode("utf-16-be")
    await ctx.send(b"\xff" + struct.pack(">H", len(payload)) + data)
    kind = ("短请求" if not incoming else "扩展请求" if incoming == b"\x01"
            else "带频道标记" if incoming.startswith(b"\x01\xfa") else "其他")
    record(ctx, ctx.mc_channel, "legacy", "reply", legacy_type=kind, request_bytes=1+len(incoming),
           response_bytes=len(data)+3, online=len(names), max_players=maximum)
    ctx.session.emit("PROBE", {"protocol": "minecraft-legacy", "online": len(names),
                               "request_b64": base64.b64encode(incoming).decode("ascii")})


async def _java_login(ctx: Ctx, packet: bytes, wait_ms: int):
    """Capture the full login-start identity, then answer with a whitelist rejection."""
    try:
        n, pos = _field(packet, 1)
        if not 0 < n <= 64 or pos + n > len(packet):
            record(ctx, ctx.mc_channel, "login", "invalid", reason="无效名称")
            return
        username = packet[pos:pos + n].decode("utf-8", "replace")
        uuid_bytes = packet[pos + n:pos + n + 16]
        has_uuid = pos + n + 16 <= len(packet)
        ctx.session.login(username, "", service="minecraft",
                          credential_type="minecraft_login",
                          extra={"uuid": uuid_bytes.hex() if has_uuid else None,
                                 "packet_b64": base64.b64encode(packet).decode("ascii")})
        ctx.session.emit("PROBE", {"protocol": "minecraft-login",
                                   "username": username, "uuid": uuid_bytes.hex()
                                   if has_uuid else None,
                                   "uuid_present": has_uuid,
                                   "packet_b64": base64.b64encode(packet).decode("ascii")})
        # Login disconnect (0x00 in the login state).  Looks like a normal
        # whitelist rejection and keeps scanners from hanging.
        reason = json.dumps({
            "text": "You are not whitelisted on this server!",
            "color": "red",
            "extra": [{"text": "\nContact an administrator.", "color": "gray"}],
        })
        reply = _packet(0x00, _string(reason))
        await ctx.send(reply)
        tail = len(packet)-pos-n
        tail_kind = ("无" if not tail else "不足 16 字节" if tail < 16 else
                     "恰好 16 字节" if tail == 16 else "多于 16 字节")
        record(ctx, ctx.mc_channel, "login", "denied", reason="白名单",
               login_wait_ms=wait_ms, name_ascii=username.isascii(), name_bytes=n,
               name_utf8=username.encode() == packet[pos:pos+n], login_tail=tail_kind,
               version=ctx.mc_version, name_length=len(username),
               standard_name=(len(username)<=16 and username.isascii()
                              and all(c.isalnum() or c=="_" for c in username)),
               uuid_field=has_uuid, extra_bytes=len(packet)-pos-n,
               request_bytes=len(packet), response_bytes=len(reply))
    except ValueError:
        record(ctx, ctx.mc_channel, "login", "invalid", reason="无效整数")
    ctx.session.emit("EXIT", {"reason": "minecraft_login_rejected"})


async def minecraft_handler(ctx: Ctx):
    ctx.mc_channel = "proxy" if ctx.dest_port == 25577 else "java"
    ctx.mc_frames = 0
    started = time.monotonic()
    # On cancellation or an unhandled error Session.close supplies the actual end cause.
    from .mc_protocols import proxy_header
    if ctx.mc_channel != "proxy" or await proxy_header(ctx):
        await _java(ctx)
    record(ctx, ctx.mc_channel, "end", "closed", elapsed_ms=elapsed(started),
           frames=ctx.mc_frames, version=getattr(ctx, "mc_version", None))


async def _java(ctx: Ctx):
    channel = ctx.mc_channel
    first = await ctx.read(1, timeout=30)
    if not first:
        record(ctx, channel, "handshake", "incomplete", reason="空连接")
        return
    if first[0] == 0xFE:
        await _legacy_ping(ctx)
        return
    packet = await _read_packet(ctx, first=first[0])
    if not packet:
        return
    if packet[0] != 0x00:
        record(ctx, channel, "handshake", "invalid", reason="无效握手")
        return
    try:
        protocol, pos = _field(packet, 1)
        alen, pos = _field(packet, pos)
        if alen > 1020 or pos + alen + 3 > len(packet):
            record(ctx, channel, "handshake", "invalid", reason="长度错误", declared=alen)
            return
        # Keep the full server address, including proxy-forwarding suffixes.
        addr_bytes = packet[pos:pos + alen]
        forge = addr_bytes.endswith(b"\x00FML\x00")
        pos += alen
        port = struct.unpack_from(">H", packet, pos)[0]
        state, end = _field(packet, pos + 2)
        if end != len(packet):
            record(ctx, channel, "handshake", "invalid", reason="无效握手", extra_bytes=len(packet)-end)
            return
        ctx.mc_version = protocol
        parts = addr_bytes.split(b"\x00")
        marker = next((p.decode() for p in parts[1:] if p in (b"FML", b"FML2", b"FML3")), "无")
        host = parts[0]
        kind = host_kind(host)
        relation = ("负值" if protocol >= 2**31 else "相同" if protocol == MC_PROTOCOL
                    else "更高" if protocol > MC_PROTOCOL else "更低")
        record(ctx, channel, "transfer" if state == 3 else "handshake",
               "seen" if state in (1, 2) else "ignored",
               version=protocol, server_version=MC_PROTOCOL, same_version=protocol == MC_PROTOCOL,
               version_relation=relation, host_utf8=host.decode("utf-8", "replace").encode() == host,
               host_labels=len(host.rstrip(b".").split(b".")) if kind == "域名或主机名" else None,
               trailing_dot=host.endswith(b"."),
               intent_name={1: "状态查询", 2: "登录", 3: "转移"}.get(state, "未知"),
               reason=None if state in (1, 2, 3) else "未知状态",
               intent=state, port=port, port_match=port == ctx.dest_port, request_bytes=len(packet),
               host_bytes=alen, host_kind=kind, extra_parts=len(parts)-1, forge=marker)
        started = time.monotonic()
        ctx.session.emit("PROBE", {"protocol": "minecraft", "protocol_version": protocol,
                                   "legacy_forge": forge, "port": port,
                                   "next_state": state,
                                   "server_address": addr_bytes.decode("utf-8", "replace"),
                                   "server_address_b64": base64.b64encode(addr_bytes).decode("ascii"),
                                   "handshake_b64": base64.b64encode(packet).decode("ascii")})
        if state == 1:
            nxt = await _read_packet(ctx, phase="状态")
            status_wait = elapsed(started)
            if ctx.mc_bad_frame:
                return
            if not nxt:
                record(ctx, channel, "status", "incomplete", reason="未收到后续包", wait_ms=elapsed(started))
                return
            ctx.session.emit("PROBE", {"protocol": "minecraft-status",
                                       "packet_b64": base64.b64encode(nxt).decode("ascii")})
            # Some scanners send Ping directly without Status Request.
            if nxt != b"\x00" and not (nxt[0] == 0x01 and len(nxt) == 9):
                record(ctx, channel, "status", "invalid", reason="非预期包", packet_id=nxt[0])
                return
            if nxt[0] == 0x01:
                await ctx.send(_packet(0x01, nxt[1:9]))
                record(ctx, channel, "direct_ping", "reply", wait_ms=status_wait,
                       request_bytes=len(nxt), response_bytes=len(nxt)+1, version=protocol)
                ctx.session.emit("EXIT", {"reason": "minecraft_ping_only"})
                return
            names, maximum = _players(ctx, 20)
            status = {
                "version": {"name": f"Paper {MC_VERSION}", "protocol": MC_PROTOCOL},
                "players": {"max": maximum, "online": len(names),
                            "sample": [{"name": n, "id": str(uuid.uuid5(uuid.NAMESPACE_DNS,
                                                                          "mc:" + n))}
                                       for n in names]},
                "description": {"text": _motd(ctx)},
                "favicon": _favicon(),
                "enforcesSecureChat": False,
                "previewsChat": True,
            }
            reply = _packet(0x00, _string(json.dumps(status, ensure_ascii=False)))
            await ctx.send(reply)
            record(ctx, channel, "status", "reply", version=protocol, online=len(names),
                   status_wait_ms=status_wait, request_bytes=len(nxt),
                   max_players=maximum, response_bytes=len(reply))
            sent = time.monotonic()
            ping = await _read_packet(ctx, timeout=15, phase="延迟探测")
            ping_wait = elapsed(sent)
            if ping:
                ctx.session.emit("PROBE", {"protocol": "minecraft-ping",
                                           "packet_b64": base64.b64encode(ping).decode("ascii")})
            if ping and len(ping) == 9 and ping[0] == 0x01:
                await ctx.send(_packet(0x01, ping[1:9]))
                record(ctx, channel, "ping", "reply", wait_ms=ping_wait, version=protocol,
                       request_bytes=len(ping), response_bytes=len(ping)+1)
            elif ping:
                record(ctx, channel, "ping", "invalid", reason="非预期包", packet_id=ping[0])
            elif not ctx.mc_bad_frame:
                record(ctx, channel, "ping", "ignored", reason="未收到后续包", wait_ms=ping_wait)
            ctx.session.emit("EXIT", {"reason": "minecraft_status"})
            return
        if state == 2:
            nxt = await _read_packet(ctx, phase="登录")
            if ctx.mc_bad_frame:
                return
            if nxt and nxt[0] == 0x00:
                await _java_login(ctx, nxt, elapsed(started))
            elif nxt:
                record(ctx, channel, "login", "invalid", reason="非预期包", packet_id=nxt[0])
            else:
                record(ctx, channel, "login", "incomplete", reason="未收到后续包")
            return
    except (ValueError, struct.error):
        record(ctx, channel, "handshake", "invalid", reason="无效整数")
    except Exception:
        record(ctx, channel, "frame", "error", reason="模拟器异常")
        raise
    ctx.session.emit("EXIT", {"reason": "minecraft_disconnect"})


# ---------------------------------------------------------------------------
# RCON
# ---------------------------------------------------------------------------
_FAKE_PLAYERS = ["admin", "builder", "redstone", "moderator", "guest01", "guest02"]


def _rcon_packet(rid: int, rtype: int, body: bytes = b"") -> bytes:
    payload = struct.pack("<ii", rid, rtype) + body + b"\x00\x00"
    return struct.pack("<i", len(payload)) + payload


def _rcon_reply(ctx: Ctx, command: str, name: str) -> str:
    cmd = command.strip()
    low = cmd.lower()
    if low in ("list", "players"):
        return f"There are {len(_FAKE_PLAYERS)} of a max of 20 players online: " + ", ".join(_FAKE_PLAYERS)
    if low.startswith("say "):
        return ""
    if low in ("help", "?"):
        return "§e----- §fBukkit/Spigot §e-----\n§f/help §7- Shows this help\n§f/list §7- Lists players\n§f/seed §7- Shows the seed\n§f/tps §7- Shows server TPS\n§f/version §7- Shows version"
    if low.startswith("seed"):
        return "Seed: [-782345120093452311]"
    if low.startswith("tps"):
        return "§6TPS from last 1m, 5m, 15m: §a20.0, §a20.0, §a19.98"
    if low.startswith("version"):
        return f"This server is running Paper version git-Paper-497 ({MC_VERSION})"
    if low.startswith("plugins") or low.startswith("pl"):
        return "Plugins (4): EssentialsX, LuckPerms, WorldGuard, ViaVersion"
    if low.startswith("whitelist list"):
        return "There are 2 whitelisted players: admin, builder"
    if low.startswith("banlist"):
        return "There are 0 banned players."
    if low.startswith("op "):
        return f"Made {cmd[3:].strip()} a server operator"
    if low.startswith("deop "):
        return f"Made {cmd[4:].strip()} no longer a server operator"
    if low.startswith("kick "):
        target = cmd[5:].strip().split(" ")[0] or "player"
        return f"Kicked {target} from the server"
    if low.startswith("stop"):
        return "Stopping the server"
    if low.startswith("save-all"):
        return "Saved the game"
    if low.startswith("time query"):
        return "The time is 6000"
    if low.startswith("difficulty"):
        return "The difficulty is normal"
    if low.startswith("gamerule"):
        return "Gamerule value has been updated"
    if low.startswith("tp "):
        return "Teleported player"
    if low.startswith("give "):
        return "Given item to player"
    if low.startswith("weather"):
        return "Set the weather"
    if low.startswith("whitelist"):
        return "Whitelist is enabled"
    if low.startswith("status"):
        return "Server is running Paper 1.20.4, 20.0 TPS, 3/20 players"
    return f"Unknown or incomplete command, see below for error\n{cmd[:64]}<--[HERE]"


async def rcon_handler(ctx: Ctx):
    authed = False
    started = time.monotonic()
    attempts = accepted = commands = blocked = frames = 0
    denied_run = max_denied_run = 0
    while not ctx.closed:
        hdr = await ctx.read_exact(4, timeout=300)
        if len(hdr) < 4:
            if hdr:
                record(ctx, "rcon", "frame", "incomplete", reason="包头不全")
            break
        n = struct.unpack("<i", hdr)[0]
        if n < 10 or n > 8192:
            record(ctx, "rcon", "frame", "invalid", reason="长度错误", declared=n)
            break
        payload = await ctx.read_exact(n, timeout=15)
        if len(payload) < n:
            record(ctx, "rcon", "frame", "incomplete", reason="包体不全")
            break
        frames += 1
        if payload[-2:] != bytes(2):
            record(ctx, "rcon", "frame", "invalid", reason="帧格式错误")
        rid, rtype = struct.unpack("<ii", payload[:8])
        body = payload[8:-2] if n >= 10 else b""
        if rtype == 3:  # SERVERDATA_AUTH
            password = body.split(b"\x00", 1)[0].decode("utf-8", "replace")
            previous_auth = authed
            authed = ctx.session.login("rcon", password, service="minecraft-rcon")
            ctx.session.emit("PROBE", {"protocol": "minecraft-rcon", "action": "auth",
                                       "username": "rcon", "password": password,
                                       "success": authed,
                                       "payload_b64": base64.b64encode(payload).decode("ascii")})
            attempts += 1
            accepted += int(authed)
            denied_run = 0 if authed else denied_run+1
            max_denied_run = max(max_denied_run, denied_run)
            record(ctx, "rcon", "auth", "allowed" if authed else "denied", attempts=attempts,
                   re_auth=attempts > 1, auth_changed=previous_auth != authed)
            await ctx.send(_rcon_packet(rid if authed else -1, 2))
            continue
        if rtype == 2:  # SERVERDATA_EXECCOMMAND
            command = body.split(b"\x00", 1)[0].decode("utf-8", "replace")
            ctx.session.emit("PROBE", {"protocol": "minecraft-rcon", "action": "command",
                                       "authenticated": authed, "command": command,
                                       "command_bytes": len(body),
                                       "payload_b64": base64.b64encode(payload).decode("ascii")})
            commands += 1
            words = command.split()
            details = dict(category=command_category(command), command_index=commands,
                           leading_slash=command.lstrip().startswith("/"),
                           namespaced=bool(words and ":" in words[0]),
                           arg_count=max(0, len(words)-1),
                           has_selector=any(w.partition("[")[0] in ("@a", "@e", "@r", "@p", "@s")
                                            for w in words[1:]))
            if not authed:
                blocked += 1
                record(ctx, "rcon", "command", "denied", authenticated=False, **details)
                await ctx.send(_rcon_packet(rid, 0, b"Not authenticated"))
                continue
            out = _rcon_reply(ctx, command, "console")
            raw = out.encode("utf-8", "replace")
            record(ctx, "rcon", "command", "reply", authenticated=True, **details,
                   known_command=not out.startswith("Unknown or incomplete command"), response_empty=not raw,
                   parts=max(1, (len(raw)+3999)//4000), response_bytes=len(raw))
            for i in range(0, max(1, len(raw)), 4000):
                await ctx.send(_rcon_packet(rid, 0, raw[i:i + 4000]))
            continue
        record(ctx, "rcon", "response" if rtype == 0 else "unknown", "ignored", packet_id=rtype)
    record(ctx, "rcon", "end", "closed", attempts=attempts, accepted=accepted,
           commands=commands, blocked=blocked, frames=frames, elapsed_ms=elapsed(started),
           max_denied_run=max_denied_run)
    ctx.session.emit("EXIT", {"reason": "rcon_disconnect"})


# ---------------------------------------------------------------------------
# Query (UDP/25565)
# ---------------------------------------------------------------------------
_QUERY_KEY = secrets.token_bytes(32)


def _query_token(ctx, sid: bytes, window: int) -> int:
    # Stateless, short-lived challenge: another source cannot reuse a cookie
    # to elicit the much larger player list.
    material = ctx.session.source_ip.encode() + sid + struct.pack(">Q", window)
    mac = hmac.digest(_QUERY_KEY, material, "sha256")
    return int.from_bytes(mac[:4], "big") & 0x7FFFFFFF


def query_handler(data: bytes, ctx: Ctx) -> bytes | None:
    result = _query(data, ctx)
    magic = data.startswith(b"\xfe\xfd")
    valid = magic and len(data) >= 7
    token_bad = valid and data[2] == 0 and (len(data) == 11 or
                                           (len(data) == 15 and data[11:] == bytes(4)))
    if result:
        action = {7: "challenge", 11: "basic", 15: "full"}[len(data)]
        outcome, reason = "reply", None
    elif token_bad:
        action, outcome, reason = "token", "denied", "校验失败"
    else:
        action, outcome = "frame", "invalid"
        reason = "魔数错误" if not magic else "非预期包"
    qtype = data[2] if magic and len(data) >= 3 else None
    form = ("挑战" if qtype == 9 else "基本" if qtype == 0 and len(data) == 11
            else "完整" if qtype == 0 and len(data) == 15 else "其他")
    record(ctx, "query", action, outcome, reason=reason, magic_ok=magic, query_type=qtype,
           query_form=form, padding_ok=data[11:] == bytes(4) if form == "完整" else None,
           reply_id=result[0] if result else None, request_bytes=len(data), response_bytes=len(result or b""))
    return result


def _query(data: bytes, ctx: Ctx) -> bytes | None:
    if len(data) < 7 or data[:2] != b"\xfe\xfd":
        return None
    qtype = data[2]
    sid = data[3:7]
    window = int(time.time() // 30)
    if qtype == 9 and len(data) == 7:
        ctx.session.emit("PROBE", {"protocol": "minecraft-query", "action": "handshake",
                                   "siid": sid.hex(), "packet_b64": base64.b64encode(data).decode("ascii")})
        return b"\x09" + sid + str(_query_token(ctx, sid, window)).encode() + b"\x00"
    if qtype == 0:
        if len(data) not in (11, 15) or (len(data) == 15 and data[11:] != bytes(4)):
            return None
        token = int.from_bytes(data[7:11], "big")
        if token not in (_query_token(ctx, sid, window), _query_token(ctx, sid, window - 1)):
            ctx.session.emit("PROBE", {"protocol": "minecraft-query", "action": "bad_token",
                                       "siid": sid.hex(), "token": token,
                                       "packet_b64": base64.b64encode(data).decode("ascii")})
            return None
        names, maximum = _players(ctx, 20)
        if len(data) == 11:
            ctx.session.emit("PROBE", {"protocol": "minecraft-query", "action": "basic_stat",
                                       "siid": sid.hex(), "token": token,
                                       "packet_b64": base64.b64encode(data).decode("ascii")})
            values = (_motd(ctx), "SMP", "world", str(len(names)), str(maximum))
            return (b"\x00" + sid + b"".join(v.encode() + b"\x00" for v in values)
                    + struct.pack("<H", 25565) + b"127.0.0.1\x00")
        kv = {
            "hostname": _motd(ctx),
            "gametype": "SMP",
            "game_id": "MINECRAFT",
            "version": f"Paper {MC_VERSION}",
            "plugins": "EssentialsX:2.20.1; LuckPerms:5.4.102; WorldGuard:7.0.9",
            "map": "world",
            "numplayers": str(len(names)),
            "maxplayers": str(maximum),
            "hostport": "25565",
            "hostip": "127.0.0.1",
        }
        body = b""
        for k, v in kv.items():
            body += k.encode() + b"\x00" + v.encode() + b"\x00"
        body += b"\x00\x01player_\x00\x00"
        body += b"\x00".join(n.encode() for n in names) + b"\x00\x00"
        ctx.session.emit("PROBE", {"protocol": "minecraft-query", "action": "full_stat",
                                   "siid": sid.hex(), "token": token,
                                   "packet_b64": base64.b64encode(data).decode("ascii"),
                                   "online": len(names)})
        return b"\x00" + sid + b"splitnum\x00\x80\x00" + body
    return None


# ---------------------------------------------------------------------------
# Bedrock / RakNet (UDP/19132)
# ---------------------------------------------------------------------------
def _bedrock_motd(ctx: Ctx) -> str:
    names, maximum = _players(ctx, 20)
    return (f"MCPE;{_motd(ctx)};622;1.21.0;{len(names)};{maximum};"
            f"{int.from_bytes(SERVER_GUID, 'big')};"
            f"§7Survival §8| §aGeyser;Survival;1;19132;19133;")


# Passive first-byte labels only. Unknown or peer-only packets still receive no new replies.
_BEDROCK_TYPES = {
    0x01: ("ping", "探测"), 0x02: ("open_ping", "探测"), 0x1C: ("pong_peer", "探测"),
    0x05: ("open1", "协商"), 0x06: ("open_reply1", "协商"),
    0x07: ("open2", "协商"), 0x08: ("open_reply2", "协商"),
    0x12: ("already_connected", "通知"), 0x14: ("server_full", "通知"),
    0x17: ("banned", "通知"), 0x19: ("incompatible", "通知"),
    0xA0: ("nack", "连接态"), 0xC0: ("ack", "连接态"), 0xFE: ("game", "游戏"),
}


def bedrock_handler(data: bytes, ctx: Ctx) -> bytes | None:
    result = _bedrock(data, ctx)
    pid = data[0] if data else None
    default = ("connected", "连接态") if pid is not None and 0x80 <= pid <= 0x8f else ("unknown", "其他")
    action, family = _BEDROCK_TYPES.get(pid, default)
    fields = {"packet_family": family, "reply_id": result[0] if result else None}
    outcome = "reply" if result else "ignored"
    if pid in (1, 5, 7):
        offset = 9 if pid == 1 else 1
        fields["magic_ok"] = data[offset:offset+16] == RAKNET_MAGIC
        if not result:
            outcome = "invalid"
            fields["reason"] = "长度错误" if fields["magic_ok"] else "魔数错误"
        elif pid == 5:
            fields.update(version=data[17], padded_bytes=len(data)-18,
                          mtu_offered=int.from_bytes(result[-2:], "big"))
        elif pid == 7:
            fields["address_family"] = {4: "IPv4", 6: "IPv6"}.get(data[17], "其他")
            offset = 46 if data[17] == 6 else 24
            if len(data) >= offset+10:
                fields["mtu"] = int.from_bytes(data[offset:offset+2], "big")
    record(ctx, "bedrock", action, outcome, packet_id=pid, request_bytes=len(data),
           response_bytes=len(result or b""), **fields)
    return result


def _bedrock(data: bytes, ctx: Ctx) -> bytes | None:
    if not data:
        return None
    pid = data[0]
    if pid in (0x01, 0x05, 0x07):
        offset = 9 if pid == 0x01 else 1
        if data[offset:offset + 16] != RAKNET_MAGIC:
            return None
    if pid == 0x01 and len(data) == 33:  # unconnected ping
        stamp = data[1:9]
        magic = data[9:25]
        ctx.session.emit("PROBE", {"protocol": "bedrock-ping", "size": len(data)})
        motd = _bedrock_motd(ctx).encode("utf-8", "replace")
        return b"\x1c" + stamp + SERVER_GUID + magic + struct.pack(">H", len(motd)) + motd
    if pid == 0x05 and len(data) >= 18:  # open connection request 1
        magic = data[1:17]
        ctx.session.emit("PROBE", {"protocol": "bedrock-raknet", "action": "open1",
                                   "protocol_version": data[17] if len(data) > 17 else 0})
        return b"\x06" + magic + SERVER_GUID + b"\x00" + struct.pack(">H", 1400)
    if pid == 0x07 and len(data) >= 34:  # open connection request 2
        magic = data[1:17]
        addr = data[17:24]
        mtu = data[24:26]
        ctx.session.emit("PROBE", {"protocol": "bedrock-raknet", "action": "open2",
                                   "mtu": struct.unpack(">H", mtu)[0]})
        return b"\x08" + magic + SERVER_GUID + addr + mtu + b"\x00"
    if pid == 0x19:  # Peer sent a server-only error. Do not reply to it.
        return None
    if pid == 0xfe:  # game packet (login/encryption); capture only
        ctx.session.emit("PROBE", {"protocol": "bedrock-game", "size": len(data)})
        return None
    ctx.session.emit("PROBE", {"protocol": "bedrock-raknet", "action": "unknown",
                               "packet_id": pid, "size": len(data)})
    return None


UDP_HANDLERS = {25565: query_handler, 19132: bedrock_handler, 19133: bedrock_handler}


def register(reg):
    reg.register(25565, minecraft_handler, "minecraft")
    reg.register(25575, rcon_handler, "minecraft-rcon")
    # BungeeCord / Waterfall proxy listener speaks the same handshake.
    reg.register(25577, minecraft_handler, "minecraft-proxy")
