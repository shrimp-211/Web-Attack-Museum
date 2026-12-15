"""Miscellaneous TCP service simulators: rsync, RTSP, RPC/NFS, BGP, iSCSI, AFP, XMPP, Kerberos, IRC, Minecraft."""
from __future__ import annotations

import base64
import json
import os
import struct
import time

from ..util import b64d, b64e, rand_id
from .base import Ctx


# ----------------------------------------------------------------------------
# rsync
# ----------------------------------------------------------------------------
async def rsync_handler(ctx: Ctx):
    p = ctx.persona
    await ctx.sendline("@RSYNCD: 31.0")
    line = await ctx.read_line_text(timeout=120)
    if line:
        ctx.session.emit("PROBE", {"protocol": "rsync", "client": line[:200]})
    modules = ["backup", "public", "home", "deploy"]
    for m in modules:
        await ctx.sendline(f"{m:<15}\t{ctx.persona.env_type} - {m} share")
    await ctx.sendline("@RSYNCD: EXIT")
    ctx.session.emit("EXIT", {"reason": "rsync_module_list"})


# ----------------------------------------------------------------------------
# RTSP
# ----------------------------------------------------------------------------
async def rtsp_handler(ctx: Ctx):
    p = ctx.persona
    stream = f"rtsp://{p.hostname}.{p.domain}/live/ch0"
    while not ctx.closed:
        line = await ctx.read_line_text(timeout=300)
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        method = parts[0].upper()
        cseq = "1"
        headers = {}
        while True:
            h = await ctx.read_line_text(timeout=30)
            if not h:
                break
            if ":" in h:
                k, v = h.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        cseq = headers.get("cseq", "1")
        ctx.session.emit("PROBE", {"protocol": "rtsp", "method": method, "url": parts[1] if len(parts) > 1 else ""})
        if method == "OPTIONS":
            await ctx.send(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, GET_PARAMETER\r\n\r\n")
        elif method == "DESCRIBE":
            sdp = (f"v=0\r\no=- 0 0 IN IP4 {p.hosts[0]['ip']}\r\ns=IP Camera Stream\r\n"
                   "t=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
                   f"a=control:{stream}/track1\r\n")
            await ctx.send(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\n"
                           f"Content-Length: {len(sdp)}\r\nContent-Base: {stream}/\r\n\r\n{sdp}")
        elif method == "SETUP":
            await ctx.send(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nSession: {rand_id('', 8)}\r\n\r\n")
        elif method == "PLAY":
            await ctx.send(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: {rand_id('', 8)}\r\n\r\n")
        elif method == "TEARDOWN":
            await ctx.send(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n")
            break
        else:
            await ctx.send(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n")
    ctx.session.emit("EXIT", {"reason": "rtsp_disconnect"})


# ----------------------------------------------------------------------------
# RPCbind / NFS
# ----------------------------------------------------------------------------
def _rpc_reply(xid: int, accept_stat: int = 0, body: bytes = b"") -> bytes:
    return (struct.pack(">IIII", xid, 1, 0, 0) + struct.pack(">I", 0) + struct.pack(">I", 0) +
            struct.pack(">I", accept_stat) + body)


async def rpcbind_handler(ctx: Ctx):
    while not ctx.closed:
        hdr = await ctx.read_exact(4, timeout=300)
        if len(hdr) < 4:
            break
        frag = struct.unpack(">I", hdr)[0] & 0x7fffffff
        body = await ctx.read_exact(min(frag, 65535), timeout=30)
        if len(body) < 24:
            continue
        xid, mtype, rpcvers, prog, vers, proc = struct.unpack(">IIIIII", body[:24])
        ctx.session.emit("PROBE", {"protocol": "rpcbind", "prog": prog, "vers": vers, "proc": proc})
        if proc == 4:  # DUMP
            entries = [(100000, 2, 6, 111), (100003, 3, 6, 2049), (100005, 3, 6, 20048),
                       (100021, 4, 6, 2049), (100024, 1, 6, 32768), (100133, 1, 6, 830)]
            data = struct.pack(">I", 1)
            for e in entries:
                data += struct.pack(">IIII", e[0], e[1], e[2], e[3])
            reply = _rpc_reply(xid, 0, data) + struct.pack(">I", 0)
            await ctx.send(struct.pack(">I", len(reply) | 0x80000000) + reply)
        else:
            reply = _rpc_reply(xid, 0, b"")
            await ctx.send(struct.pack(">I", len(reply) | 0x80000000) + reply)
    ctx.session.emit("EXIT", {"reason": "rpcbind_disconnect"})


async def nfs_handler(ctx: Ctx):
    while not ctx.closed:
        hdr = await ctx.read_exact(4, timeout=300)
        if len(hdr) < 4:
            break
        frag = struct.unpack(">I", hdr)[0] & 0x7fffffff
        body = await ctx.read_exact(min(frag, 65535), timeout=30)
        if len(body) < 24:
            continue
        xid, mtype, rpcvers, prog, vers, proc = struct.unpack(">IIIIII", body[:24])
        ctx.session.emit("PROBE", {"protocol": "nfs", "prog": prog, "vers": vers, "proc": proc})
        if proc == 0:
            reply = _rpc_reply(xid, 0, b"")
        else:
            reply = _rpc_reply(xid, 2, b"")  # PROG_MISMATCH-ish
        await ctx.send(struct.pack(">I", len(reply) | 0x80000000) + reply)
    ctx.session.emit("EXIT", {"reason": "nfs_disconnect"})


# ----------------------------------------------------------------------------
# BGP
# ----------------------------------------------------------------------------
def _bgp_open(my_as=64512, router_id="10.10.10.1") -> bytes:
    body = struct.pack(">BHH", 4, my_as, 180) + bytes.fromhex("0a0a0a01") + b"\x00"
    return b"\xff" * 16 + struct.pack(">HB", 19 + len(body), 1) + body


async def bgp_handler(ctx: Ctx):
    hdr = await ctx.read_exact(19, timeout=120)
    if len(hdr) < 19 or hdr[:16] != b"\xff" * 16:
        return
    length, mtype = struct.unpack(">HB", hdr[16:19])
    body = await ctx.read_exact(max(0, length - 19), timeout=30)
    ctx.session.emit("PROBE", {"protocol": "bgp", "msg_type": mtype})
    if mtype == 1:
        try:
            version, asn, hold, rid = struct.unpack(">BHH4s", body[:9])
            ctx.session.meta["bgp_asn"] = asn
            ctx.session.emit("PROBE", {"protocol": "bgp", "peer_asn": asn, "router_id": rid.hex()})
        except Exception:
            pass
        await ctx.send(_bgp_open())
    elif mtype == 4:
        await ctx.send(b"\xff" * 16 + struct.pack(">HB", 19, 4))
    await ctx.sleep(1.0)
    ctx.session.emit("EXIT", {"reason": "bgp_disconnect"})


# ----------------------------------------------------------------------------
# iSCSI
# ----------------------------------------------------------------------------
async def iscsi_handler(ctx: Ctx):
    hdr = await ctx.read_exact(48, timeout=60)
    if len(hdr) < 48:
        return
    opcode = hdr[0] & 0x3f
    ctx.session.emit("PROBE", {"protocol": "iscsi", "opcode": opcode})
    if opcode == 0x03:  # Login request
        isid = hdr[8:14]
        tsih = hdr[14:16]
        resp = bytearray(48)
        resp[0] = 0x23  # Login response
        resp[1] = 0x80  # transit
        resp[2] = 0x00
        resp[3] = 0x00
        resp[8:14] = isid
        resp[14:16] = tsih
        resp[16:20] = hdr[16:20]  # ITT
        await ctx.send(bytes(resp))
    await ctx.sleep(0.5)
    ctx.session.emit("EXIT", {"reason": "iscsi_login"})


# ----------------------------------------------------------------------------
# AFP
# ----------------------------------------------------------------------------
async def afp_handler(ctx: Ctx):
    await ctx.send(struct.pack(">H", 6) + b"AFP3.4")
    data = await ctx.read(1024, timeout=60)
    ctx.session.emit("PROBE", {"protocol": "afp", "data": b64e(data[:100])})
    ctx.session.emit("EXIT", {"reason": "afp_disconnect"})


# ----------------------------------------------------------------------------
# XMPP
# ----------------------------------------------------------------------------
async def xmpp_handler(ctx: Ctx):
    p = ctx.persona
    sid = rand_id("", 12)
    await ctx.send(f"<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' id='{sid}' from='{p.domain}' version='1.0' xml:lang='en'>")
    await ctx.send("<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism><mechanism>SCRAM-SHA-1</mechanism></mechanisms><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>")
    while not ctx.closed:
        data = await ctx.read(8192, timeout=300)
        if not data:
            break
        text = data.decode("utf-8", "replace")
        ctx.session.emit("PROBE", {"protocol": "xmpp", "data": text[:400]})
        if "mechanism='PLAIN'" in text or 'mechanism="PLAIN"' in text:
            try:
                b64 = text.split(">", 2)[2].split("<", 1)[0].strip()
                raw = b64d(b64)
                parts = raw.split(b"\x00")
                user = parts[-2].decode("utf-8", "replace") if len(parts) >= 2 else ""
                pw = parts[-1].decode("utf-8", "replace") if parts else ""
                ok = ctx.session.login(user, pw, service="xmpp")
            except Exception:
                ok = False
            if ok:
                await ctx.send("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
            else:
                await ctx.send("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>"
                               "<not-authorized/></failure>")
        elif "<auth" in text:
            await ctx.send("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><not-authorized/></failure>")
        elif "stream:stream" in text:
            await ctx.send(f"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' id='{sid}' from='{p.domain}' version='1.0'>")
    ctx.session.emit("EXIT", {"reason": "xmpp_disconnect"})


# ----------------------------------------------------------------------------
# Kerberos (minimal error response)
# ----------------------------------------------------------------------------
async def kerberos_handler(ctx: Ctx):
    hdr = await ctx.read_exact(4, timeout=60)
    if len(hdr) < 4:
        return
    length = struct.unpack(">I", hdr)[0]
    body = await ctx.read_exact(min(length, 65535), timeout=30) if length else b""
    ctx.session.emit("PROBE", {"protocol": "kerberos", "size": length,
                               "hint": body[:64].hex()})
    # KRB-ERROR: application tag 30, sequence { pvno 5, msg-type 30, stime, susec, error-code 25 (preauth required), realm, sname }
    import datetime
    now = datetime.datetime.utcnow()
    t = now.strftime("%Y%m%d%H%M%SZ").encode()
    realm = ctx.persona.domain.upper().encode()
    def tlv(tag, val):
        return bytes([tag, len(val)]) + val
    err = tlv(0xA0, tlv(0x02, b"\x05") + tlv(0xA1, tlv(0x02, b"\x1e")) +
              tlv(0xA2, tlv(0x18, t) ) + tlv(0xA3, tlv(0x18, t)) +
              tlv(0xA4, tlv(0x02, b"\x19")) + tlv(0xA5, tlv(0x1B, realm)) +
              tlv(0xA6, tlv(0x30, tlv(0x1B, b"krbtgt/" + realm))))
    msg = tlv(0x7E, err)
    await ctx.send(struct.pack(">I", len(msg)) + msg)
    ctx.session.emit("EXIT", {"reason": "kerberos_preauth"})


# ----------------------------------------------------------------------------
# IRC
# ----------------------------------------------------------------------------
async def irc_handler(ctx: Ctx):
    p = ctx.persona
    host = p.hostname
    await ctx.sendline(f":{host} NOTICE * :*** Looking up your hostname...")
    nick = "user"
    while not ctx.closed:
        line = await ctx.read_line_text(timeout=300)
        if not line:
            break
        parts = line.strip().split()
        if not parts:
            continue
        cmd = parts[0].upper()
        if cmd == "NICK" and len(parts) > 1:
            nick = parts[1][:32]
        elif cmd == "USER":
            await ctx.sendline(f":{host} 001 {nick} :Welcome to the {p.domain} IRC Network {nick}!~{nick}@10.10.10.100")
            await ctx.sendline(f":{host} 002 {nick} :Your host is {host}, running version 2.12")
            await ctx.sendline(f":{host} 003 {nick} :This server was created Thu Dec 10 2026")
            await ctx.sendline(f":{host} 004 {nick} {host} 2.12 iowghraAsORTVSxNCWqBzvdHtGpI")
            await ctx.sendline(f":{host} 375 {nick} :- {host} Message of the Day -")
            await ctx.sendline(f":{host} 372 {nick} :- Internal IRC for operations team.")
            await ctx.sendline(f":{host} 376 {nick} :End of /MOTD command.")
        elif cmd == "PASS":
            ctx.session.auth(nick, parts[1] if len(parts) > 1 else "", True, service="irc")
        elif cmd == "JOIN":
            chan = parts[1] if len(parts) > 1 else "#general"
            await ctx.sendline(f":{nick}!~{nick}@10.10.10.100 JOIN {chan}")
        elif cmd == "QUIT":
            break
        elif cmd == "PING":
            await ctx.sendline(f":{host} PONG {host} :{parts[1] if len(parts) > 1 else ''}")
    ctx.session.emit("EXIT", {"reason": "irc_disconnect"})


# ----------------------------------------------------------------------------
# Minecraft status ping
# ----------------------------------------------------------------------------
async def minecraft_handler(ctx: Ctx):
    p = ctx.persona

    async def read_varint():
        num = 0
        shift = 0
        while True:
            b = await ctx.read(1, timeout=30)
            if not b:
                return None
            val = b[0]
            num |= (val & 0x7f) << shift
            if not val & 0x80:
                return num
            shift += 7
            if shift > 35:
                return None

    def write_varint(n: int) -> bytes:
        out = b""
        while True:
            b = n & 0x7f
            n >>= 7
            if n:
                out += bytes([b | 0x80])
            else:
                out += bytes([b])
                return out

    try:
        length = await read_varint()
        if length is None:
            return
        packet = await ctx.read_exact(length, timeout=30)
        pid = packet[0]
        if pid != 0x00:
            return
        # protocol version, address string, port, next state
        pos = 1
        # varint protocol
        shift = 0
        proto = 0
        while pos < len(packet):
            b = packet[pos]; pos += 1
            proto |= (b & 0x7f) << shift
            if not b & 0x80:
                break
            shift += 7
        alen = packet[pos]; pos += 1
        addr = packet[pos:pos + alen].decode("utf-8", "replace"); pos += alen
        port = struct.unpack(">H", packet[pos:pos + 2])[0]; pos += 2
        state = packet[pos] if pos < len(packet) else 1
        ctx.session.emit("PROBE", {"protocol": "minecraft", "protocol_version": proto,
                                   "address": addr, "port": port, "next_state": state})
        if state != 1:
            ctx.session.emit("EXIT", {"reason": "minecraft_login"})
            return
        # status request
        ln = await read_varint()
        if ln is None:
            return
        await ctx.read_exact(ln, timeout=30)
        status = {
            "version": {"name": "Paper 1.20.4", "protocol": 765},
            "players": {"max": 20, "online": 3, "sample": [
                {"name": "admin", "id": "00000000-0000-0000-0000-000000000001"},
                {"name": "dev", "id": "00000000-0000-0000-0000-000000000002"}]},
            "description": {"text": f"{p.env_type}\nWelcome to {p.hostname}"},
            "favicon": "data:image/png;base64,iVBORw0KGgo=",
            "enforcesSecureChat": False,
        }
        j = json.dumps(status).encode()
        payload = b"\x00" + write_varint(len(j)) + j
        await ctx.send(write_varint(len(payload)) + payload)
        # ping/pong
        ln = await read_varint()
        if ln is not None:
            ping = await ctx.read_exact(ln, timeout=10)
            if ping:
                await ctx.send(write_varint(len(ping)) + ping)
    except Exception:
        pass
    ctx.session.emit("EXIT", {"reason": "minecraft_disconnect"})


def register(reg):
    reg.register(873, rsync_handler, "rsync")
    reg.register(554, rtsp_handler, "rtsp")
    reg.register(111, rpcbind_handler, "rpcbind")
    reg.register(2049, nfs_handler, "nfs")
    reg.register(179, bgp_handler, "bgp")
    reg.register(3260, iscsi_handler, "iscsi")
    reg.register(548, afp_handler, "afp")
    reg.register(5222, xmpp_handler, "xmpp")
    reg.register(5280, xmpp_handler, "xmpp")
    reg.register(88, kerberos_handler, "kerberos")
    reg.register(6667, irc_handler, "irc")
    reg.register(6697, irc_handler, "irc")
    reg.register(25565, minecraft_handler, "minecraft")
