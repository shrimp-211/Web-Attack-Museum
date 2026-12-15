"""Windows-ish protocol simulators: SMB2, RDP, LDAP, VNC, MSRPC."""
from __future__ import annotations

import base64
import hashlib
import os
import struct
import time

from ..util import b64e, rand_id
from .base import Ctx


# ----------------------------------------------------------------------------
# SMB2
# ----------------------------------------------------------------------------
def _smb2_header(command: int, status: int, message_id: int, flags=1, creds=1) -> bytes:
    return (b"\xfeSMB" + struct.pack("<H", 64) + struct.pack("<H", creds) +
            struct.pack("<I", status) + struct.pack("<H", command) + struct.pack("<H", creds) +
            struct.pack("<H", flags) + struct.pack("<I", 0) + struct.pack("<Q", message_id) +
            struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<Q", 0) + b"\x00" * 16)


def _ntlm_challenge() -> bytes:
    target = "CORP".encode("utf-16-le")
    blob = bytearray()
    blob += b"NTLMSSP\x00" + struct.pack("<I", 2)
    blob += struct.pack("<HHI", len(target), len(target), 48)
    blob += struct.pack("<I", 0xE28A8235)  # NEGOTIATE_UNICODE|OEM|REQUEST_TARGET|NTLM|ALWAYS_SIGN|EXTENDED_SESSIONSECURITY|TARGET_INFO|VERSION|128|56
    blob += os.urandom(8)
    blob += b"\x00" * 8
    blob += struct.pack("<HHI", len(target), len(target), 48 + 8)
    blob += struct.pack("<I", 0x0A000000) + bytes([10, 0, 0x63, 0x45, 0, 0, 0])
    blob += b"\x00" * 8
    blob += target
    return bytes(blob)


async def smb_handler(ctx: Ctx):
    p = ctx.persona
    sessions = {}
    while not ctx.closed:
        hdr = await ctx.read_exact(4, timeout=300)
        if not hdr:
            break
        if hdr == b"\xfeSMB":
            rest = await ctx.read_exact(60, timeout=30)
            data = hdr + rest
        elif hdr == b"\xffSMB":
            # SMB1 negotiate -> reply with an SMB2-style negotiation is not valid;
            # log and let the client fail over to SMB2.
            rest = await ctx.read_exact(32, timeout=10)
            ctx.session.emit("PROBE", {"protocol": "smb1", "note": "legacy negotiate"})
            break
        elif hdr == b"\x00\x00\x00\x00":
            continue
        else:
            ctx.session.emit("PROBE", {"protocol": "smb", "note": "unknown header"})
            break
        if len(data) < 64:
            break
        command = struct.unpack("<H", data[12:14])[0]
        message_id = struct.unpack("<Q", data[24:32])[0]
        if command == 0:  # NEGOTIATE
            body = (struct.pack("<H", 65) + struct.pack("<H", 1) + struct.pack("<H", 0x0210) +
                    struct.pack("<H", 0) + os.urandom(16) + struct.pack("<I", 0x0000002F) +
                    struct.pack("<I", 8388608) + struct.pack("<I", 8388608) + struct.pack("<I", 8388608) +
                    struct.pack("<Q", int(time.time() * 1e7)) + struct.pack("<Q", int(time.time() * 1e7)) +
                    struct.pack("<H", 128) + struct.pack("<H", 0) + struct.pack("<I", 0))
            await ctx.send(_smb2_header(0, 0, message_id) + body)
        elif command == 1:  # SESSION_SETUP
            if 3 not in sessions:
                sessions[3] = True
                challenge = _ntlm_challenge()
                body = (struct.pack("<H", 9) + struct.pack("<H", 0) +
                        struct.pack("<H", 72) + struct.pack("<H", len(challenge)) +
                        struct.pack("<I", 0) + challenge)
                await ctx.send(_smb2_header(1, 0xC0000016, message_id) + body)
            else:
                # extract NTLM AUTHENTICATE
                idx = data.find(b"NTLMSSP\x00\x03")
                user, domain = "", ""
                if idx != -1:
                    try:
                        base = idx
                        ulen, umax, uoff = struct.unpack("<HHI", data[base + 36:base + 44])
                        dlen, dmax, doff = struct.unpack("<HHI", data[base + 28:base + 36])
                        user = data[base + uoff:base + uoff + ulen].decode("utf-16-le", "replace")
                        domain = data[base + doff:base + doff + dlen].decode("utf-16-le", "replace")
                    except Exception:
                        pass
                if user:
                    ctx.session.auth(f"{domain}\\{user}" if domain else user, "", False,
                                     service="smb", credential_type="ntlm", extra={"domain": domain})
                body = struct.pack("<H", 9) + struct.pack("<H", 0) + struct.pack("<H", 72) + struct.pack("<I", 0)
                await ctx.send(_smb2_header(1, 0xC000006D, message_id) + body)
        elif command == 3:  # TREE_CONNECT
            body = struct.pack("<H", 16) + struct.pack("<B", 0) + struct.pack("<B", 0) + struct.pack("<I", 0) + struct.pack("<I", 0)
            await ctx.send(_smb2_header(3, 0xC0000022, message_id) + body)
        elif command == 4:  # TREE_DISCONNECT
            await ctx.send(_smb2_header(4, 0, message_id) + struct.pack("<H", 4) + b"\x00\x00\x00\x00")
        elif command == 6:  # LOGOFF
            await ctx.send(_smb2_header(6, 0, message_id) + struct.pack("<H", 4) + struct.pack("<H", 0))
        elif command == 15:  # QUERY_INFO
            await ctx.send(_smb2_header(15, 0xC0000022, message_id) + struct.pack("<H", 9) + struct.pack("<I", 0))
        else:
            await ctx.send(_smb2_header(command, 0xC00000BB, message_id) + struct.pack("<H", 9) + struct.pack("<I", 0))
    ctx.session.emit("EXIT", {"reason": "smb_disconnect"})


# ----------------------------------------------------------------------------
# RDP
# ----------------------------------------------------------------------------
async def rdp_handler(ctx: Ctx):
    hdr = await ctx.read_exact(4, timeout=30)
    if len(hdr) < 4 or hdr[0] != 0x03:
        return
    length = struct.unpack(">H", hdr[2:4])[0]
    body = await ctx.read_exact(max(0, min(length, 65535) - 4), timeout=30)
    cookie = ""
    try:
        if b"Cookie: mstshash=" in body:
            cookie = body.split(b"Cookie: mstshash=")[1].split(b"\r\n")[0].decode("utf-8", "replace")
    except Exception:
        pass
    if cookie:
        ctx.session.auth(cookie, "", True, service="rdp", credential_type="rdp_cookie")
    ctx.session.emit("PROBE", {"protocol": "rdp", "cookie_user": cookie[:100],
                               "negotiation": b64e(body[:64])})
    # Connection Confirm with RDP security
    neg = b"\x02\x00\x08\x00" + struct.pack("<I", 0)  # TYPE_RDP_NEG_RSP, flags 0, len 8, selected protocol PROTOCOL_RDP
    x224 = b"\xd0" + struct.pack(">HH", 0x1234, 0x0000) + b"\x00" + neg
    pkt = b"\x03\x00" + struct.pack(">H", len(x224) + 4) + x224
    await ctx.send(pkt)
    await ctx.sleep(1.5)
    ctx.session.emit("EXIT", {"reason": "rdp_handshake_end"})


# ----------------------------------------------------------------------------
# LDAP
# ----------------------------------------------------------------------------
def _ber_len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xff]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _ber_parse(data: bytes):
    """Return list of (tag, value, end) at top level."""
    out = []
    i = 0
    while i < len(data):
        tag = data[i]; i += 1
        if i >= len(data):
            break
        l = data[i]; i += 1
        if l & 0x80:
            n = l & 0x7f
            l = int.from_bytes(data[i:i + n], "big")
            i += n
        out.append((tag, data[i:i + l]))
        i += l
    return out


async def ldap_handler(ctx: Ctx):
    p = ctx.persona
    while not ctx.closed:
        hdr = await ctx.read_exact(2, timeout=300)
        if len(hdr) < 2 or hdr[0] != 0x30:
            break
        l = hdr[1]
        if l & 0x80:
            n = l & 0x7f
            lb = await ctx.read_exact(n, timeout=10)
            if len(lb) < n:
                break
            total = int.from_bytes(lb, "big")
        else:
            total = l
        body = await ctx.read_exact(total, timeout=30)
        if len(body) < total:
            break
        items = _ber_parse(body)
        if len(items) < 2:
            continue
        msgid = int.from_bytes(items[0][1], "big") if items[0][1] else 0
        op = items[1]
        if op[0] == 0x60:  # BindRequest
            fields = _ber_parse(op[1])
            dn, pw = "", ""
            if len(fields) >= 3:
                dn = fields[1][1].decode("utf-8", "replace")
                if fields[2][0] == 0x80:
                    pw = fields[2][1].decode("utf-8", "replace")
            if dn or pw:
                ok = ctx.session.login(dn, pw, service="ldap")
            else:
                ok = False
            code = b"\x00" if ok else b"\x31"  # success / invalidCredentials(49)
            msg = b"" if ok else b"invalid credentials"
            result = _tlv(0x61, _tlv(0x0a, code) + _tlv(0x04, b"") + _tlv(0x04, msg) +
                          _tlv(0x0a, b"\x00") + _tlv(0x04, b""))
            await ctx.send(_tlv(0x30, _tlv(0x02, bytes([msgid])) + result))
        elif op[0] == 0x63:  # SearchRequest
            fields = _ber_parse(op[1])
            base = fields[0][1].decode("utf-8", "replace") if fields else ""
            scope = fields[1][1][0] if len(fields) > 1 and fields[1][1] else 2
            ctx.session.emit("PROBE", {"protocol": "ldap", "action": "search", "base": base[:200], "scope": scope})
            entries = b""
            if base == "" or "root" in base.lower():
                attrs = [_tlv(0x04, b"objectClass"), _tlv(0x04, b"namingContexts"),
                         _tlv(0x04, b"supportedLDAPVersion"), _tlv(0x04, b"defaultNamingContext")]
                vals = b"".join([_tlv(0x04, b"top"), _tlv(0x04, b"OpenLDAProotDSE"),
                                 _tlv(0x04, b"dc=corp,dc=local"), _tlv(0x04, b"3"),
                                 _tlv(0x04, b"dc=corp,dc=local")])
                entries += _tlv(0x64, _tlv(0x04, b"") + _tlv(0x30, _tlv(0x04, b"objectClass") + vals))
            result = _tlv(0x65, _tlv(0x0a, b"\x00") + _tlv(0x04, b"") + _tlv(0x04, b"") + _tlv(0x0a, b"\x00") + _tlv(0x04, b""))
            await ctx.send(_tlv(0x30, _tlv(0x02, bytes([msgid])) + entries + result))
        elif op[0] == 0x42:  # UnbindRequest
            break
        elif op[0] == 0x50:  # Abandon
            continue
        else:
            result = _tlv(0x65, _tlv(0x0a, b"\x00") + _tlv(0x04, b"") + _tlv(0x04, b"") + _tlv(0x0a, b"\x00") + _tlv(0x04, b""))
            await ctx.send(_tlv(0x30, _tlv(0x02, bytes([msgid])) + result))
    ctx.session.emit("EXIT", {"reason": "ldap_disconnect"})


# ----------------------------------------------------------------------------
# VNC
# ----------------------------------------------------------------------------
async def vnc_handler(ctx: Ctx):
    p = ctx.persona
    await ctx.send(b"RFB 003.008\n")
    ver = await ctx.read_exact(12, timeout=30)
    ctx.session.emit("PROBE", {"protocol": "vnc", "client_version": ver.decode("latin-1", "replace").strip()})
    await ctx.send(bytes([1, 2]))  # one security type: VNC Authentication
    sel = await ctx.read_exact(1, timeout=30)
    challenge = os.urandom(16)
    await ctx.send(challenge)
    resp = await ctx.read_exact(16, timeout=30)
    ok = False
    if resp:
        ok = ctx.session.login("", b64e(challenge + resp), service="vnc",
                               credential_type="vnc_des_response")
    await ctx.send(struct.pack(">I", 0 if ok else 1))  # SecurityResult
    if not ok:
        await ctx.sleep(0.5)
        ctx.session.emit("EXIT", {"reason": "vnc_auth_failed"})
        return
    client_init = await ctx.read_exact(1, timeout=30)
    if len(client_init) < 1:
        return
    name = ctx.persona.hostname.encode()[:64]
    server_init = (struct.pack(">HH", 1280, 800) + bytes([32, 24, 0, 1]) +
                   struct.pack(">HHH", 255, 255, 255) + bytes([16, 8, 0]) +
                   b"\x00\x00\x00" + struct.pack(">I", len(name)) + name)
    await ctx.send(server_init)
    await ctx.sleep(2.0)
    ctx.session.emit("EXIT", {"reason": "vnc_session_stub"})


# ----------------------------------------------------------------------------
# MSRPC (port 135)
# ----------------------------------------------------------------------------
async def msrpc_handler(ctx: Ctx):
    while not ctx.closed:
        hdr = await ctx.read_exact(16, timeout=300)
        if len(hdr) < 16:
            break
        version, ptype, flags, drep = hdr[0], hdr[1], hdr[2], hdr[3]
        fraglen = struct.unpack("<H", hdr[8:10])[0]
        callid = struct.unpack("<I", hdr[12:16])[0]
        body = await ctx.read_exact(max(0, min(fraglen, 65535) - 16), timeout=30)
        if ptype == 11:  # bind
            ctx.session.emit("PROBE", {"protocol": "msrpc", "action": "bind", "call_id": callid,
                                       "payload": b64e(body[:200])})
            transfer = bytes.fromhex("045D888AEB1CC9119FE808002B104860") + struct.pack("<H", 2)
            ack = (struct.pack("<H", 4280) + struct.pack("<H", 4280) + struct.pack("<I", 0x1234) +
                   struct.pack("<H", 0) + b"\x00" * 0 + struct.pack("<I", 1) +
                   struct.pack("<H", 0) + struct.pack("<H", 0) + transfer)
            out = (bytes([5, 12, 3, 0]) + b"\x00\x00" + struct.pack("<H", 16 + len(ack)) +
                   struct.pack("<H", 0) + struct.pack("<I", callid) + ack)
            await ctx.send(out)
        else:
            ctx.session.emit("PROBE", {"protocol": "msrpc", "action": f"ptype_{ptype}"})
            break
    ctx.session.emit("EXIT", {"reason": "msrpc_disconnect"})


def register(reg):
    reg.register(445, smb_handler, "smb")
    reg.register(139, smb_handler, "smb")
    reg.register(3389, rdp_handler, "rdp")
    reg.register(389, ldap_handler, "ldap")
    reg.register(636, ldap_handler, "ldap")
    reg.register(3268, ldap_handler, "ldap")
    reg.register(3269, ldap_handler, "ldap")
    reg.register(5900, vnc_handler, "vnc")
    reg.register(5901, vnc_handler, "vnc")
    reg.register(135, msrpc_handler, "msrpc")
