"""UDP protocol simulators: DNS, SNMP, NTP, DHCP, TFTP, RADIUS, SIP, CoAP, SSDP, mDNS, Syslog."""
from __future__ import annotations

import binascii
import random
import socket
import struct
import time

from ..util import b64e


# ----------------------------------------------------------------------------
# DNS
# ----------------------------------------------------------------------------
def _parse_qname(data: bytes, off: int):
    labels = []
    while off < len(data) and data[off] != 0:
        ln = data[off]
        if ln & 0xc0:
            break
        off += 1
        labels.append(data[off:off + ln].decode("latin-1", "replace"))
        off += ln
    if off < len(data):
        off += 1
    return ".".join(labels), off


def _enc_name(name: str) -> bytes:
    out = b""
    for part in name.strip(".").split("."):
        if part:
            out += bytes([len(part)]) + part.encode()
    return out + b"\x00"


def dns_response(data: bytes, ctx) -> bytes | None:
    if len(data) < 12:
        return None
    txid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    if qd < 1:
        return None
    qname, off = _parse_qname(data, 12)
    if off + 4 > len(data):
        return None
    qtype, qclass = struct.unpack(">HH", data[off:off + 4])
    off += 4
    question = data[12:off]
    ctx.session.emit("PROBE", {"protocol": "dns", "qname": qname[:200], "qtype": qtype})
    zone = ctx.persona.dns
    answers = []
    name_l = qname.lower().rstrip(".")
    ip = None
    for k, v in zone.items():
        if k.lower().rstrip(".") == name_l:
            ip = v
            break
    if ip is None and ctx.persona.hostname.lower() == name_l.split(".")[0]:
        ip = next((h["ip"] for h in ctx.persona.hosts if h["hostname"] == ctx.persona.hostname), None)
    rcode = 0
    if qtype in (1, 255) and ip:
        try:
            answers.append(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton(ip))
        except OSError:
            pass
    elif qtype == 28 and ip:
        packed = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
        answers.append(b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 300, 16) + packed)
    elif qtype == 12:
        for h in ctx.persona.hosts:
            if h["ip"] == ".".join(reversed(qname.split(".")[:4])):
                target = _enc_name(h["hostname"] + "." + ctx.persona.domain)
                answers.append(b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 300, len(target)) + target)
                break
    elif qtype == 15:
        target = _enc_name(ctx.persona.hostname + "." + ctx.persona.domain)
        rdata = struct.pack(">H", 10) + target
        answers.append(b"\xc0\x0c" + struct.pack(">HHIH", 15, 1, 300, len(rdata)) + rdata)
    elif qtype == 16:
        txt = b"\x0b" + b"v=spf1 -all" if name_l.startswith(ctx.persona.domain) else b"\x04fake"
        answers.append(b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(txt)) + txt)
    elif qtype == 6:
        rdata = _enc_name("ns1." + ctx.persona.domain) + _enc_name("admin." + ctx.persona.domain) + struct.pack(">IIIII", 2026121201, 3600, 600, 86400, 300)
        answers.append(b"\xc0\x0c" + struct.pack(">HHIH", 6, 1, 300, len(rdata)) + rdata)
    else:
        rcode = 3
    flags_out = 0x8180 | rcode
    header = struct.pack(">HHHHHH", txid, flags_out, 1, len(answers), 0, 0)
    return header + question + b"".join(answers)


def dns_handler(data: bytes, ctx) -> bytes | None:
    return dns_response(data, ctx)


async def dns_tcp_handler(ctx):
    while not ctx.closed:
        hdr = await ctx.read_exact(2, timeout=300)
        if len(hdr) < 2:
            break
        n = struct.unpack(">H", hdr)[0]
        data = await ctx.read_exact(n, timeout=10)
        resp = dns_response(data, ctx)
        if resp:
            await ctx.send(struct.pack(">H", len(resp)) + resp)
    ctx.session.emit("EXIT", {"reason": "dns_tcp_disconnect"})


# ----------------------------------------------------------------------------
# SNMP
# ----------------------------------------------------------------------------
SNMP_OIDS = {
    "1.3.6.1.2.1.1.1.0": lambda p: (0x04, f"Linux {p.hostname} {p.kernel} #1 SMP {p.os_name} {p.os_version} x86_64".encode()),
    "1.3.6.1.2.1.1.3.0": lambda p: (0x43, struct.pack(">I", 139421200)),
    "1.3.6.1.2.1.1.4.0": lambda p: (0x04, b"admin@localhost"),
    "1.3.6.1.2.1.1.5.0": lambda p: (0x04, p.hostname.encode()),
    "1.3.6.1.2.1.1.6.0": lambda p: (0x04, f"{p.env_type}".encode()),
    "1.3.6.1.2.1.2.1.0": lambda p: (0x02, b"\x00\x00\x00\x04"),
}


def _ber_tlv(tag: int, val: bytes) -> bytes:
    if len(val) < 128:
        return bytes([tag, len(val)]) + val
    ln = len(val)
    out = b""
    while ln:
        out = bytes([ln & 0xff]) + out
        ln >>= 8
    return bytes([tag, 0x80 | len(out)]) + out + val


def _ber_len(data: bytes, i: int):
    ln = data[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7f
        ln = int.from_bytes(data[i:i + n], "big")
        i += n
    return ln, i


def _ber_children(data: bytes):
    out = []
    i = 0
    while i < len(data):
        tag = data[i]; i += 1
        ln, i = _ber_len(data, i)
        out.append((tag, data[i:i + ln]))
        i += ln
    return out


def _decode_oid(b: bytes) -> str:
    if not b:
        return ""
    first = b[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for x in b[1:]:
        val = (val << 7) | (x & 0x7f)
        if not x & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _encode_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7f]
        p >>= 7
        while p:
            enc.append((p & 0x7f) | 0x80)
            p >>= 7
        out += bytes(reversed(enc))
    return out


def snmp_handler(data: bytes, ctx) -> bytes | None:
    try:
        items = _ber_children(data)
        if len(items) < 3 or items[0][0] != 0x30:
            return None
        inner = _ber_children(items[0][1])
        version = int.from_bytes(inner[0][1], "big")
        community = inner[1][1].decode("latin-1", "replace")
        pdu = inner[2]
    except Exception:
        return None
    ctx.session.emit("PROBE", {"protocol": "snmp", "community": community, "version": version})
    reqid, errstat, errindex = 0, 0, 0
    oids = []
    try:
        if pdu[0] in (0xA0, 0xA1):
            fields = _ber_children(pdu[1])
            reqid = int.from_bytes(fields[0][1], "big")
            vbl = _ber_children(fields[3][1])
            for vb in vbl:
                parts = _ber_children(vb[1])
                oids.append(_decode_oid(parts[0][1]))
    except Exception:
        return None
    varbinds = b""
    for oid in oids or ["1.3.6.1.2.1.1.1.0"]:
        fn = SNMP_OIDS.get(oid) or SNMP_OIDS["1.3.6.1.2.1.1.1.0"]
        tag, val = fn(ctx.persona)
        varbinds += _ber_tlv(0x30, _ber_tlv(0x06, _encode_oid(oid if oid in SNMP_OIDS else "1.3.6.1.2.1.1.1.0")) +
                             _ber_tlv(tag, val))
    resp_pdu = _ber_tlv(0xA2, _ber_tlv(0x02, struct.pack(">i", reqid)) +
                        _ber_tlv(0x02, b"\x00") + _ber_tlv(0x02, b"\x00") + _ber_tlv(0x30, varbinds))
    return _ber_tlv(0x30, _ber_tlv(0x02, bytes([version & 0xff])) +
                    _ber_tlv(0x04, community.encode()) + resp_pdu)


# ----------------------------------------------------------------------------
# NTP
# ----------------------------------------------------------------------------
def ntp_handler(data: bytes, ctx) -> bytes | None:
    if len(data) < 48:
        return None
    ctx.session.emit("PROBE", {"protocol": "ntp", "version": (data[0] >> 3) & 7,
                               "mode": data[0] & 7})
    now = time.time() + 2208988800
    sec = int(now)
    frac = int((now - sec) * 2 ** 32)
    out = bytearray(48)
    out[0] = 0x24  # v4, server
    out[1] = 2     # stratum
    out[2] = 6     # poll
    out[3] = 0xEC  # precision
    out[4:8] = struct.pack(">I", 1 << 16)
    out[8:12] = struct.pack(">I", 1 << 16)
    out[12:16] = b"GPS\x00"[:4]
    out[16:24] = struct.pack(">II", sec, frac)
    out[24:32] = struct.pack(">II", sec, frac)
    out[32:40] = struct.pack(">II", sec, frac)
    out[40:48] = data[40:48]
    return bytes(out)


# ----------------------------------------------------------------------------
# DHCP
# ----------------------------------------------------------------------------
def dhcp_handler(data: bytes, ctx) -> bytes | None:
    if len(data) < 240:
        return None
    xid = data[4:8]
    chaddr = data[28:34]
    ctx.session.emit("PROBE", {"protocol": "dhcp", "mac": chaddr.hex(":"),
                               "message": "discover" if data[242:243] == b"\x01" else "request"})
    base = "192.168.88."
    reply = bytearray(240 + 64)
    reply[0] = 2      # BOOTREPLY
    reply[1] = 1
    reply[2] = 6
    reply[3] = 0
    reply[4:8] = xid
    reply[10:12] = b"\x00\x00"
    reply[16:20] = socket.inet_aton(base + "150")
    reply[20:24] = socket.inet_aton(base + "1")
    reply[24:28] = socket.inet_aton(base + "1")
    reply[28:34] = chaddr
    reply[236:240] = b"\x63\x82\x53\x63"
    opts = (b"\x35\x01\x02" +  # DHCPOFFER
            b"\x01\x04" + socket.inet_aton("255.255.255.0") +
            b"\x03\x04" + socket.inet_aton(base + "1") +
            b"\x06\x04" + socket.inet_aton(base + "1") +
            b"\x33\x04" + struct.pack(">I", 86400) +
            b"\x36\x04" + socket.inet_aton(base + "1") +
            b"\xff")
    reply[240:240 + len(opts)] = opts
    return bytes(reply[:240 + len(opts)])


# ----------------------------------------------------------------------------
# TFTP
# ----------------------------------------------------------------------------
def tftp_handler(data: bytes, ctx) -> bytes | None:
    if len(data) < 4:
        return None
    opcode = struct.unpack(">H", data[:2])[0]
    ctx.session.emit("PROBE", {"protocol": "tftp", "opcode": opcode,
                               "request": data[2:80].decode("latin-1", "replace").strip("\x00")})
    if opcode in (1, 2):
        return struct.pack(">HH", 5, 1) + b"File not found\x00"
    return None


# ----------------------------------------------------------------------------
# RADIUS
# ----------------------------------------------------------------------------
def radius_handler(data: bytes, ctx) -> bytes | None:
    if len(data) < 20:
        return None
    code, ident, length = data[0], data[1], struct.unpack(">H", data[2:4])[0]
    attrs = {}
    i = 20
    while i + 2 <= min(length, len(data)):
        t, l = data[i], data[i + 1]
        if l < 2 or i + l > len(data):
            break
        attrs.setdefault(t, []).append(data[i + 2:i + l])
        i += l
    user = attrs.get(1, [b""])[0].decode("utf-8", "replace")
    pw = attrs.get(2, [b""])[0]
    ctx.session.emit("PROBE", {"protocol": "radius", "code": code, "username": user[:100]})
    ok = False
    if user or pw:
        ok = ctx.session.login(user, b64e(pw) if pw else "", service="radius",
                               credential_type="radius_user_password",
                               extra={"nas": (attrs.get(4, [b''])[0]).hex()})
    # Access-Accept (2) / Access-Reject (3)
    reply = bytes([2 if ok else 3, ident]) + struct.pack(">H", 20) + b"\x00" * 16
    return reply


# ----------------------------------------------------------------------------
# SIP
# ----------------------------------------------------------------------------
def sip_handler(data: bytes, ctx) -> bytes | None:
    text = data.decode("utf-8", "replace")
    if not text.strip():
        return None
    lines = text.split("\r\n")
    method = lines[0].split(" ")[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    user = ""
    for h in ("to", "from"):
        v = headers.get(h, "")
        if "sip:" in v:
            user = v.split("sip:")[1].split("@")[0].strip("<>\"")
            break
    ctx.session.emit("PROBE", {"protocol": "sip", "method": method, "user": user[:100]})
    if user:
        ctx.session.auth(user, "", False, service="sip", credential_type="sip_uri",
                         extra={"method": method})
    via = headers.get("via", "SIP/2.0/UDP 127.0.0.1")
    frm = headers.get("from", "<sip:unknown@localhost>")
    to = headers.get("to", "<sip:100@localhost>")
    callid = headers.get("call-id", "unknown")
    cseq = headers.get("cseq", "1 OPTIONS")
    if method == "REGISTER":
        resp = (f"SIP/2.0 401 Unauthorized\r\nVia: {via}\r\nFrom: {frm}\r\nTo: {to}\r\n"
                f"Call-ID: {callid}\r\nCSeq: {cseq}\r\n"
                'WWW-Authenticate: Digest realm="' + ctx.persona.domain + '", nonce="' + binascii.hexlify(random.randbytes(8)).decode() + '", algorithm=MD5\r\n'
                "Content-Length: 0\r\n\r\n")
    elif method == "OPTIONS":
        resp = f"SIP/2.0 200 OK\r\nVia: {via}\r\nFrom: {frm}\r\nTo: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq}\r\nAllow: INVITE, ACK, CANCEL, OPTIONS, BYE, REGISTER, SUBSCRIBE, NOTIFY\r\nContent-Length: 0\r\n\r\n"
    elif method == "INVITE":
        resp = f"SIP/2.0 100 Trying\r\nVia: {via}\r\nFrom: {frm}\r\nTo: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n"
    else:
        resp = f"SIP/2.0 200 OK\r\nVia: {via}\r\nFrom: {frm}\r\nTo: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n"
    return resp.encode()


# ----------------------------------------------------------------------------
# CoAP
# ----------------------------------------------------------------------------
def coap_handler(data: bytes, ctx) -> bytes | None:
    if len(data) < 4:
        return None
    ver = (data[0] >> 6) & 3
    typ = (data[0] >> 4) & 3
    tkl = data[0] & 0xf
    code = data[1]
    msgid = data[2:4]
    token = data[4:4 + tkl]
    ctx.session.emit("PROBE", {"protocol": "coap", "code": code, "type": typ,
                               "payload": data[4 + tkl:80].decode("latin-1", "replace")})
    payload = b"OK"
    header = bytes([0x60 | tkl, 0x45]) + msgid + token  # ACK, 2.05 Content
    return header + b"\xff" + payload


# ----------------------------------------------------------------------------
# SSDP / mDNS
# ----------------------------------------------------------------------------
def ssdp_handler(data: bytes, ctx) -> bytes | None:
    text = data.decode("latin-1", "replace")
    if "M-SEARCH" not in text:
        return None
    ctx.session.emit("PROBE", {"protocol": "ssdp", "request": text.split("\r\n")[0][:200]})
    p = ctx.persona
    st = ""
    for line in text.split("\r\n"):
        if line.lower().startswith("st:"):
            st = line.split(":", 1)[1].strip()
    usn = f"uuid:{binascii.hexlify(p.id.encode() + b'0' * 32)[:32].decode()}"
    resp = ("HTTP/1.1 200 OK\r\n"
            "CACHE-CONTROL: max-age=120\r\n"
            "EXT:\r\n"
            f"LOCATION: http://{p.hosts[0]['ip']}:80/description.xml\r\n"
            "SERVER: Linux/5.15 UPnP/1.1 MiniUPnPd/2.3.1\r\n"
            f"ST: {st or 'upnp:rootdevice'}\r\n"
            f"USN: {usn}::{st or 'upnp:rootdevice'}\r\n"
            "Content-Length: 0\r\n\r\n")
    return resp.encode()


def mdns_handler(data: bytes, ctx) -> bytes | None:
    if len(data) < 12:
        return None
    qname, off = _parse_qname(data, 12)
    if off + 4 > len(data):
        return None
    qtype, qclass = struct.unpack(">HH", data[off:off + 4])
    ctx.session.emit("PROBE", {"protocol": "mdns", "qname": qname[:200], "qtype": qtype})
    txid, flags = struct.unpack(">HH", data[:4])
    name_l = qname.lower()
    answers = b""
    p = ctx.persona
    if name_l.endswith(".local") and qtype in (1, 255):
        host = name_l[:-6]
        ip = next((h["ip"] for h in p.hosts if h["hostname"].split(".")[0].lower() == host), None)
        if ip:
            rdata = socket.inet_aton(ip)
            answers = _enc_name(qname) + struct.pack(">HHIH", 1, 1, 120, 4) + rdata
    resp_flags = 0x8400
    return struct.pack(">HHHHHH", txid, resp_flags, 0, 1 if answers else 0, 0, 0) + answers


# ----------------------------------------------------------------------------
# Syslog
# ----------------------------------------------------------------------------
def syslog_handler(data: bytes, ctx) -> bytes | None:
    text = data.decode("utf-8", "replace")[:1050]
    pri = 0
    try:
        if text.startswith("<"):
            pri = int(text[1:text.index(">")])
    except Exception:
        pass
    ctx.session.emit("PROBE", {"protocol": "syslog", "pri": pri, "message": text[:800]})
    # also store as raw content? keep in event only
    return None


# ----------------------------------------------------------------------------
# WireGuard / OpenVPN / IKE probes
# ----------------------------------------------------------------------------
def wireguard_handler(data: bytes, ctx) -> bytes | None:
    if len(data) >= 4 and data[:4] == b"\x01\x00\x00\x00":
        ctx.session.emit("PROBE", {"protocol": "wireguard", "type": "handshake_initiation"})
    elif len(data) >= 4 and data[:4] == b"\x02\x00\x00\x00":
        ctx.session.emit("PROBE", {"protocol": "wireguard", "type": "handshake_response"})
    return None


def openvpn_handler(data: bytes, ctx) -> bytes | None:
    ctx.session.emit("PROBE", {"protocol": "openvpn", "opcode": (data[0] >> 3) if data else 0,
                               "size": len(data)})
    return None


def quic_handler(data: bytes, ctx) -> bytes | None:
    ctx.session.emit("PROBE", {"protocol": "quic", "size": len(data)})
    return None


HANDLERS = {
    53: dns_handler, 5353: mdns_handler, 161: snmp_handler, 162: snmp_handler,
    123: ntp_handler, 67: dhcp_handler, 68: dhcp_handler, 69: tftp_handler,
    1812: radius_handler, 1813: radius_handler, 5060: sip_handler, 5061: sip_handler,
    5683: coap_handler, 5684: coap_handler, 1900: ssdp_handler, 514: syslog_handler,
    51820: wireguard_handler, 1194: openvpn_handler, 443: quic_handler,
    500: lambda d, c: (c.session.emit("PROBE", {"protocol": "ike", "size": len(d)}) or None),
}

# TCP registrations from this module
TCP_REGISTRY = {53: dns_tcp_handler}
