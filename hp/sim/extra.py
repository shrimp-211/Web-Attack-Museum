"""Additional TCP/UDP simulators: SOCKS5, PPTP, ICS, TACACS+, ZooKeeper,
STOMP, Git daemon, Cassandra, Bolt, NetBIOS/LLMNR/WS-Discovery and friends."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import time

from ..util import b64e, rand_id, sha256_hex
from .base import Ctx
from .misc import nfs_handler, rtsp_handler


# ---------------------------------------------------------------------------
# TACACS+ (49)
# ---------------------------------------------------------------------------
async def tacacs_handler(ctx: Ctx):
    hdr = await ctx.read_exact(12, timeout=120)
    if len(hdr) < 12:
        return
    ver, typ, seq, flags, sid, ln = struct.unpack(">BBBBII", hdr)
    body = await ctx.read_exact(min(ln, 65535), timeout=30) if ln else b""
    ctx.session.emit("AUTH", {
        "username": "", "success": False, "service": "tacacs",
        "stage": "authen_start", "tacacs_type": typ, "seq": seq,
        "flags": flags, "body_len": len(body)}, service="tacacs")
    msg = b"Authentication failed"
    rbody = bytes([0x01, 0x00]) + struct.pack(">H", len(msg)) + struct.pack(">H", 0) + msg
    resp = struct.pack(">BBBBII", 0xC0, 2, 2, 0, sid, len(rbody)) + rbody
    await ctx.send(resp)
    ctx.session.emit("EXIT", {"reason": "tacacs_reply"})


# ---------------------------------------------------------------------------
# SOCKS5 (1080)
# ---------------------------------------------------------------------------
async def socks5_handler(ctx: Ctx):
    greet = await ctx.read_exact(2, timeout=60)
    if len(greet) < 2 or greet[0] != 5:
        return
    nm = greet[1]
    methods = await ctx.read_exact(nm, timeout=10)
    use_auth = 0x02 in methods
    await ctx.send(bytes([5, 2 if use_auth else 0]))
    if use_auth:
        hdr = await ctx.read_exact(2, timeout=60)
        if len(hdr) < 2 or hdr[0] != 1:
            return
        user = (await ctx.read_exact(hdr[1], timeout=10)).decode("utf-8", "replace")
        plen_b = await ctx.read_exact(1, timeout=10)
        pw = (await ctx.read_exact(plen_b[0], timeout=10)).decode("utf-8", "replace") if plen_b else ""
        if not ctx.session.login(user, pw, service="socks5"):
            await ctx.send(bytes([1, 1]))
            ctx.session.emit("EXIT", {"reason": "socks5_auth_failed"})
            return
        ctx.session.meta["socks_user"] = user
        await ctx.send(bytes([1, 0]))
    req = await ctx.read_exact(4, timeout=60)
    if len(req) < 4:
        return
    ver, cmd, rsv, atyp = req
    target = ""
    if atyp == 1:
        target = ".".join(str(b) for b in await ctx.read_exact(4))
    elif atyp == 3:
        ln = (await ctx.read_exact(1))[0]
        target = (await ctx.read_exact(ln)).decode("utf-8", "replace")
    elif atyp == 4:
        target = (await ctx.read_exact(16)).hex()
    port_b = await ctx.read_exact(2, timeout=10)
    port = struct.unpack(">H", port_b)[0] if len(port_b) == 2 else 0
    ctx.session.emit("PROBE", {"protocol": "socks5", "cmd": cmd, "target": target[:120],
                               "port": port})
    # general failure
    await ctx.send(bytes([5, 1, 0, 1, 0, 0, 0, 0, 0, 0]))
    ctx.session.emit("EXIT", {"reason": "socks5_denied"})


# ---------------------------------------------------------------------------
# PPTP (1723)
# ---------------------------------------------------------------------------
async def pptp_handler(ctx: Ctx):
    hdr = await ctx.read_exact(16, timeout=120)
    if len(hdr) < 16:
        return
    length, msg_type, cookie, ctrl_type, reserved = struct.unpack(">HHIHH", hdr[:12])
    ctx.session.emit("PROBE", {"protocol": "pptp", "msg_type": msg_type,
                               "control_type": ctrl_type, "length": length})
    if msg_type == 1 and ctrl_type == 1:  # Start-Control-Connection-Request
        name = b"corp-vpn"
        payload = (struct.pack(">HH", 0x0100, 1) + struct.pack(">II", 1, 1) +
                   struct.pack(">HHI", 0, 0, 0) + name)
        reply = struct.pack(">HHIHH", 16 + len(payload), 1, 0x1A2B3C4D, 2, 0) + payload
        await ctx.send(reply)
    await ctx.sleep(1.0)
    ctx.session.emit("EXIT", {"reason": "pptp_disconnect"})


# ---------------------------------------------------------------------------
# Modbus/TCP (502)
# ---------------------------------------------------------------------------
async def modbus_handler(ctx: Ctx):
    while not ctx.closed:
        hdr = await ctx.read_exact(7, timeout=300)
        if len(hdr) < 7:
            break
        tid, pid, ln, uid = struct.unpack(">HHHB", hdr)
        pdu = await ctx.read_exact(max(0, min(ln, 300) - 1), timeout=10) if ln > 1 else b""
        func = pdu[0] if pdu else 0
        ctx.session.emit("PROBE", {"protocol": "modbus", "unit": uid, "function": func})
        rpdu = bytes([func | 0x80, 0x0B]) if func else b"\x81\x01"
        resp = struct.pack(">HHHB", tid, 0, len(rpdu) + 1, uid) + rpdu
        await ctx.send(resp)
    ctx.session.emit("EXIT", {"reason": "modbus_disconnect"})


# ---------------------------------------------------------------------------
# IEC 60870-5-104 (2404)
# ---------------------------------------------------------------------------
async def iec104_handler(ctx: Ctx):
    hdr = await ctx.read_exact(2, timeout=300)
    if len(hdr) < 2 or hdr[0] != 0x68:
        return
    ln = hdr[1]
    body = await ctx.read_exact(ln, timeout=30) if ln else b""
    c = body[:4] if len(body) >= 4 else b"\x00\x00\x00\x00"
    ctx.session.emit("PROBE", {"protocol": "iec104", "control": c.hex()})
    if c and c[0] == 0x07:  # STARTDT act
        await ctx.send(bytes([0x68, 0x04, 0x0B, 0x00, 0x00, 0x00]))
    elif c and c[0] == 0x43:  # TESTFR act
        await ctx.send(bytes([0x68, 0x04, 0x83, 0x00, 0x00, 0x00]))
    else:
        await ctx.send(bytes([0x68, 0x04, 0x83, 0x00, 0x00, 0x00]))
    await ctx.sleep(0.5)
    ctx.session.emit("EXIT", {"reason": "iec104_disconnect"})


# ---------------------------------------------------------------------------
# DNP3 (20000)
# ---------------------------------------------------------------------------
def _dnp3_crc(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return (~crc) & 0xFFFF


async def dnp3_handler(ctx: Ctx):
    hdr = await ctx.read_exact(10, timeout=300)
    if len(hdr) < 10 or hdr[0:2] != b"\x05\x64":
        return
    ln = hdr[2]
    ctrl = hdr[3]
    dest = hdr[4:6]
    src = hdr[6:8]
    ctx.session.emit("PROBE", {"protocol": "dnp3", "control": ctrl, "length": ln})
    payload = await ctx.read_exact(max(0, ln - 5), timeout=10)
    # Link-layer ACK: 05 64 05 00 DEST SRC CRC
    body = bytes([0x05, 0x00]) + dest + src
    frame = b"\x05\x64" + bytes([len(body) - 3]) + b"\x00" + body
    crc = _dnp3_crc(body)
    await ctx.send(frame[:8] + struct.pack("<H", crc))
    await ctx.sleep(0.5)
    ctx.session.emit("EXIT", {"reason": "dnp3_disconnect"})


# ---------------------------------------------------------------------------
# EtherNet/IP (44818)
# ---------------------------------------------------------------------------
async def enip_handler(ctx: Ctx):
    hdr = await ctx.read_exact(24, timeout=120)
    if len(hdr) < 24:
        return
    cmd, ln = struct.unpack("<HH", hdr[:4])
    body = await ctx.read_exact(min(ln, 65535), timeout=30) if ln else b""
    ctx.session.emit("PROBE", {"protocol": "ethernet-ip", "command": cmd, "length": ln})
    if cmd == 0x0063:  # ListIdentity
        name = ctx.persona.hostname.encode()
        item = (struct.pack("<H", 0x0C) + b"\x00\x00" + struct.pack("<H", 1) +
                bytes([2, 0, 0, 0]) + b"\x00" * 8 + struct.pack("<HHH", 1, 14, 55) +
                struct.pack("<H", 2) + b"\x00\x00\x00\x00" + struct.pack("<I", 0x12345678) +
                bytes([len(name)]) + name + b"\x03")
        item = item[:2] + struct.pack("<H", len(item) - 4) + item[4:]
        payload = struct.pack("<H", 1) + item
        hdr_out = struct.pack("<HHII", 0x0063, len(payload), 0, 0) + hdr[12:24]
        await ctx.send(hdr_out + payload)
    ctx.session.emit("EXIT", {"reason": "enip_disconnect"})


# ---------------------------------------------------------------------------
# ZooKeeper (2181)
# ---------------------------------------------------------------------------
async def zookeeper_handler(ctx: Ctx):
    data = await ctx.read(64, timeout=120)
    cmd = data.decode("latin-1", "replace").strip()
    ctx.session.emit("PROBE", {"protocol": "zookeeper", "command": cmd[:16]})
    if cmd == "ruok":
        await ctx.send(b"imok")
    elif cmd in ("srvr", "stat"):
        await ctx.send(("Zookeeper version: 3.8.3-1, built on 2024-01-01 00:00 UTC\r\n"
                        "Clients:\r\n /10.10.10.100:52222[1](queued=0,recved=12,sent=12)\r\n"
                        "Latency min/avg/max: 0/0.5/12\r\nReceived: 120\r\nSent: 119\r\n"
                        "Connections: 1\r\nOutstanding: 0\r\nZxid: 0x2a\r\n"
                        "Mode: standalone\r\nNode count: 42\r\n").encode())
    elif cmd == "mntr":
        await ctx.send(b"zk_version\t3.8.3-1\r\nzk_avg_latency\t0\r\nzk_max_latency\t12\r\n"
                       b"zk_connections\t1\r\nzk_znode_count\t42\r\nzk_server_state\tstandalone\r\n")
    elif cmd == "conf":
        await ctx.send(b"clientPort=2181\ndataDir=/var/lib/zookeeper/data\ntickTime=2000\n")
    elif cmd == "envi":
        await ctx.send(b"Environment:\nzookeeper.version=3.8.3-1\nhost.name=" + ctx.persona.hostname.encode() + b"\n")
    elif cmd in ("isro",):
        await ctx.send(b"rw")
    else:
        await ctx.send(b"Zookeeper - server is not executed in read-only mode.\n")
    ctx.session.emit("EXIT", {"reason": "zookeeper_disconnect"})


# ---------------------------------------------------------------------------
# STOMP (61613)
# ---------------------------------------------------------------------------
async def stomp_handler(ctx: Ctx):
    await ctx.send(("CONNECTED\nversion:1.2\nsession:" + rand_id("", 12) +
                    "\nserver:ActiveMQ/5.18.3\nheart-beat:0,0\n\n\x00").encode())
    while not ctx.closed:
        data = await ctx.read(8192, timeout=300)
        if not data:
            break
        text = data.decode("utf-8", "replace")
        ctx.session.emit("PROBE", {"protocol": "stomp", "frame": text[:300]})
        cmd = text.split("\n", 1)[0].strip().upper()
        if cmd == "DISCONNECT":
            await ctx.send(b"RECEIPT\nreceipt-id:1\n\n\x00")
            break
        if cmd in ("SEND", "SUBSCRIBE", "UNSUBSCRIBE", "ACK", "NACK", "BEGIN", "COMMIT", "ABORT"):
            await ctx.send(("RECEIPT\nreceipt-id:" + rand_id("", 8) + "\n\n\x00").encode())
        elif cmd == "CONNECT" or cmd == "STOMP":
            await ctx.send(("CONNECTED\nversion:1.2\nsession:" + rand_id("", 12) + "\n\n\x00").encode())
    ctx.session.emit("EXIT", {"reason": "stomp_disconnect"})


# ---------------------------------------------------------------------------
# Git daemon (9418)
# ---------------------------------------------------------------------------
def _pkt(data: bytes) -> bytes:
    return ("%04x" % (len(data) + 4)).encode() + data


async def git_handler(ctx: Ctx):
    hdr = await ctx.read_exact(4, timeout=60)
    try:
        ln = int(hdr.decode("latin-1"), 16)
    except Exception:
        ln = 0
    payload = await ctx.read_exact(min(max(ln - 4, 0), 65535), timeout=30) if ln > 4 else b""
    text = payload.decode("utf-8", "replace")
    ctx.session.emit("PROBE", {"protocol": "git", "request": text[:200]})
    sha = hashlib.sha1((ctx.persona.id + ctx.persona.hostname).encode()).hexdigest()
    refs = _pkt(f"{sha} HEAD\x00refs/heads/main\n".encode())
    refs += _pkt(f"{sha} refs/heads/main\n".encode())
    refs += b"0000"
    await ctx.send(_pkt(b"# service=git-upload-pack\n") + b"0000" + refs)
    # Consume the negotiation and reply with a fake NAK then close.
    try:
        await ctx.read(4096, timeout=10)
    except Exception:
        pass
    await ctx.send(b"0008NAK\n")
    ctx.session.emit("EXIT", {"reason": "git_disconnect"})


# ---------------------------------------------------------------------------
# Cassandra native protocol (9042)
# ---------------------------------------------------------------------------
async def cassandra_handler(ctx: Ctx):
    while not ctx.closed:
        hdr = await ctx.read_exact(9, timeout=300)
        if len(hdr) < 9:
            break
        ver, flags, stream, opcode, ln = struct.unpack(">BBhBI", hdr)
        body = await ctx.read_exact(min(ln, 65535), timeout=30) if ln else b""
        ctx.session.emit("PROBE", {"protocol": "cassandra", "opcode": opcode, "length": ln})
        if opcode == 0x01:  # STARTUP -> READY
            payload = b""
            out = struct.pack(">BBhBI", 0x84, 0x00, stream, 0x02, len(payload)) + payload
        elif opcode == 0x05:  # OPTIONS -> SUPPORTED
            supported = b"\x00\x00"
            out = struct.pack(">BBhBI", 0x84, 0x00, stream, 0x06, len(supported)) + supported
        else:
            msg = b"Unknown keyspace/table"
            payload = struct.pack(">i", 0x2200) + struct.pack(">H", len(msg)) + msg
            out = struct.pack(">BBhBI", 0x84, 0x00, stream, 0x00, len(payload)) + payload
        await ctx.send(out)
    ctx.session.emit("EXIT", {"reason": "cassandra_disconnect"})


# ---------------------------------------------------------------------------
# Neo4j Bolt (7687)
# ---------------------------------------------------------------------------
async def bolt_handler(ctx: Ctx):
    hs = await ctx.read_exact(20, timeout=30)
    if len(hs) < 20:
        return
    ctx.session.emit("PROBE", {"protocol": "bolt", "handshake": hs.hex()})
    # choose v4.4 and send FAILURE (packstream: 0x7F = FAILURE, map 0x71...)
    await ctx.send(b"\x00\x00\x04\x04")
    await ctx.sleep(1.0)
    ctx.session.emit("EXIT", {"reason": "bolt_disconnect"})


# ---------------------------------------------------------------------------
# SIP over TCP/TLS (5060/5061)
# ---------------------------------------------------------------------------
async def sip_tcp_handler(ctx: Ctx):
    from .udp import sip_handler
    while not ctx.closed:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = await ctx.read(4096, timeout=300)
            if not chunk:
                return
            data += chunk
            if len(data) > 65536:
                return
        head, _, rest = data.partition(b"\r\n\r\n")
        clen = 0
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                try:
                    clen = int(line.split(b":")[1].strip())
                except ValueError:
                    clen = 0
        if len(rest) < clen:
            rest += await ctx.read_exact(clen - len(rest), timeout=30)
        full = head + b"\r\n\r\n" + rest[:clen]
        resp = sip_handler(full, ctx)
        if resp:
            await ctx.send(resp)
    ctx.session.emit("EXIT", {"reason": "sip_tcp_disconnect"})


# ---------------------------------------------------------------------------
# OPC UA TCP (4840)
# ---------------------------------------------------------------------------
async def opcua_handler(ctx: Ctx):
    hdr = await ctx.read_exact(7, timeout=120)
    if len(hdr) < 7 or hdr[:3] != b"HEL":
        return
    ln = struct.unpack("<I", hdr[3:7])[0]
    body = await ctx.read_exact(min(max(ln - 7, 0), 4096), timeout=10)
    fields = struct.unpack("<IIIII", body[:20]) if len(body) >= 20 else (0, 0, 0, 0, 0)
    ctx.session.emit("PROBE", {"protocol": "opcua", "version": fields[0],
                               "recv": fields[1], "send": fields[2]})
    ack_body = struct.pack("<IIIII", 0, 65536, 65536, 0, 65536)
    ack = b"ACK" + struct.pack("<I", 7 + len(ack_body)) + ack_body
    await ctx.send(ack)
    # Accept the OPN request shape but reject the secure channel, like a
    # device with security policies configured.
    more = await ctx.read(4096, timeout=10)
    if more:
        ctx.session.emit("PROBE", {"protocol": "opcua", "next": more[:32].hex()})
        err = b"ERR" + struct.pack("<I", 16) + struct.pack("<I", 0x80000000) + struct.pack("<I", 0x00000000)
        await ctx.send(err)
    ctx.session.emit("EXIT", {"reason": "opcua_disconnect"})


# ---------------------------------------------------------------------------
# Siemens S7comm over ISO-TSAP (102)
# ---------------------------------------------------------------------------
async def s7_handler(ctx: Ctx):
    hdr = await ctx.read_exact(4, timeout=120)
    if len(hdr) < 4 or hdr[:2] != b"\x03\x00":
        return
    ln = struct.unpack(">H", hdr[2:4])[0]
    body = await ctx.read_exact(min(max(ln - 4, 0), 4096), timeout=10)
    ctx.session.emit("PROBE", {"protocol": "s7comm", "cotp": body[:12].hex()})
    # ISO-TSAP Connection Confirm (CC)
    cc = bytes.fromhex("0300001611d0000100010001c0010ac1020100c2020102")
    await ctx.send(cc)
    await ctx.sleep(0.5)
    ctx.session.emit("EXIT", {"reason": "s7_disconnect"})


# ---------------------------------------------------------------------------
# DICOM (104 / 11112)
# ---------------------------------------------------------------------------
async def dicom_handler(ctx: Ctx):
    hdr = await ctx.read_exact(6, timeout=120)
    if len(hdr) < 6 or hdr[0] != 0x01:
        return
    ln = struct.unpack(">I", hdr[2:6])[0]
    body = await ctx.read_exact(min(ln, 65535), timeout=10) if ln else b""
    ctx.session.emit("PROBE", {"protocol": "dicom", "pdu": "A-ASSOCIATE-RQ", "length": ln})
    # A-ASSOCIATE-RJ: rejected permanent / service-user
    rj = b"\x03\x00" + struct.pack(">I", 4) + bytes([0x01, 0x03, 0x01])
    await ctx.send(rj)
    ctx.session.emit("EXIT", {"reason": "dicom_reject"})


# ---------------------------------------------------------------------------
# RTMP (1935)
# ---------------------------------------------------------------------------
async def rtmp_handler(ctx: Ctx):
    c0 = await ctx.read_exact(1, timeout=60)
    if not c0:
        return
    c1 = await ctx.read_exact(1536, timeout=30)
    ctx.session.emit("PROBE", {"protocol": "rtmp", "version": c0[0], "c1": len(c1)})
    s1 = os.urandom(1536)
    await ctx.send(b"\x03" + s1 + c1)  # S0 + S1 + S2 (echo C1)
    try:
        await ctx.read_exact(1536, timeout=10)  # C2
    except Exception:
        pass
    ctx.session.emit("EXIT", {"reason": "rtmp_handshake"})


# ---------------------------------------------------------------------------
# NRPE (5666)
# ---------------------------------------------------------------------------
async def nrpe_handler(ctx: Ctx):
    data = await ctx.read_exact(1034, timeout=60)
    if len(data) < 10:
        return
    version, ptype = struct.unpack(">hh", data[:4])
    ctx.session.emit("PROBE", {"protocol": "nrpe", "version": version, "type": ptype})
    buf = b"NRPE v3.2.1"
    resp = struct.pack(">hhIh", 3, 2, 0, 0) + buf.ljust(1024, b"\x00")
    await ctx.send(resp)
    ctx.session.emit("EXIT", {"reason": "nrpe_disconnect"})


# ---------------------------------------------------------------------------
# Zabbix trapper (10051)
# ---------------------------------------------------------------------------
async def zabbix_trapper_handler(ctx: Ctx):
    hdr = await ctx.read_exact(13, timeout=120)
    if len(hdr) < 13 or hdr[:4] != b"ZBXD":
        return
    ln = struct.unpack("<Q", hdr[5:13])[0]
    body = await ctx.read_exact(min(ln, 65535), timeout=10) if ln else b""
    ctx.session.emit("PROBE", {"protocol": "zabbix", "length": ln,
                               "payload": body[:200].decode("utf-8", "replace")})
    resp = b'{"response":"success","info":"processed: 1; failed: 0"}'
    out = b"ZBXD\x01" + struct.pack("<Q", len(resp)) + resp
    await ctx.send(out)
    ctx.session.emit("EXIT", {"reason": "zabbix_disconnect"})


# ---------------------------------------------------------------------------
# Graphite / SVN / CVS / MGCP / H.323 / SCCP / NVR private ports
# ---------------------------------------------------------------------------
async def graphite_handler(ctx: Ctx):
    data = await ctx.read(4096, timeout=60)
    ctx.session.emit("PROBE", {"protocol": "graphite", "size": len(data),
                               "preview": data[:200].decode("utf-8", "replace")})
    ctx.session.emit("EXIT", {"reason": "graphite_disconnect"})


async def svn_handler(ctx: Ctx):
    data = await ctx.read(4096, timeout=60)
    ctx.session.emit("PROBE", {"protocol": "svn", "preview": data[:200].decode("latin-1", "replace")})
    await ctx.send(b"( success ( 2 2 ( ) ( edit-pipeline svndiff1 absent-entries ) ) )")
    ctx.session.emit("EXIT", {"reason": "svn_disconnect"})


async def cvs_handler(ctx: Ctx):
    await ctx.send(b"I LOVE YOU\r\n")
    data = await ctx.read(4096, timeout=60)
    ctx.session.emit("PROBE", {"protocol": "cvs", "preview": data[:200].decode("latin-1", "replace")})
    ctx.session.emit("EXIT", {"reason": "cvs_disconnect"})


async def mgcp_handler(ctx: Ctx):
    data = await ctx.read(4096, timeout=120)
    text = data.decode("latin-1", "replace")
    ctx.session.emit("PROBE", {"protocol": "mgcp", "request": text[:200]})
    if text.strip():
        await ctx.send(b"200 OK\r\n")
    ctx.session.emit("EXIT", {"reason": "mgcp_disconnect"})


async def h323_handler(ctx: Ctx):
    data = await ctx.read(4096, timeout=120)
    ctx.session.emit("PROBE", {"protocol": "h323", "size": len(data), "preview": data[:40].hex()})
    await ctx.sleep(0.5)
    ctx.session.emit("EXIT", {"reason": "h323_disconnect"})


async def sccp_handler(ctx: Ctx):
    data = await ctx.read(4096, timeout=120)
    ctx.session.emit("PROBE", {"protocol": "sccp", "size": len(data), "preview": data[:40].hex()})
    await ctx.sleep(0.5)
    ctx.session.emit("EXIT", {"reason": "sccp_disconnect"})


async def nvr_private_handler(ctx: Ctx):
    data = await ctx.read(4096, timeout=120)
    ctx.session.emit("PROBE", {"protocol": "nvr-private", "size": len(data),
                               "preview": data[:40].hex()})
    await ctx.sleep(0.5)
    ctx.session.emit("EXIT", {"reason": "nvr_private_disconnect"})


# ---------------------------------------------------------------------------
# OpenVPN over TCP (1194)
# ---------------------------------------------------------------------------
async def openvpn_tcp_handler(ctx: Ctx):
    data = await ctx.read(4096, timeout=60)
    ctx.session.emit("PROBE", {"protocol": "openvpn-tcp", "size": len(data),
                               "opcode": (data[0] >> 3) if data else 0})
    await ctx.sleep(0.5)
    ctx.session.emit("EXIT", {"reason": "openvpn_tcp_disconnect"})


# ---------------------------------------------------------------------------
# TeamSpeak query (10011)
# ---------------------------------------------------------------------------
async def teamspeak_handler(ctx: Ctx):
    await ctx.send(b"TS3\n\r")
    while not ctx.closed:
        line = await ctx.read_line_text(timeout=300)
        if not line:
            break
        cmd = line.strip()
        if cmd in ("quit", "exit"):
            break
        ctx.session.emit("PROBE", {"protocol": "teamspeak", "cmd": cmd[:200]})
        await ctx.send(b"error id=0 msg=ok\n\r")
    ctx.session.emit("EXIT", {"reason": "teamspeak_disconnect"})


# ---------------------------------------------------------------------------
# JetDirect raw printing (9100)
# ---------------------------------------------------------------------------
async def jetdirect_handler(ctx: Ctx):
    prefix = await ctx.peek(8, timeout=1.0)
    if prefix.startswith((b"GET ", b"POST ", b"HEAD ", b"OPTIONS ")):
        from .http import http_handler
        ctx.session.service = "http"
        await http_handler(ctx)
        return
    data = await ctx.read(65536, timeout=120)
    ctx.session.emit("PROBE", {"protocol": "jetdirect", "size": len(data),
                               "preview": b64e(data[:120])})
    ctx.session.emit("EXIT", {"reason": "jetdirect_disconnect"})


# ---------------------------------------------------------------------------
# AJP13 (8009)
# ---------------------------------------------------------------------------
async def ajp_handler(ctx: Ctx):
    hdr = await ctx.read_exact(4, timeout=120)
    if len(hdr) < 4:
        return
    if hdr[:2] != b"\x12\x34":
        return
    mtype = struct.unpack(">H", hdr[2:4])[0]
    ctx.session.emit("PROBE", {"protocol": "ajp13", "type": mtype})
    if mtype == 1:  # CPING
        await ctx.send(b"\x12\x34\x00\x02")
    else:
        await ctx.send(b"\x12\x34\x00\x02")
    await ctx.sleep(0.5)
    ctx.session.emit("EXIT", {"reason": "ajp_disconnect"})


def register(reg):
    reg.register(49, tacacs_handler, "tacacs")
    reg.register(1080, socks5_handler, "socks5")
    reg.register(1723, pptp_handler, "pptp")
    reg.register(502, modbus_handler, "modbus")
    reg.register(2404, iec104_handler, "iec104")
    reg.register(20000, dnp3_handler, "dnp3")
    reg.register(44818, enip_handler, "ethernet-ip")
    reg.register(2181, zookeeper_handler, "zookeeper")
    reg.register(61613, stomp_handler, "stomp")
    reg.register(9418, git_handler, "git")
    reg.register(9042, cassandra_handler, "cassandra")
    reg.register(7687, bolt_handler, "bolt")
    reg.register(5060, sip_tcp_handler, "sip")
    reg.register(5061, sip_tcp_handler, "sip")
    reg.register(1194, openvpn_tcp_handler, "openvpn")
    reg.register(10011, teamspeak_handler, "teamspeak")
    reg.register(9100, jetdirect_handler, "jetdirect")
    reg.register(8009, ajp_handler, "ajp13")
    reg.register(20048, nfs_handler, "nfs")
    reg.register(4840, opcua_handler, "opcua")
    reg.register(102, s7_handler, "s7comm")
    reg.register(104, dicom_handler, "dicom")
    reg.register(11112, dicom_handler, "dicom")
    reg.register(1935, rtmp_handler, "rtmp")
    reg.register(5666, nrpe_handler, "nrpe")
    reg.register(10051, zabbix_trapper_handler, "zabbix")
    reg.register(2003, graphite_handler, "graphite")
    reg.register(2004, graphite_handler, "graphite")
    reg.register(3690, svn_handler, "svn")
    reg.register(2401, cvs_handler, "cvs")
    reg.register(2427, mgcp_handler, "mgcp")
    reg.register(1719, h323_handler, "h323")
    reg.register(1720, h323_handler, "h323")
    reg.register(2000, sccp_handler, "sccp")
    reg.register(37777, nvr_private_handler, "nvr")
    reg.register(34567, nvr_private_handler, "nvr")
    reg.register(8554, rtsp_handler, "rtsp")


# ---------------------------------------------------------------------------
# UDP add-ons
# ---------------------------------------------------------------------------
def _udp_header(data: bytes, flags: int) -> bytes:
    if len(data) < 12:
        return data
    return data[:2] + struct.pack(">H", flags) + data[4:]


def netbios_ns_handler(data: bytes, ctx):
    if len(data) < 12:
        return None
    ctx.session.emit("PROBE", {"protocol": "netbios-ns", "size": len(data)})
    # Negative name query response: QR=1, AA=1, RD=1, RA=1, RCODE=3
    return _udp_header(data, 0x8583) + data[12:]


def llmnr_handler(data: bytes, ctx):
    if len(data) < 12:
        return None
    ctx.session.emit("PROBE", {"protocol": "llmnr", "size": len(data)})
    return _udp_header(data, 0x8183) + data[12:]


def wsdiscovery_handler(data: bytes, ctx):
    text = data.decode("utf-8", "replace")
    if "Probe" not in text:
        return None
    ctx.session.emit("PROBE", {"protocol": "ws-discovery", "probe": text[:300]})
    p = ctx.persona
    uuid = "urn:uuid:" + hashlib.sha1(p.id.encode()).hexdigest()
    reply = (f"<?xml version='1.0' encoding='UTF-8'?>"
             f"<soap:Envelope xmlns:soap='http://www.w3.org/2003/05/soap-envelope' "
             f"xmlns:wsa='http://schemas.xmlsoap.org/ws/2004/08/addressing' "
             f"xmlns:wsd='http://schemas.xmlsoap.org/ws/2005/04/discovery'>"
             f"<soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>"
             f"<wsa:EndpointReference><wsa:Address>{uuid}</wsa:Address></wsa:EndpointReference>"
             f"<wsd:Types>wsdp:Device</wsd:Types>"
             f"<wsd:XAddrs>http://{p.hosts[0]['ip']}:80/onvif/device_service</wsd:XAddrs>"
             f"<wsd:MetadataVersion>1</wsd:MetadataVersion>"
             f"</wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>")
    return reply.encode()


def gelf_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "gelf", "size": len(data),
                               "preview": data[:200].decode("utf-8", "replace")})
    return None


def l2tp_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "l2tp", "size": len(data), "flags": data[:2].hex()})
    return None


def mqttsn_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "mqtt-sn", "size": len(data), "preview": data[:40].hex()})
    return None


def bacnet_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "bacnet", "size": len(data), "preview": data[:40].hex()})
    return None


def steam_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "steam-a2s", "size": len(data), "preview": data[:40].hex()})
    return None


def stun_handler(data: bytes, ctx):
    if len(data) < 20 or data[0:2] != b"\x00\x01":
        return None
    cookie = struct.unpack(">I", data[4:8])[0]
    if cookie != 0x2112A442:
        return None
    txid = data[8:20]
    ctx.session.emit("PROBE", {"protocol": "stun", "size": len(data)})
    xport = (ctx.src_port ^ 0x2112) & 0xFFFF
    xip = bytes(a ^ b for a, b in zip(socket.inet_aton(ctx.src_ip), struct.pack(">I", cookie)))
    attr = struct.pack(">HH", 0x0020, 8) + b"\x00\x01" + struct.pack(">H", xport) + xip
    return struct.pack(">HH", 0x0101, len(attr)) + struct.pack(">I", cookie) + txid + attr


def statsd_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "statsd", "size": len(data),
                               "preview": data[:200].decode("utf-8", "replace")})
    return None


def collectd_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "collectd", "size": len(data), "preview": data[:64].hex()})
    return None


def ike_natt_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "ipsec-natt", "size": len(data), "preview": data[:32].hex()})
    return None


def netbios_dgram_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "netbios-dgm", "size": len(data), "preview": data[:48].hex()})
    return None


def ipmi_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "ipmi", "size": len(data), "preview": data[:32].hex()})
    return None


def rtp_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "rtp", "size": len(data), "preview": data[:16].hex()})
    return None


def slp_handler(data: bytes, ctx):
    ctx.session.emit("PROBE", {"protocol": "slp", "size": len(data), "preview": data[:48].hex()})
    return None


def radius_legacy_handler(data: bytes, ctx):
    from .udp import radius_handler
    return radius_handler(data, ctx)


UDP_HANDLERS = {
    137: netbios_ns_handler,
    138: netbios_dgram_handler,
    427: slp_handler,
    623: ipmi_handler,
    1645: radius_legacy_handler,
    1646: radius_legacy_handler,
    4500: ike_natt_handler,
    5004: rtp_handler,
    5355: llmnr_handler,
    3702: wsdiscovery_handler,
    12201: gelf_handler,
    1701: l2tp_handler,
    1884: mqttsn_handler,
    25826: collectd_handler,
    3478: stun_handler,
    3479: stun_handler,
    8125: statsd_handler,
    47808: bacnet_handler,
    27015: steam_handler,
    9987: steam_handler,
}
