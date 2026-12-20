"""Run the integration suite with temporary state and loopback listeners only."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = ""):
    RESULTS.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))


async def read_until(reader, marker: bytes, timeout=5.0) -> bytes:
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        try:
            chunk = await asyncio.wait_for(reader.read(4096), max(0.05, end - time.time()))
        except asyncio.TimeoutError:
            break
        if not chunk:
            break
        buf += chunk
        if marker in buf:
            break
    return buf


async def http_req(port: int, raw: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(raw)
    await w.drain()
    data = await read_until(r, b"\r\n\r\n", 5)
    # read body by content-length
    try:
        head, _, rest = data.partition(b"\r\n\r\n")
        clen = 0
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                clen = int(line.split(b":")[1].strip())
        while len(rest) < clen:
            chunk = await asyncio.wait_for(r.read(4096), 3)
            if not chunk:
                break
            rest += chunk
        data = head + b"\r\n\r\n" + rest
    except Exception:
        pass
    w.close()
    return data


async def test_http(disp, core):
    port = await disp.start_test_listener(80)
    resp = await http_req(port, b"GET / HTTP/1.1\r\nHost: homelab-01\r\nUser-Agent: selftest\r\nConnection: close\r\n\r\n")
    check("http get", resp.startswith(b"HTTP/1.1 200") and b"Server:" in resp and b"<html" in resp.lower())
    body = b"user_name=admin&password=Selftest1"
    resp2 = await http_req(port, b"POST /user/login HTTP/1.1\r\nHost: homelab-01\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
    check("http login capture", resp2.startswith(b"HTTP/1.1 302") or b"Logged" in resp2, resp2[:80].decode("latin-1"))
    dash = await http_req(port, b"GET /dashboard HTTP/1.1\r\nHost: homelab-01\r\nConnection: close\r\n\r\n")
    check("http dashboard requires login", dash.startswith(b"HTTP/1.1 302"), dash[:60].decode("latin-1"))
    import re as _re
    cookie = _re.search(rb"Set-Cookie: ([^;\r]+)", resp2)
    dash2 = await http_req(port, b"GET /dashboard HTTP/1.1\r\nHost: homelab-01\r\nCookie: " +
                           (cookie.group(1) if cookie else b"") + b"\r\nConnection: close\r\n\r\n")
    check("http dashboard after login", dash2.startswith(b"HTTP/1.1 200") and b"Dashboard" in dash2,
          dash2[:80].decode("latin-1"))
    decoy = await http_req(port, b"GET /.env HTTP/1.1\r\nHost: homelab-01\r\nConnection: close\r\n\r\n")
    check("http decoy .env", b"DB_PASSWORD" in decoy and decoy.startswith(b"HTTP/1.1 200"))
    shell = await http_req(port, b"GET /shell.php?cmd=id HTTP/1.1\r\nHost: homelab-01\r\nConnection: close\r\n\r\n")
    check("http webshell", b"uid=1000" in shell)


async def test_ftp(disp):
    port = await disp.start_test_listener(21)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    banner = await asyncio.wait_for(r.readline(), 5)
    check("ftp banner", banner.startswith(b"220"), banner[:60].decode("latin-1"))
    w.write(b"USER admin\r\n"); await w.drain()
    r1 = await asyncio.wait_for(r.readline(), 5)
    w.write(b"PASS Selftest1\r\n"); await w.drain()
    r2 = await asyncio.wait_for(r.readline(), 5)
    check("ftp login", r1.startswith(b"331") and r2.startswith(b"230"), (r1 + r2)[:80].decode("latin-1"))
    w.close()


async def test_smtp(disp):
    port = await disp.start_test_listener(25)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    banner = await asyncio.wait_for(r.readline(), 5)
    check("smtp banner", banner.startswith(b"220"), banner[:50].decode("latin-1"))
    w.write(b"EHLO selftest\r\n"); await w.drain()
    await read_until(r, b"250 SMTPUTF8", 5)
    blob = base64.b64encode(b"\x00admin\x00Selftest1").decode()
    w.write(f"AUTH PLAIN {blob}\r\n".encode()); await w.drain()
    auth = await asyncio.wait_for(r.readline(), 5)
    check("smtp auth", auth.startswith(b"235"), auth[:50].decode("latin-1"))
    w.close()


async def test_redis(disp):
    port = await disp.start_test_listener(6379)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"*1\r\n$4\r\nPING\r\n"); await w.drain()
    pong = await asyncio.wait_for(r.read(64), 5)
    check("redis ping", pong == b"+PONG\r\n", pong[:30].decode("latin-1"))
    w.close()


async def test_extra_tcp(disp):
    # SOCKS5
    port = await disp.start_test_listener(1080)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"\x05\x01\x00"); await w.drain()
    greet = await asyncio.wait_for(r.read(2), 5)
    w.write(b"\x05\x01\x00\x01\x01\x02\x03\x04\x00\x50"); await w.drain()
    rep = await asyncio.wait_for(r.read(10), 5)
    check("socks5 handshake", greet == b"\x05\x00" and rep[:2] == b"\x05\x01", (greet + rep).hex())
    w.close()

    # Modbus/TCP
    port = await disp.start_test_listener(502)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01"); await w.drain()
    resp = await asyncio.wait_for(r.read(32), 5)
    check("modbus exception", len(resp) >= 9 and resp[7] == 0x83, resp.hex())
    w.close()

    # ZooKeeper four-letter command
    port = await disp.start_test_listener(2181)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"ruok"); await w.drain()
    resp = await asyncio.wait_for(r.read(32), 5)
    check("zookeeper ruok", resp == b"imok", resp[:30])
    w.close()

    # STOMP
    port = await disp.start_test_listener(61613)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    resp = await asyncio.wait_for(r.read(256), 5)
    check("stomp connected", b"CONNECTED" in resp, resp[:40])
    w.close()

    # Git daemon
    port = await disp.start_test_listener(9418)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    gcmd = b"git-upload-pack /repo\0host=localhost\0"
    req = ("%04x" % (len(gcmd) + 4)).encode() + gcmd
    w.write(req); await w.drain()
    resp = await asyncio.wait_for(r.read(1024), 5)
    check("git advertisement", b"refs/heads/main" in resp and b"# service=git-upload-pack" in resp,
          resp[:80])
    w.close()

    # SIP over TCP
    port = await disp.start_test_listener(5060)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    msg = (b"OPTIONS sip:100@corp.local SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1;branch=z9hG4bK1\r\n"
           b"From: <sip:alice@corp.local>;tag=1\r\nTo: <sip:100@corp.local>\r\n"
           b"Call-ID: abc@127.0.0.1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
    w.write(msg); await w.drain()
    resp = await asyncio.wait_for(r.read(512), 5)
    check("sip tcp options", b"SIP/2.0 200" in resp, resp[:80])
    w.close()

    # Generic unknown-port emulation must produce content
    from hp.sim.generic import _pick
    chosen = None
    for cand in range(45000, 45100):
        if _pick("P-HOMELAB", cand) not in ("silent",):
            chosen = cand
            break
    if chosen:
        port = await disp.start_test_listener(chosen)
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            data = await asyncio.wait_for(r.read(160), 6)
        except asyncio.TimeoutError:
            data = b""
        check("generic port content", len(data) > 0, f"port={chosen} {_pick('P-HOMELAB', chosen)}")
        w.close()

    # PPTP Start-Control-Connection-Request
    port = await disp.start_test_listener(1723)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    pptp = struct.pack(">HHIHH", 16, 1, 0x1A2B3C4D, 1, 0) + b"\x01\x00\x00\x00"
    w.write(pptp); await w.drain()
    resp = await asyncio.wait_for(r.read(64), 5)
    check("pptp control reply", len(resp) >= 12 and struct.unpack(">HH", resp[:4])[1] == 1,
          resp[:16].hex())
    w.close()

    # OPC UA HEL/ACK
    port = await disp.start_test_listener(4840)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    helbody = struct.pack("<IIIII", 0, 65536, 65536, 0, 65536)
    hel = b"HEL" + struct.pack("<I", 7 + len(helbody)) + helbody
    w.write(hel); await w.drain()
    resp = await asyncio.wait_for(r.read(64), 5)
    check("opcua ack", resp[:3] == b"ACK", resp[:16])
    w.close()

    # S7 ISO-TSAP
    port = await disp.start_test_listener(102)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"\x03\x00\x00\x16" + b"\x11\xe0\x00\x00\x00\x01\x00\xc0\x01\x0a\xc1\x02\x01\x00\xc2\x02\x01\x02"); await w.drain()
    resp = await asyncio.wait_for(r.read(64), 5)
    check("s7 connection confirm", resp[:2] == b"\x03\x00" and b"\xd0" in resp, resp.hex())
    w.close()

    # NRPE and Zabbix trapper
    port = await disp.start_test_listener(5666)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"\x00\x02\x00\x01" + b"\x00" * 4 + b"\x00\x00" + b"\x00" * 1024); await w.drain()
    resp = await asyncio.wait_for(r.read(1034), 5)
    check("nrpe responder", b"NRPE" in resp, resp[:20])
    w.close()

    port = await disp.start_test_listener(10051)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    payload = b'{"request":"sender data"}'
    w.write(b"ZBXD\x01" + struct.pack("<Q", len(payload)) + payload); await w.drain()
    resp = await asyncio.wait_for(r.read(256), 5)
    check("zabbix trapper", resp[:4] == b"ZBXD" and b"success" in resp, resp[:40])
    w.close()

    # 9100 ambiguous port: HTTP goes to node_exporter
    port = await disp.start_test_listener(9100)
    resp = await http_req(port, b"GET /metrics HTTP/1.1\r\nHost: node\r\nConnection: close\r\n\r\n")
    check("node exporter on 9100", b"node_boot_time_seconds" in resp, resp[:60])

    # Extended HTTP app profile
    port = await disp.start_test_listener(9091)
    resp = await http_req(port, b"GET /metrics HTTP/1.1\r\nHost: pushgateway\r\nConnection: close\r\n\r\n")
    check("extended http app", b"pushgateway_build_info" in resp, resp[:80])
    port = await disp.start_test_listener(8096)
    resp = await http_req(port, b"GET /System/Info/Public HTTP/1.1\r\nHost: jellyfin\r\nConnection: close\r\n\r\n")
    check("jellyfin api", b"Jellyfin Server" in resp, resp[:80])


async def test_router(disp, core):
    r = core.router
    check("detect http", (r.detect(b"GET / HTTP/1.1\r\n", 80) or {}).get("service") == "http")
    check("detect ssh", (r.detect(b"SSH-2.0-client\r\n", 2222) or {}).get("service") == "ssh")
    check("detect smtp", (r.detect(b"EHLO x\r\n", 25) or {}).get("service") == "smtp")
    check("detect redis", (r.detect(b"*1\r\n$4\r\nPING\r\n", 6379) or {}).get("service") == "redis")
    check("detect smb", (r.detect(b"\xfeSMB" + b"\x00" * 12, 445) or {}).get("service") == "smb")
    check("detect postgres", (r.detect(struct.pack("!II", 16, 196608) + b"\x00" * 8, 5432) or {}).get("service") == "postgresql")

    sim_port = 45201
    port = await disp.start_test_listener(sim_port)
    resp = await http_req(port, b"GET / HTTP/1.1\r\nHost: router-test\r\nConnection: close\r\n\r\n")
    check("dynamic http first", resp.startswith(b"HTTP/1.1 200"), resp[:40])
    await asyncio.sleep(0.4)
    route = core.router.lookup(sim_port)
    check("dynamic route remembered", bool(route) and route["service"] == "http", str(route))
    resp2 = await http_req(port, b"GET / HTTP/1.1\r\nHost: router-test-2\r\nConnection: close\r\n\r\n")
    check("dynamic http second", resp2.startswith(b"HTTP/1.1 200"), resp2[:40])
    row = core.reader.one(
        "SELECT service,source,confidence FROM protocol_detections WHERE dest_port=? ORDER BY ts DESC LIMIT 1",
        (sim_port,))
    check("detection recorded", bool(row) and row["service"] == "http", str(row))

    # A stale/poisoned port mapping must not hijack a client that opens with a
    # different, clearly identifiable protocol.
    core.router.remember(sim_port, "imap", confidence=0.9, source="heuristic",
                         reason="selftest_poison")
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"SSH-2.0-OverrideTest\r\n")
    await w.drain()
    data = await read_until(r, b"\n", 4)
    check("stale route overridden by ssh", data.startswith(b"SSH-2.0-"), data[:60])
    w.close()
    await asyncio.sleep(0.3)
    route2 = core.router.lookup(sim_port)
    check("route rewritten to ssh", bool(route2) and route2["service"] == "ssh", str(route2))


async def test_llm_unknown(disp, core):
    port = await disp.start_test_listener(45123)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"XYZ ambiguous probe\r\n"); await w.drain()
    try:
        resp = await asyncio.wait_for(r.read(256), 8)
    except asyncio.TimeoutError:
        resp = b""
    check("llm unknown response", len(resp) > 0,
          resp[:80].decode("latin-1", "replace"))
    w.close()
    await asyncio.sleep(0.8)
    row = core.reader.one(
        "SELECT provider,protocol_guess,response_b64,cached FROM llm_unknown ORDER BY ts DESC LIMIT 1")
    check("llm unknown recorded", row is not None and row["provider"] in ("heuristic", "openai"),
          str(row))
    # A repeated identical probe should use the cache.
    await asyncio.sleep(0.1)
    r2, w2 = await asyncio.open_connection("127.0.0.1", port)
    w2.write(b"XYZ ambiguous probe\r\n"); await w2.drain()
    try:
        resp2 = await asyncio.wait_for(r2.read(256), 5)
    except asyncio.TimeoutError:
        resp2 = b""
    check("llm unknown cache", len(resp2) > 0, resp2[:40].decode("latin-1", "replace"))
    w2.close()


async def test_mysql(disp):
    port = await disp.start_test_listener(3306)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    hdr = await asyncio.wait_for(r.read(4), 5)
    ln = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    payload = await asyncio.wait_for(r.read(ln), 5)
    check("mysql handshake", payload[:1] == b"\x0a" and b"mysql_native_password" in payload)
    w.close()


def test_ssh(core):
    import paramiko
    from hp.ssh import SSHListener
    l = SSHListener(core, 0, host="127.0.0.1")
    l.start()
    for _ in range(50):
        if l.bound_port:
            break
        time.sleep(0.1)
    if not l.bound_port:
        check("ssh listener", False, "no port")
        return
    try:
        t = paramiko.Transport(("127.0.0.1", l.bound_port))
        t.start_client(timeout=30)
        banner = t.remote_version or ""
        check("ssh banner", "OpenSSH" in banner, str(banner))
        t.auth_password("admin", "Selftest1")
        check("ssh auth", t.is_authenticated())
        ch = t.open_session(timeout=8)
        ch.get_pty()
        ch.invoke_shell()
        time.sleep(0.5)
        ch.send("id\n")
        time.sleep(0.6)
        out = b""
        while ch.recv_ready():
            out += ch.recv(4096)
        check("ssh shell", b"uid=1000" in out, out[-200:].decode("latin-1", "replace"))
        t.close()

        # SFTP subsystem on a fresh connection
        t2 = paramiko.Transport(("127.0.0.1", l.bound_port))
        t2.start_client(timeout=30)
        t2.auth_password("admin", "Selftest1")
        sftp = t2.open_sftp_client()
        names = sftp.listdir("/")
        passwd = sftp.open("/etc/passwd").read().decode("utf-8", "replace")
        check("sftp subsystem", "etc" in names and "root:x:0" in passwd,
              f"{names[:5]} len={len(passwd)}")
        sftp.close()
        t2.close()

        # NETCONF subsystem
        t3 = paramiko.Transport(("127.0.0.1", l.bound_port))
        t3.start_client(timeout=30)
        t3.auth_password("admin", "Selftest1")
        ch = t3.open_session(timeout=10)
        ch.invoke_subsystem("netconf")
        time.sleep(0.4)
        hello = b""
        while ch.recv_ready():
            hello += ch.recv(8192)
        ch.send(b'<rpc message-id="7" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get-config/></rpc>]]>]]>')
        time.sleep(0.5)
        reply = b""
        while ch.recv_ready():
            reply += ch.recv(8192)
        check("netconf subsystem", b"<hello" in hello and b"<rpc-reply" in reply,
              (hello[:40] + b" / " + reply[:40]).decode("latin-1", "replace"))
        t3.close()
    except Exception as exc:
        import traceback
        check("ssh flow", False, traceback.format_exc()[-700:].replace("\n", " | "))
    finally:
        l.stop()
        l.join(timeout=2)


def test_dns(core):
    http = None
    s = core.new_session("203.0.113.9", 5555, 53, "udp", "dns", core.personas[0])
    if s is None:
        check("dns session", False)
        return
    from hp.sim.udp import dns_response

    class C:
        session = s
        persona = core.personas[0]
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    name = b"".join(bytes([len(p)]) + p.encode() for p in "homelab-01.home.lan".split(".")) + b"\x00"
    query = q + name + b"\x00\x01\x00\x01"
    resp = dns_response(query, C())
    check("dns a record", resp is not None and b"\xc0\xa8" not in resp and resp[-4:] == socket.inet_aton("10.10.10.10"),
          str(resp[-8:] if resp else None))
    s.close("test")


async def test_openai_protocol(core):
    import http.server
    import types

    mock = b"220 mock-openai.example ESMTP ready\r\n"
    completion = {
        "id": "chatcmpl-test", "object": "chat.completion", "model": "mock-openai",
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": json.dumps({
                         "protocol": "smtp",
                         "protocol_guess": "smtp",
                         "response_b64": base64.b64encode(mock).decode(),
                         "confidence": 0.9, "reasoning": "mock",
                         "reason": "mock classification",
                         "next_action": ""})}}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(n)
            if self.headers.get("Authorization") != "Bearer test-key":
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps(completion).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    keys = ("OPENAI_BASE_URL", "OPENAI_API_KEY", "OPENAI_MODEL", "OPENAI_JSON_MODE",
            "OPENAI_AUTH_HEADER")
    old = {k: os.environ.get(k) for k in keys}
    os.environ.update({
        "OPENAI_BASE_URL": f"http://127.0.0.1:{port}/v1",
        "OPENAI_API_KEY": "test-key",
        "OPENAI_MODEL": "mock-openai",
        "OPENAI_JSON_MODE": "1",
    })
    try:
        from hp import llm_client
        client_res = llm_client.chat_json("system", "user", {"type": "object"})
        check("openai chat protocol",
              client_res["data"]["protocol_guess"] == "smtp" and
              client_res["model"] == "mock-openai", str(client_res)[:200])
        r = core.llm_unknown
        old_model = r.model
        r.model = "mock-openai"
        fake = types.SimpleNamespace(dest_port=45678, persona=core.personas[0])
        out = r._generate(fake, b"HELO test\r\n")
        check("openai unknown path",
              bool(out) and out["provider"] == "openai" and
              base64.b64decode(out["response_b64"]) == mock, str(out)[:200])
        import types as _types
        fake_ctx = _types.SimpleNamespace(core=core, dest_port=45678, persona=core.personas[0])
        cls = await r.classify(fake_ctx, b"EHLO classify.example\r\n")
        check("openai protocol classification",
              bool(cls) and cls.get("service") == "smtp" and cls.get("deployed") is True,
              str(cls)[:200])
        r.model = old_model
    finally:
        srv.shutdown()
        srv.server_close()
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_syn_parser():
    from hp.synwatch import parse_syn
    eth = b"\x00" * 12 + b"\x08\x00"
    ip = bytearray(20)
    ip[0] = 0x45
    ip[9] = 6
    ip[12:16] = socket.inet_aton("1.2.3.4")
    ip[16:20] = socket.inet_aton("5.6.7.8")
    tcp = bytearray(20)
    struct.pack_into("!HH", tcp, 0, 12345, 22)
    tcp[12] = 0x50
    tcp[13] = 0x02
    pkt = eth + bytes(ip) + bytes(tcp)
    check("syn parser", parse_syn(pkt) == ("1.2.3.4", "5.6.7.8", 22), str(parse_syn(pkt)))
    tcp[13] = 0x12  # SYN+ACK should not count
    check("syn parser ack", parse_syn(eth + bytes(ip) + bytes(tcp)) is None)


def test_shell(core):
    from hp.shell import VirtualShell
    p = core.personas[0]
    sh = VirtualShell(p, p.users[0]["name"])
    out = sh.execute("cat /etc/passwd")
    check("shell passwd", "admin:x" in out)
    out = sh.execute("id")
    check("shell id", "uid=1000" in out)
    out = sh.execute(f"cat {p.users[0]['home']}/passwords.txt")
    check("shell decoy", p.db["users"][-1]["password"] in out)
    check("shell access record", any(a.get("lure_id") for a in sh.accesses))


def test_persona(core):
    ok = True
    detail = []
    for p in core.personas:
        if len(p.decoys) < 3:
            ok = False
        detail.append((p.id, len(p.decoys)))
        for d in p.decoys:
            if d.kind == "credential_file" and d.content:
                text = d.content.decode("utf-8", "ignore")
                if d.credentials and not any(c["password"] in text for c in d.credentials):
                    ok = False
    check("persona decoys", ok, str(detail))


async def test_login_policy(core):
    cfg = core.settings.raw.setdefault("auth", {})
    sess = core.new_session("127.0.0.99", 40001, 22, "tcp", "ssh", core.personas[0])
    check("login policy always", sess.login("root", "Selftest-1!", service="ssh") is True)
    cfg["success_probability"] = 0.0
    check("login policy never", sess.login("root", "Selftest-2!", service="ssh") is False)
    check("login empty password fails",
          sess.login("root", "", service="ssh") is False)
    cfg["success_probability"] = 0.35
    sess.login("root", "Selftest-3!", service="ssh")
    await asyncio.sleep(0.5)
    row = core.reader.one(
        "SELECT data FROM events WHERE event_type='AUTH' AND session_id=? ORDER BY ts DESC LIMIT 1",
        (sess.id,))
    decision = (json.loads(row["data"]) if row else {}).get("auth_decision", "")
    check("login random decision recorded",
          decision in ("random_success", "random_failure"), str(decision))
    cfg["success_probability"] = 1.0
    cfg["per_service"] = {"ssh": 0.0}
    check("login per-service override", sess.login("root", "Selftest-4!", service="ssh") is False)
    check("login other service unaffected", sess.login("root", "Selftest-5!", service="http") is True)
    cfg["per_service"] = {}
    core.sessions.end(sess, "selftest")


async def test_password_lock(core):
    cfg = core.settings.raw.setdefault("auth", {})
    cfg["single_password_per_ip_service"] = True
    sess = core.new_session("127.0.0.77", 40101, 22, "tcp", "lock-test", core.personas[0])
    check("password first bind", sess.login("locker", "FirstPass!", service="lock-test") is True)
    check("password second rejected",
          sess.login("locker", "SecondPass!", service="lock-test") is False)
    check("password same accepted",
          sess.login("locker", "FirstPass!", service="lock-test") is True)
    check("password other service allowed",
          sess.login("locker", "OtherPass!", service="lock-test-2") is True)
    await asyncio.sleep(0.6)
    row = core.reader.one(
        "SELECT data FROM events WHERE session_id=? AND event_type='AUTH' "
        "AND json_extract(data,'$.auth_decision')='password_locked' LIMIT 1",
        (sess.id,))
    check("password lock recorded", bool(row), str(row))
    bind = core.reader.one(
        "SELECT password_hmac FROM auth_bindings WHERE source_ip=? AND service=?",
        ("127.0.0.77", "lock-test"))
    check("password binding persisted", bool(bind and bind["password_hmac"]))
    cfg["single_password_per_ip_service"] = False
    core.sessions.end(sess, "selftest")


def test_port_catalog(core):
    cat = core.port_catalog
    p80 = cat.lookup(80)
    p22 = cat.lookup(22)
    p6379 = cat.lookup(6379)
    p65000 = cat.lookup(65000)
    check("port catalog http", p80["service"] in ("http", "www") and
          p80["software"] == "nginx", str(p80))
    check("port catalog ssh", p22["service"] == "ssh" and
          p22["software"] == "OpenSSH", str(p22))
    check("port catalog redis", p6379["service"] == "redis" and
          p6379["software"] == "Redis", str(p6379))
    check("port catalog dynamic range", p65000["category"] == "dynamic" and
          p65000["assigned"] is False, str(p65000))
    s = cat.summary()
    check("port catalog assigned count", s["ports_assigned"] > 1000, str(s))
    sc = core.software_catalog
    ss = sc.summary()
    check("software catalog size", ss["total"] >= 250 and ss["verified_images"] >= 200, str(ss))
    check("software catalog port mapping", bool(sc.for_port(5984)), "5984")


async def wait_bus(core, t=1.0):
    await asyncio.sleep(t)


def verify_chain(data_dir: Path):
    files = sorted((data_dir / "events").glob("events-*.jsonl"))
    if not files:
        check("event journal", False, "no jsonl")
        return
    prev = "0" * 64
    count = 0
    ok = True
    import hashlib
    from hp.util import canonical
    for f in files:
        for line in f.read_text(encoding="utf-8").splitlines():
            try:
                obj = json.loads(line)
            except ValueError:
                ok = False
                break
            evt = obj["event"]
            body = {k: v for k, v in evt.items() if k != "evidence_hash"}
            digest = hashlib.sha256(prev.encode() + canonical(body)).hexdigest()
            if obj["prev_hash"] != prev or digest != obj["hash"] or digest != evt.get("evidence_hash"):
                ok = False
                break
            prev = digest
            count += 1
    check("event hash chain", ok and count > 0, f"events={count}")


async def main():
    tmp = Path(tempfile.mkdtemp(prefix="hptest_"))
    home = tmp / "home"
    data = tmp / "data"
    (home / "config").mkdir(parents=True)
    shutil.copy(ROOT / "config" / "personas.json", home / "config" / "personas.json")
    settings = {
        "admin_ssh_port": 22022,
        "tcp_proxy_port": 21101,
        "udp_proxy_port": 21102,
        "net_interface": "lo",
        "public_ip": "127.0.0.1",
        "ssh_direct_ports": [],
        "ftp_pasv_ports": [0, 0],
        "persona_pin": "P-HOMELAB",
        "limits": {"global_sessions": 100, "per_ip_sessions": 100, "idle_timeout": 60,
                   "handshake_timeout": 5, "max_line": 8192, "max_http_body": 1048576,
                   "per_ip_rate": 1000},
        "web": {"host": "127.0.0.1", "port": 0, "token": "selftest-token"},
        "auth": {"success_probability": 1.0, "honeytoken_always_succeeds": True,
                 "single_password_per_ip_service": False, "per_service": {}},
        "dynamic_backends": {"enabled": False},
        "retention_days": 30,
        "maintenance_interval": 5,
    }
    (home / "config" / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    os.environ["HP_HOME"] = str(home)
    os.environ["HP_DATA"] = str(data)
    os.environ["HP_PCAP_DIR"] = str(tmp / "pcap")
    for _k in ("OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_MODEL",
               "HP_LLM_API_KEY", "HP_LLM_MODEL"):
        os.environ.pop(_k, None)

    from hp.core import Core
    from hp.dispatcher import Dispatcher
    from hp.analyzer import Analyzer, map_attack

    core = Core()
    # start_test_listener creates its own ephemeral socket for each test.
    # Do not start the production dispatcher, collectors, Docker or packet capture.
    disp = Dispatcher(core)
    core.dispatcher = disp
    core.analyzer = Analyzer(core)
    try:
        await test_http(disp, core)
        await test_ftp(disp)
        await test_smtp(disp)
        await test_redis(disp)
        await test_mysql(disp)
        await test_extra_tcp(disp)
        await test_router(disp, core)
        await test_llm_unknown(disp, core)
        test_ssh(core)
        await test_login_policy(core)
        await test_password_lock(core)
        test_port_catalog(core)
        test_dns(core)
        await test_openai_protocol(core)
        test_syn_parser()
        test_shell(core)
        test_persona(core)
        check("attack mapping", map_attack("cat /etc/shadow") == "T1003.008"
              and map_attack("crontab -e") is not None)
        await wait_bus(core, 1.5)
        ov = core.reader.overview()
        check("events persisted", ov["events_total"] > 5, str(ov["events_total"]))
        check("credentials persisted", ov["creds_total"] > 0 or ov["creds_synthetic"] > 0,
              f"real={ov['creds_total']} synth={ov['creds_synthetic']}")
        verify_chain(data)
        core.analyzer.run_once()
        await wait_bus(core, 1.0)
        check("analyzer findings", core.reader.one("SELECT COUNT(*) n FROM findings")["n"] > 0)
    finally:
        try:
            await disp.aclose()
        finally:
            core.shutdown()
            shutil.rmtree(tmp, ignore_errors=True)
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    if failed:
        print("FAILED:", ", ".join(r[0] for r in failed))
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
