"""Database & messaging simulators: MySQL, PostgreSQL, MSSQL, Oracle, Redis, Memcached, MongoDB, AMQP, Kafka."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import time

from ..util import b64e, rand_id
from .base import Ctx


# ----------------------------------------------------------------------------
# MySQL
# ----------------------------------------------------------------------------
CLIENT_LONG_PASSWORD = 0x00000001
CLIENT_CONNECT_WITH_DB = 0x00000008
CLIENT_PROTOCOL_41 = 0x00000200
CLIENT_TRANSACTIONS = 0x00002000
CLIENT_SECURE_CONNECTION = 0x00008000
CLIENT_MULTI_STATEMENTS = 0x00010000
CLIENT_MULTI_RESULTS = 0x00020000
CLIENT_PLUGIN_AUTH = 0x00080000


def _caps() -> int:
    return (CLIENT_LONG_PASSWORD | CLIENT_CONNECT_WITH_DB | CLIENT_PROTOCOL_41 |
            CLIENT_TRANSACTIONS | CLIENT_SECURE_CONNECTION | CLIENT_MULTI_STATEMENTS |
            CLIENT_MULTI_RESULTS | CLIENT_PLUGIN_AUTH)


def _lenenc(n: int) -> bytes:
    if n < 251:
        return bytes([n])
    if n < 2 ** 16:
        return b"\xfc" + struct.pack("<H", n)
    if n < 2 ** 24:
        return b"\xfd" + struct.pack("<I", n)[:3]
    return b"\xfe" + struct.pack("<Q", n)


async def _mysql_read_packet(ctx: Ctx):
    hdr = await ctx.read_exact(4, timeout=60)
    if len(hdr) < 4:
        return None, 0
    length = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    seq = hdr[3]
    payload = await ctx.read_exact(length, timeout=30) if length else b""
    return payload, seq


async def _mysql_write_packet(ctx: Ctx, seq: int, payload: bytes):
    hdr = len(payload).to_bytes(3, "little") + bytes([seq & 0xff])
    await ctx.send(hdr + payload)


def _mysql_ok(seq=1):
    return bytes([0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])


def _mysql_err(seq, code, msg):
    return bytes([0xff]) + struct.pack("<H", code) + b"#HY000" + msg.encode()


def _mysql_eof():
    return b"\xfe\x00\x00\x02\x00"


def _mysql_col(name):
    def l(s):
        return _lenenc(len(s)) + s.encode()
    return (l("def") + l("") + l("") + l("") + l(name) + l(name) +
            b"\x0c" + struct.pack("<H", 0x21) + struct.pack("<I", 1024) + b"\xfd" +
            struct.pack("<H", 0) + b"\x00\x00\x00")


async def _mysql_result(ctx: Ctx, seq: int, columns: list[str], rows: list[list]):
    out_seq = seq
    await _mysql_write_packet(ctx, out_seq, _lenenc(len(columns)))
    out_seq += 1
    for c in columns:
        await _mysql_write_packet(ctx, out_seq, _mysql_col(c))
        out_seq += 1
    await _mysql_write_packet(ctx, out_seq, _mysql_eof())
    out_seq += 1
    for row in rows:
        payload = b"".join(_lenenc(len(str(v).encode())) + str(v).encode() for v in row)
        await _mysql_write_packet(ctx, out_seq, payload)
        out_seq += 1
    await _mysql_write_packet(ctx, out_seq, _mysql_eof())
    return out_seq


async def mysql_handler(ctx: Ctx):
    p = ctx.persona
    salt = os.urandom(20)
    conn_id = rand_id("", 8)
    caps = _caps()
    auth1, auth2 = salt[:8], salt[8:20]
    payload = bytearray()
    payload += b"\x0a" + b"8.0.36-0ubuntu0.22.04.1" + b"\x00"
    payload += bytes.fromhex(conn_id)
    payload += auth1 + b"\x00"
    payload += struct.pack("<H", caps & 0xffff)
    payload += b"\x21" + struct.pack("<H", 0x0002)
    payload += struct.pack("<H", caps >> 16)
    payload += bytes([21]) + b"\x00" * 10
    payload += auth2 + b"\x00"
    payload += b"mysql_native_password\x00"
    await _mysql_write_packet(ctx, 0, bytes(payload))

    data, seq = await _mysql_read_packet(ctx)
    if data is None:
        return
    try:
        pos = 4 + 4 + 1 + 23
        end = data.index(b"\x00", pos)
        username = data[pos:end].decode("utf-8", "replace")
        pos = end + 1
        alen = data[pos]
        pos += 1
        auth_resp = data[pos:pos + alen]
        pos += alen
        database = ""
        if pos < len(data):
            end = data.find(b"\x00", pos)
            if end == -1:
                end = len(data)
            database = data[pos:end].decode("utf-8", "replace")
    except Exception:
        username, auth_resp, database = "", b"", ""
    if username or auth_resp:
        ok = ctx.session.login(username or "root", b64e(auth_resp), service="mysql",
                               credential_type="mysql_native_password",
                               extra={"database": database,
                                      "auth_plugin": "mysql_native_password"})
    else:
        ok = False
    if not ok:
        await _mysql_write_packet(ctx, 2, _mysql_err(
            2, 1045, f"Access denied for user '{username or 'root'}'@'{ctx.session.source_ip}' "
                     f"(using password: {'YES' if auth_resp else 'NO'})"))
        ctx.session.emit("EXIT", {"reason": "mysql_login_failed"})
        return
    await _mysql_write_packet(ctx, 2, _mysql_ok())
    db_resp = None
    while not ctx.closed:
        data, seq = await _mysql_read_packet(ctx)
        if data is None or not data:
            break
        cmd = data[0]
        if cmd == 0x01:  # QUIT
            break
        if cmd == 0x0e:  # PING
            await _mysql_write_packet(ctx, 1, _mysql_ok())
            continue
        if cmd == 0x02:  # INIT_DB
            await _mysql_write_packet(ctx, 1, _mysql_ok())
            continue
        if cmd == 0x03:  # QUERY
            query = data[1:].decode("utf-8", "replace").strip()
            q = query.lower()
            ctx.session.emit("PROBE", {"protocol": "mysql", "query": query})
            if "show databases" in q:
                await _mysql_result(ctx, 1, ["Database"], [[p.db.get("name", "mysql")], ["information_schema"], ["mysql"], ["performance_schema"], ["sys"]])
            elif "show tables" in q:
                await _mysql_result(ctx, 1, ["Tables_in_" + p.db.get("name", "db")], [[t] for t in p.db.get("tables", [])])
            elif "select" in q and "user()" in q:
                await _mysql_result(ctx, 1, ["USER()"], [[f"{username}@{p.hostname}"]])
            elif "select" in q and "version()" in q or "@@version" in q:
                await _mysql_result(ctx, 1, ["VERSION()"], [["8.0.36-0ubuntu0.22.04.1"]])
            elif "select" in q and "database()" in q:
                await _mysql_result(ctx, 1, ["DATABASE()"], [[p.db.get("name", "")]])
            elif q.startswith("select"):
                await _mysql_result(ctx, 1, ["id", "name", "email", "password_hash"],
                                    [[1, "admin", f"admin@{p.domain}", "$6$Xk2p$8fJ2..."],
                                     [2, "dev", f"dev@{p.domain}", "$6$9dQz$1aB3..."],
                                     [3, "svc_backup", f"svc@{p.domain}", "$6$Lm4P$7cD9..."]])
            elif "into outfile" in q or "into dumpfile" in q:
                ctx.session.emit("IMPACT", {"protocol": "mysql", "technique": "into_outfile",
                                            "query": query})
                await _mysql_write_packet(ctx, 1, _mysql_ok())
            elif "load_file" in q:
                ctx.session.emit("FILE", {"protocol": "mysql", "action": "load_file",
                                          "query": query})
                await _mysql_result(ctx, 1, ["LOAD_FILE('/etc/passwd')"], [[""]])
            elif q.startswith(("insert", "update", "delete", "create", "drop", "alter")):
                await _mysql_write_packet(ctx, 1, _mysql_ok())
            else:
                await _mysql_write_packet(ctx, 1, _mysql_err(1, 1064, "You have an error in your SQL syntax"))
            continue
        await _mysql_write_packet(ctx, 1, _mysql_err(1, 1047, "Unknown command"))
    ctx.session.emit("EXIT", {"reason": "mysql_disconnect"})


# ----------------------------------------------------------------------------
# PostgreSQL
# ----------------------------------------------------------------------------
def _pg_msg(t: bytes, payload: bytes) -> bytes:
    return t + struct.pack("!I", len(payload) + 4) + payload


def _pg_param(k, v):
    return _pg_msg(b"S", k.encode() + b"\x00" + str(v).encode() + b"\x00")


def _pg_error(msg):
    return _pg_msg(b"E", b"SERROR\x00VFATAL\x00C28000\x00M" + msg.encode() + b"\x00\x00")


async def postgres_handler(ctx: Ctx):
    p = ctx.persona
    hdr = await ctx.read_exact(4, timeout=30)
    if len(hdr) < 4:
        return
    length = struct.unpack("!I", hdr)[0]
    body = await ctx.read_exact(min(length - 4, 65536), timeout=30)
    params = {}
    try:
        parts = body[4:].split(b"\x00")
        for i in range(0, len(parts) - 1, 2):
            if parts[i]:
                params[parts[i].decode()] = parts[i + 1].decode("utf-8", "replace")
    except Exception:
        pass
    user = params.get("user", "postgres")
    database = params.get("database", "postgres")
    if params.get("user"):
        ctx.session.emit("AUTH", {"username": user, "success": False, "service": "postgresql",
                                  "stage": "startup", "database": database,
                                  "application_name": params.get("application_name", "")})
    # Ask for a cleartext password so we can capture it (as some poorly configured servers do).
    await ctx.send(_pg_msg(b"R", struct.pack("!I", 3)))
    msg = await ctx.read_exact(5, timeout=60)
    pw = ""
    if len(msg) == 5:
        mtype = msg[:1]
        mlen = struct.unpack("!I", msg[1:])[0]
        pbody = await ctx.read_exact(min(mlen - 4, 4096), timeout=30)
        if mtype == b"p":
            pw = pbody.rstrip(b"\x00").decode("utf-8", "replace")
    ok = ctx.session.login(user, pw, service="postgresql")
    if not ok:
        await ctx.send(_pg_error(f'password authentication failed for user "{user}"'))
        ctx.session.emit("EXIT", {"reason": "postgresql_login_failed"})
        return
    await ctx.send(_pg_msg(b"R", struct.pack("!I", 0)))
    await ctx.send(_pg_param("server_version", "16.2 (Ubuntu 16.2-1)"))
    await ctx.send(_pg_param("server_encoding", "UTF8"))
    await ctx.send(_pg_param("client_encoding", "UTF8"))
    await ctx.send(_pg_param("DateStyle", "ISO, MDY"))
    await ctx.send(_pg_param("integer_datetimes", "on"))
    await ctx.send(_pg_msg(b"K", struct.pack("!II", 12345, 67890)))
    await ctx.send(_pg_msg(b"Z", b"I"))
    while not ctx.closed:
        t = await ctx.read_exact(1, timeout=300)
        if not t:
            break
        if t == b"X":
            break
        head = await ctx.read_exact(4, timeout=30)
        if len(head) < 4:
            break
        mlen = struct.unpack("!I", head)[0]
        body = await ctx.read_exact(min(mlen - 4, 65536), timeout=30)
        if t == b"Q":
            query = body.rstrip(b"\x00").decode("utf-8", "replace").strip()
            q = query.lower()
            ctx.session.emit("PROBE", {"protocol": "postgresql", "query": query})
            if q.startswith("copy") and "program" in q:
                await ctx.send(_pg_error("permission denied for COPY TO PROGRAM"))
            elif q.startswith("copy"):
                await ctx.send(_pg_msg(b"C", b"COPY 0\x00"))
            elif q.startswith("select"):
                if "version()" in q:
                    cols, rows = ["version"], [["PostgreSQL 16.2 (Ubuntu 16.2-1) on x86_64-pc-linux-gnu"]]
                elif "current_user" in q or "user" in q:
                    cols, rows = ["current_user"], [[user]]
                elif "current_database" in q:
                    cols, rows = ["current_database"], [[database]]
                else:
                    cols, rows = ["id", "name", "email"], [[1, "admin", f"admin@{p.domain}"], [2, "svc", f"svc@{p.domain}"]]
                rd = struct.pack("!H", len(cols))
                for c in cols:
                    rd += c.encode() + b"\x00" + struct.pack("!I", 0) + struct.pack("!H", 0) + \
                          struct.pack("!I", 25) + struct.pack("!h", -1) + struct.pack("!i", -1) + struct.pack("!h", 0)
                await ctx.send(_pg_msg(b"T", rd))
                for row in rows:
                    dr = struct.pack("!H", len(row))
                    for v in row:
                        b = str(v).encode()
                        dr += struct.pack("!i", len(b)) + b
                    await ctx.send(_pg_msg(b"D", dr))
                await ctx.send(_pg_msg(b"C", f"SELECT {len(rows)}\x00".encode()))
            else:
                await ctx.send(_pg_msg(b"C", b"OK\x00"))
            await ctx.send(_pg_msg(b"Z", b"I"))
        elif t == b"P":
            await ctx.send(_pg_msg(b"Z", b"I"))
        elif t == b"S":
            await ctx.send(_pg_msg(b"Z", b"I"))
    ctx.session.emit("EXIT", {"reason": "postgres_disconnect"})


# ----------------------------------------------------------------------------
# MSSQL
# ----------------------------------------------------------------------------
async def mssql_handler(ctx: Ctx):
    hdr = await ctx.read_exact(8, timeout=30)
    if len(hdr) < 8:
        return
    mtype = hdr[0]
    length = struct.unpack(">H", hdr[2:4])[0]
    payload = await ctx.read_exact(max(0, length - 8), timeout=30)
    # PRELOGIN response: VERSION + ENCRYPTION_NOT_SUP
    opts = bytearray()
    values = bytearray()
    # VERSION (token 0)
    off = 11  # 3 option headers + version (6) + encryption (1) + terminator (1)
    opts += bytes([0x00, 0x0B, 0x00, 0x06])
    values += bytes([15, 0, 0x08, 0x00, 0x00, 0x00])  # 15.0.2000.0
    opts += bytes([0x01, 0x11, 0x00, 0x01])
    values += bytes([0x02])  # ENCRYPT_NOT_SUP
    opts += bytes([0xFF])
    resp_payload = bytes(opts) + bytes(values)
    resp = bytes([0x04, 0x01]) + struct.pack(">H", len(resp_payload)) + struct.pack(">H", 0) + b"\x00\x00" + resp_payload
    await ctx.send(resp)

    hdr = await ctx.read_exact(8, timeout=60)
    if len(hdr) < 8:
        return
    length = struct.unpack(">H", hdr[2:4])[0]
    body = await ctx.read_exact(max(0, length - 8), timeout=30)
    username = ""
    try:
        off_user = struct.unpack("<H", body[36:38])[0]
        len_user = struct.unpack("<H", body[38:40])[0]
        if len_user:
            username = body[off_user:off_user + len_user * 2].decode("utf-16-le", "replace").rstrip("\x00")
        off_pw = struct.unpack("<H", body[40:42])[0]
        len_pw = struct.unpack("<H", body[42:44])[0]
        pwblob = body[off_pw:off_pw + len_pw * 2] if len_pw else b""
    except Exception:
        pwblob = b""
    if username or pwblob:
        ctx.session.auth(username or "sa", b64e(pwblob) if pwblob else "", False, service="mssql",
                         credential_type="tds_login7", extra={"password_obfuscated": bool(pwblob)})
    # LOGIN7 error (login failed)
    msg = "Login failed for user '{}'.".format(username or "sa")
    err_payload = bytearray()
    err_payload += bytes([0xAA]) + struct.pack("<H", 96)
    err_payload += struct.pack("<I", 18456) + bytes([1, 14])
    mbytes = msg.encode("utf-16-le")
    err_payload += struct.pack("<H", len(msg)) + mbytes
    err_payload += bytes([len("DC01")]) + "DC01".encode("utf-16-le")
    err_payload += bytes([0x00])
    err_payload += struct.pack("<I", 1)
    done = bytes([0xFD]) + struct.pack("<H", 0x0002) + struct.pack("<H", 0) + struct.pack("<Q", 0)
    pkt = bytes([0x04, 0x01]) + struct.pack(">H", len(err_payload) + len(done)) + struct.pack(">H", 0) + b"\x00\x00" + bytes(err_payload) + done
    await ctx.send(pkt)
    ctx.session.emit("EXIT", {"reason": "mssql_login_failed"})


# ----------------------------------------------------------------------------
# Oracle TNS
# ----------------------------------------------------------------------------
async def oracle_handler(ctx: Ctx):
    hdr = await ctx.read_exact(8, timeout=30)
    if len(hdr) < 8:
        return
    length = struct.unpack(">H", hdr[:2])[0]
    ptype = hdr[4]
    body = await ctx.read_exact(max(0, min(length, 65535) - 8), timeout=30)
    text = body.decode("latin-1", "replace")
    ctx.session.emit("PROBE", {"protocol": "oracle-tns", "packet_type": ptype,
                               "service_hint": text[:300]})
    # TNS REFUSE
    err = "(DESCRIPTION=(ERR=12514)(VSNNUM=0)(ERROR_STACK=(ERROR=(CODE=12514)(EMPTY=TRUE))))"
    data = struct.pack(">H", len(err) + 4) + b"\x00\x00" + struct.pack(">H", 0x0133) + err.encode()
    pkt = struct.pack(">H", len(data) + 8) + b"\x00\x00" + b"\x04" + b"\x00" + b"\x00\x00" + data
    await ctx.send(pkt)
    ctx.session.emit("EXIT", {"reason": "oracle_refuse"})


# ----------------------------------------------------------------------------
# Redis
# ----------------------------------------------------------------------------
async def _redis_read_command(ctx: Ctx):
    line = await ctx.read(4096, timeout=300)
    if not line:
        return None
    if line.startswith(b"*"):
        try:
            buf = line
            while b"\r\n" not in buf:
                chunk = await ctx.read(4096)
                if not chunk:
                    return None
                buf += chunk
            count = int(buf[1:buf.index(b"\r\n")])
            rest = buf[buf.index(b"\r\n") + 2:]
            args = []
            for _ in range(count):
                while b"\r\n" not in rest:
                    chunk = await ctx.read(4096)
                    if not chunk:
                        return args
                    rest += chunk
                lnline, rest = rest.split(b"\r\n", 1)
                if not lnline.startswith(b"$"):
                    break
                n = int(lnline[1:])
                while len(rest) < n + 2:
                    chunk = await ctx.read(4096)
                    if not chunk:
                        return args
                    rest += chunk
                args.append(rest[:n].decode("utf-8", "replace"))
                rest = rest[n + 2:]
            return args
        except Exception:
            return []
    return line.decode("utf-8", "replace").strip().split()


async def redis_handler(ctx: Ctx):
    while not ctx.closed:
        args = await _redis_read_command(ctx)
        if args is None:
            break
        if not args:
            continue
        cmd = args[0].upper()
        if cmd == "PING":
            await ctx.send(b"+PONG\r\n")
        elif cmd == "AUTH":
            user = args[1] if len(args) > 2 else ""
            pw = args[2] if len(args) > 2 else (args[1] if len(args) > 1 else "")
            if ctx.session.login(user or "default", pw, service="redis"):
                await ctx.send(b"+OK\r\n")
            else:
                await ctx.send(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
        elif cmd == "INFO":
            await ctx.send(("$%d\r\n%s\r\n" % (len(_redis_info()), _redis_info())).encode())
        elif cmd == "CONFIG":
            sub = args[1].upper() if len(args) > 1 else ""
            if sub == "GET":
                key = args[2] if len(args) > 2 else "dir"
                val = "/var/lib/redis" if "dir" in key.lower() else ("0.0.0.0" if "bind" in key.lower() else "")
                payload = f"*4\r\n${len(key)}\r\n{key}\r\n${len(val)}\r\n{val}\r\n"
                await ctx.send(payload.encode())
            elif sub == "SET":
                key = args[2] if len(args) > 2 else ""
                val = args[3] if len(args) > 3 else ""
                ctx.session.emit("PROBE", {"protocol": "redis", "action": "config_set",
                                           "key": key, "value": val})
                if key.lower() in ("dir", "dbfilename"):
                    ctx.session.emit("IMPACT", {"protocol": "redis",
                                                "technique": "webshell_write_attempt",
                                                "key": key, "value": val})
                await ctx.send(b"+OK\r\n")
            else:
                await ctx.send(b"+OK\r\n")
        elif cmd in ("MODULE", "EVAL", "EVALSHA", "SCRIPT"):
            ctx.session.emit("IMPACT", {"protocol": "redis", "technique": "module_or_lua",
                                        "cmd": " ".join(args)})
            await ctx.send(b"+OK\r\n")
        elif cmd in ("SAVE", "BGSAVE"):
            await ctx.send(b"+OK\r\n")
        elif cmd == "KEYS":
            keys = ["session:admin", "queue:emails", "cache:config", "auth:token", "backup:last"]
            body = f"*{len(keys)}\r\n" + "".join(f"${len(k)}\r\n{k}\r\n" for k in keys)
            await ctx.send(body.encode())
        elif cmd == "GET":
            await ctx.send(b"-1\r\n")
        elif cmd in ("SET", "SETEX"):
            await ctx.send(b"+OK\r\n")
        elif cmd == "SELECT":
            await ctx.send(b"+OK\r\n")
        elif cmd in ("CLIENT", "COMMAND", "DBSIZE"):
            if cmd == "DBSIZE":
                await ctx.send(b":142\r\n")
            else:
                await ctx.send(b"+OK\r\n")
        elif cmd == "SCAN":
            await ctx.send(b"*2\r\n$1\r\n0\r\n*0\r\n")
        elif cmd == "QUIT":
            await ctx.send(b"+OK\r\n")
            break
        elif cmd == "SLAVEOF" or cmd == "REPLICAOF":
            ctx.session.emit("PROBE", {"protocol": "redis", "cmd": " ".join(args)})
            await ctx.send(b"+OK\r\n")
        else:
            await ctx.send(b"+OK\r\n")
    ctx.session.emit("EXIT", {"reason": "redis_disconnect"})


def _redis_info() -> str:
    return ("# Server\r\nredis_version:7.0.15\r\nredis_git_sha1:00000000\r\n"
            "redis_mode:standalone\r\nos:Linux 5.15.0-105-generic x86_64\r\n"
            "arch_bits:64\r\nprocess_id:1422\r\nrun_id:c0ffee\r\ntcp_port:6379\r\n"
            "uptime_in_seconds:1394212\r\nuptime_in_days:16\r\n\r\n# Clients\r\n"
            "connected_clients:2\r\nblocked_clients:0\r\n\r\n# Memory\r\n"
            "used_memory:2418288\r\nused_memory_human:2.31M\r\n\r\n# Keyspace\r\n"
            "db0:keys=142,expires=12,avg_ttl=0\r\n")


# ----------------------------------------------------------------------------
# Memcached
# ----------------------------------------------------------------------------
async def memcached_handler(ctx: Ctx):
    while not ctx.closed:
        line = await ctx.read_line_text(timeout=300)
        if not line:
            break
        parts = line.strip().split()
        if not parts:
            continue
        cmd = parts[0].lower()
        if cmd == "version":
            await ctx.sendline("VERSION 1.6.18")
        elif cmd == "stats":
            await ctx.send("STAT pid 811\r\nSTAT uptime 1394212\r\nSTAT version 1.6.18\r\n"
                           "STAT curr_connections 5\r\nSTAT total_connections 142\r\n"
                           "STAT cmd_get 1042\r\nSTAT cmd_set 512\r\nSTAT get_hits 900\r\n"
                           "STAT bytes 2418288\r\nSTAT curr_items 142\r\nEND\r\n")
        elif cmd == "get":
            await ctx.send("END\r\n")
        elif cmd in ("set", "add", "replace"):
            await ctx.sendline("STORED")
        elif cmd == "delete":
            await ctx.sendline("DELETED")
        elif cmd == "quit":
            break
        else:
            await ctx.sendline("ERROR")
    ctx.session.emit("EXIT", {"reason": "memcached_disconnect"})


# ----------------------------------------------------------------------------
# MongoDB
# ----------------------------------------------------------------------------
def _bson_encode(doc: dict) -> bytes:
    body = b""
    for k, v in doc.items():
        key = k.encode() + b"\x00"
        if isinstance(v, bool):
            body += b"\x08" + key + (b"\x01" if v else b"\x00")
        elif isinstance(v, float):
            body += b"\x01" + key + struct.pack("<d", v)
        elif isinstance(v, int):
            if -2 ** 31 <= v < 2 ** 31:
                body += b"\x10" + key + struct.pack("<i", v)
            else:
                body += b"\x12" + key + struct.pack("<q", v)
        elif isinstance(v, dict):
            body += b"\x03" + key + _bson_encode(v)
        elif isinstance(v, list):
            arr = {str(i): x for i, x in enumerate(v)}
            body += b"\x04" + key + _bson_encode(arr)
        else:
            s = str(v).encode()
            body += b"\x02" + key + struct.pack("<i", len(s) + 1) + s + b"\x00"
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


async def mongodb_handler(ctx: Ctx):
    p = ctx.persona
    while not ctx.closed:
        hdr = await ctx.read_exact(16, timeout=300)
        if len(hdr) < 16:
            break
        mlen, req_id, resp_to, opcode = struct.unpack("<iiii", hdr)
        body = await ctx.read_exact(max(0, mlen - 16), timeout=30) if mlen > 16 else b""
        ctx.session.emit("PROBE", {"protocol": "mongodb", "opcode": opcode, "length": mlen})
        if opcode in (2004, 2013, 2012):
            doc = _bson_encode({"ismaster": True, "isWritablePrimary": True, "maxBsonObjectSize": 16777216,
                                "maxMessageSizeBytes": 48000000, "maxWriteBatchSize": 100000,
                                "localTime": int(time.time() * 1000), "logicalSessionTimeoutMinutes": 30,
                                "connectionId": 42, "minWireVersion": 0, "maxWireVersion": 21,
                                "readOnly": False, "ok": 1.0})
            if opcode == 2013:
                payload = struct.pack("<I", 0) + b"\x00" + doc  # flagBits + section kind 0
            else:
                payload = struct.pack("<i", 0) + b"\x00" * 20 + doc
            resp = struct.pack("<iiii", 16 + len(payload), req_id + 1, req_id, opcode) + payload
            await ctx.send(resp)
        else:
            break
    ctx.session.emit("EXIT", {"reason": "mongodb_disconnect"})


# ----------------------------------------------------------------------------
# AMQP (RabbitMQ)
# ----------------------------------------------------------------------------
def _amqp_frame(ftype: int, channel: int, payload: bytes) -> bytes:
    return struct.pack(">BHI", ftype, channel, len(payload)) + payload + b"\xce"


def _amqp_method(channel: int, class_id: int, method_id: int, args: bytes) -> bytes:
    payload = struct.pack(">HH", class_id, method_id) + args
    return _amqp_frame(1, channel, payload)


def _amqp_table_empty() -> bytes:
    return struct.pack(">I", 0)


async def amqp_handler(ctx: Ctx):
    proto = await ctx.read_exact(8, timeout=30)
    if proto != b"AMQP\x00\x00\x09\x01":
        return
    # Connection.Start (class 10, method 10): version + properties table + mechanisms + locales
    args = struct.pack(">BB", 0, 9) + _amqp_table_empty() + \
           struct.pack(">I", len("PLAIN AMQPLAIN")) + b"PLAIN AMQPLAIN" + \
           struct.pack(">I", len("en_US")) + b"en_US"
    await ctx.send(_amqp_method(0, 10, 10, args))
    # Connection.StartOk
    hdr = await ctx.read_exact(7, timeout=120)
    if len(hdr) < 7:
        return
    ftype, channel, size = struct.unpack(">BHI", hdr)
    payload = await ctx.read_exact(size + 1, timeout=30)
    ok = True
    try:
        pos = 4 + 2 + 4  # class, method, client-properties table length (assume empty)
        tbl_len = struct.unpack(">I", payload[6:10])[0]
        pos = 10 + tbl_len
        mlen = struct.unpack(">I", payload[pos:pos + 4])[0]
        mech = payload[pos + 4:pos + 4 + mlen].decode()
        pos += 4 + mlen
        rlen = struct.unpack(">I", payload[pos:pos + 4])[0]
        response = payload[pos + 4:pos + 4 + rlen]
        if mech == "PLAIN":
            parts = response.split(b"\x00")
            user = parts[-2].decode("utf-8", "replace") if len(parts) >= 2 else ""
            pw = parts[-1].decode("utf-8", "replace") if parts else ""
            if user or pw:
                ok = ctx.session.login(user, pw, service="amqp")
    except Exception:
        pass
    if not ok:
        text = b"ACCESS_REFUSED"
        args = (struct.pack(">H", 403) + bytes([len(text)]) + text +
                struct.pack(">HH", 0, 0))
        await ctx.send(_amqp_method(0, 10, 50, args))
        ctx.session.emit("EXIT", {"reason": "amqp_login_failed"})
        return
    # Tune
    await ctx.send(_amqp_method(0, 10, 30, struct.pack(">HIH", 2047, 131072, 60)))
    # TuneOk + Open
    for _ in range(2):
        hdr = await ctx.read_exact(7, timeout=60)
        if len(hdr) < 7:
            return
        ftype, channel, size = struct.unpack(">BHI", hdr)
        payload = await ctx.read_exact(size + 1, timeout=30)
        try:
            class_id, method_id = struct.unpack(">HH", payload[:4])
        except Exception:
            class_id, method_id = 0, 0
        if class_id == 10 and method_id == 40:  # Open
            await ctx.send(_amqp_method(0, 10, 41, b"\x00" + struct.pack(">I", 0)))
    while not ctx.closed:
        hdr = await ctx.read_exact(7, timeout=300)
        if len(hdr) < 7:
            break
        ftype, channel, size = struct.unpack(">BHI", hdr)
        payload = await ctx.read_exact(size + 1, timeout=30)
        if ftype == 8:
            break
    ctx.session.emit("EXIT", {"reason": "amqp_disconnect"})


# ----------------------------------------------------------------------------
# Kafka
# ----------------------------------------------------------------------------
async def kafka_handler(ctx: Ctx):
    while not ctx.closed:
        hdr = await ctx.read_exact(4, timeout=300)
        if len(hdr) < 4:
            break
        size = struct.unpack(">i", hdr)[0]
        if size <= 0 or size > 10_000_000:
            break
        body = await ctx.read_exact(size, timeout=30)
        try:
            api_key, api_version, corr_id = struct.unpack(">hhi", body[:8])
        except Exception:
            break
        ctx.session.emit("PROBE", {"protocol": "kafka", "api_key": api_key, "api_version": api_version})
        if api_key == 18:  # ApiVersions
            key_versions = [(0, 0, 9), (1, 0, 13), (2, 0, 7), (3, 0, 12), (18, 0, 3)]
            arr = struct.pack(">i", len(key_versions))
            for k, mn, mx in key_versions:
                arr += struct.pack(">hhh", k, mn, mx)
            payload = struct.pack(">i", corr_id) + struct.pack(">h", 0) + arr + struct.pack(">i", 0)
        elif api_key == 3:  # Metadata
            payload = struct.pack(">i", corr_id) + struct.pack(">i", 3)
            payload += struct.pack(">h", 1)
            payload += struct.pack(">h", 1) + b"broker1\x00" + struct.pack(">i", 9092)
            payload += struct.pack(">i", 1) + struct.pack(">i", 0) + struct.pack(">h", 0)
            payload += struct.pack(">i", 1) + struct.pack(">i", 0)
            payload += struct.pack(">i", 0)
        else:
            payload = struct.pack(">i", corr_id) + struct.pack(">i", 0)
        await ctx.send(struct.pack(">i", len(payload)) + payload)
    ctx.session.emit("EXIT", {"reason": "kafka_disconnect"})


def register(reg):
    reg.register(3306, mysql_handler, "mysql")
    reg.register(33060, mysql_handler, "mysql")
    reg.register(5432, postgres_handler, "postgresql")
    reg.register(5433, postgres_handler, "postgresql")
    reg.register(1433, mssql_handler, "mssql")
    reg.register(1521, oracle_handler, "oracle")
    reg.register(6379, redis_handler, "redis")
    reg.register(6380, redis_handler, "redis")
    reg.register(11211, memcached_handler, "memcached")
    reg.register(27017, mongodb_handler, "mongodb")
    reg.register(5672, amqp_handler, "amqp")
    reg.register(9092, kafka_handler, "kafka")
    reg.register(9094, kafka_handler, "kafka")
