#!/usr/bin/env bash
# Smoke-test the dedicated backends on their native ports.
set -euo pipefail
HOST="${HOST:-127.0.0.1}"

echo "== TCP ports =="
for p in 49 1433 1521; do
  if timeout 3 bash -c "echo > /dev/tcp/$HOST/$p" 2>/dev/null; then
    echo "  $p open"
  else
    echo "  $p CLOSED" >&2
  fi
done

echo "== TACACS+ =="
python3 - "$HOST" <<'PY'
import hashlib, os, socket, struct, sys
host = sys.argv[1]
KEY = os.environ.get("TACACS_KEY", "CHANGE_ME_TACACS_SHARED_KEY").encode()
TACACS_USER = os.environ.get("TACACS_USER", "admin")
TACACS_PASS = os.environ.get("TACACS_PASSWORD", "CHANGE_ME_TACACS_ADMIN_PASSWORD")
V = 0xC0
def crypt(body, sid, seq):
    sb = struct.pack(">I", sid); out = bytearray(); prev = b""
    for i in range(0, len(body), 16):
        h = hashlib.md5(sb + KEY + bytes([V, seq]) + prev).digest()
        chunk = body[i:i+16]
        out += bytes(a ^ b for a, b in zip(chunk, h)); prev = h
    return bytes(out)
def recv(s):
    h = s.recv(12)
    if len(h) < 12: return None
    ver, typ, seq, flags, sid, ln = struct.unpack(">BBBBII", h)
    d = b""
    while len(d) < ln: d += s.recv(ln - len(d))
    return crypt(d, sid, seq)
def send(s, sid, seq, body):
    p = crypt(body, sid, seq)
    s.sendall(struct.pack(">BBBBII", V, 1, seq, 0, sid, len(p)) + p)
def auth(user, pw):
    sid = int.from_bytes(os.urandom(4), "big")
    u, p = user.encode(), pw.encode()
    s = socket.create_connection((host, 49), 5)
    send(s, sid, 1, bytes([1, 1, 1, 1, len(u), 0, 0, 0]) + u)
    r = recv(s)
    if r and len(r) >= 1 and r[0] in (4, 5):
        send(s, sid, 3, struct.pack(">HHB", len(p), 0, 0) + p)
        r = recv(s)
    s.close()
    return r[0] if r else -1
ok = auth(TACACS_USER, TACACS_PASS)
bad = auth("admin", "wrong")
print(f"  good-password status={ok} (expect 1)")
print(f"  bad-password  status={bad} (expect 2)")
if ok != 1 or bad != 2:
    raise SystemExit(1)
PY

echo "== MSSQL / Babelfish =="
if command -v tsql >/dev/null; then
  printf 'SELECT @@VERSION AS v;\nGO\n' | timeout 20 tsql -H "$HOST" -p 1433 \
    -U "${MSSQL_USER:-hpsql}" -P "${MSSQL_SA_PASSWORD:?set MSSQL_SA_PASSWORD}" -D master 2>&1 | head -12
else
  echo "  tsql not installed (apt-get install freetds-bin), skipping SQL login" >&2
fi

echo "== Oracle TNS listener =="
python3 - "$HOST" <<'PY'
import socket, struct, sys
host = sys.argv[1]
cmd = b"(CONNECT_DATA=(COMMAND=version))"
# Minimal CONNECT preamble (odat-style), length = 58 + command length.
pkt = bytearray([0, 0, 0, 0, 1, 0, 0, 0,
                 1, 0x36, 1, 0x2c, 0, 0, 8, 0,
                 0x7f, 0xff, 0x7f, 8, 0, 0, 0, 1,
                 0, 0, 0, 0x3a, 0, 0, 0, 0,
                 0, 0, 0, 0, 0, 0, 0, 0,
                 0, 0, 0, 0, 0x34, 0xe6, 0, 0,
                 0, 1, 0, 0, 0, 0, 0, 0, 0, 0])
pkt += cmd
struct.pack_into(">H", pkt, 0, len(pkt))
struct.pack_into(">H", pkt, 24, len(cmd))
s = socket.create_connection((host, 1521), 5)
s.sendall(bytes(pkt))
h = s.recv(8)
s.close()
if len(h) < 8:
    print("  no/short response"); raise SystemExit(1)
ln, typ = struct.unpack(">H", h[:2])[0], h[4]
names = {2: "ACCEPT", 4: "REFUSE", 5: "REDIRECT", 11: "RESEND"}
print(f"  response type={typ} ({names.get(typ, 'UNKNOWN')}) length={ln}")
if typ not in (2, 4):
    raise SystemExit(1)
PY

echo "== Prometheus targets =="
curl -s http://127.0.0.1:9090/api/v1/targets | python3 -c '
import sys, json
d = json.load(sys.stdin)
for t in sorted(d["data"]["activeTargets"], key=lambda x: x["labels"].get("job", "")):
    job = t["labels"].get("job")
    if job in ("hp-oracle", "hp-mssql-postgres", "hp-backends-tcp"):
        print("  %-20s %-12s %s" % (job, t["labels"].get("service", ""), t["health"]))'
