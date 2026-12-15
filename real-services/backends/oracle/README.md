# hp-oracle — Oracle TNS listener simulator

`hp-oracle` is the dedicated Oracle TNS backend for the hp2 honeypot. It is a
small, standard-library-only Python 3.12 asyncio server that speaks the TNS
packet framing used by `tnsping` and Oracle Net clients, logs every session as
JSON lines, and exposes Prometheus metrics.

**It is a listener simulator, not an Oracle database.** There is no SQL engine,
no authentication, no data dictionary, and no TTC/SQL*Net session behind the
ACCEPT. A real Oracle XE/Free database needs at least 2 GB of RAM; this
container uses well under 100 MB and intentionally does not attempt to be one.

It is already wired into the stack:

- `real-services/prometheus.yml` scrapes `hp-oracle:9104` (job `hp-oracle`).
- `scripts/install-backends.sh` builds this directory as `hp-oracle:1.0` and
  runs it as `hp-oracle` on network `hp-real`.
- `scripts/test-backends.sh` sends the same 90-byte `tnsping`-style CONNECT
  packet shown below and expects a TNS ACCEPT or REFUSE.

## Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 1521/tcp | TNS / SQL*Net | Oracle listener simulation (`0.0.0.0:1521`) |
| 9104/tcp | HTTP | Prometheus metrics at `/metrics` (`0.0.0.0:9104`) |

## Build and run

```bash
cd real-services/backends/oracle
docker build -t hp-oracle:1.0 .
```

Run it the way the hp2 stack does (this is the command used by
`scripts/install-backends.sh`):

```bash
docker run -d --name hp-oracle --restart unless-stopped \
  --network hp-real --memory 96m --cpus 0.2 --pids-limit 64 \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges \
  -p 1521:1521 -p 127.0.0.1:9104:9104 \
  hp-oracle:1.0
```

The image runs as UID/GID `10001:10001` (non-root). Port 1521 is above 1024, so
Linux does not actually require `CAP_NET_BIND_SERVICE` for it; the flag is kept
because the installer drops all capabilities and the same run pattern covers
custom low ports (`HP_TNS_PORT` below 1024). Without `--cap-drop ALL`, Docker's
default capability set normally includes `NET_BIND_SERVICE`. Alternatives for
low ports are `--sysctl net.ipv4.ip_unprivileged_port_start=0` (where allowed)
or publishing a high host port.

For a quick local run without Docker (Python 3.12, no dependencies):

```bash
python -u tns_server.py
```

## Configuration

All settings are optional environment variables.

| Variable | Default | Meaning |
|----------|---------|---------|
| `HP_TNS_HOST` | `0.0.0.0` | TNS bind address |
| `HP_TNS_PORT` | `1521` | TNS listener port |
| `HP_TNS_METRICS_HOST` | `0.0.0.0` | Metrics bind address |
| `HP_TNS_METRICS_PORT` | `9104` | Metrics HTTP port |
| `HP_TNS_SERVICES` | `ORCL,ORCLPDB1,XEPDB1,PROD,CORP` | Comma-separated recognized SID/service names (case-insensitive) |
| `HP_TNS_VSNNUM` | `169869568` | VSNNUM advertised in ACCEPT/REFUSE (169869568 = `0x0A200100` = Oracle 10.2.0.1.0) |
| `HP_TNS_CONNECT_TIMEOUT` | `30` | Seconds allowed for the first TNS packet |
| `HP_TNS_DRAIN_TIMEOUT` | `2.5` | Idle seconds after an ACCEPT before closing a LOGIN session |
| `HP_TNS_DRAIN_MAX` | `4` | Maximum DATA packets observed after a LOGIN ACCEPT |
| `HP_TNS_LOG_LEVEL` | `INFO` | Python log level for diagnostics on stderr |

## Behavior

1. **TCP accept.** Counted in `hp_tns_connections_total`; an `tcp_open` event is
   logged. The peer IP is recorded as `src`.
2. **TNS CONNECT (type 1).** The 8-byte header and the ASCII connect descriptor
   are parsed for `SERVICE_NAME`, `SID`, `COMMAND`, and `PROGRAM`.
3. **`COMMAND=version` or `COMMAND=ping` (tnsping).** Responds with a TNS
   **ACCEPT (type 2)** for *any* service, recognized or not. The accept data is
   `(DESCRIPTION=(TMP=)(VSNNUM=<HP_TNS_VSNNUM>)(ERR=0))`; the `ERR=0` is what
   `tnsping` uses to print `OK`.
4. **Recognized service + normal LOGIN.** Responds with the same ACCEPT, then
   reads up to `HP_TNS_DRAIN_MAX` DATA packets (2.5 s idle timeout), logs them,
   and closes. This simulates the listener handing the connection to a database;
   because no database exists, the client will later see a lost-contact/EOF.
5. **Unknown service** (or no service and no version command). Responds with a
   TNS **REFUSE (type 4)** carrying ORA-12514 in the project's existing REFUSE
   framing (`hp/sim/db.py` style): a 16-bit length, `00 00`, version `0x0133`,
   then
   `(DESCRIPTION=(ERR=12514)(VSNNUM=<HP_TNS_VSNNUM>)(ERROR_STACK=(ERROR=(CODE=12514)(EMPTY=TRUE))))`,
   then closes.
6. **Other packet types.** ACK (3), DATA (6), ABORT (9), RESEND (11),
   MARKER (12), and CONTROL (14) are parsed/logged; DATA is counted in
   `hp_tns_data_total`. Unexpected types are logged as `packet`.

Service names are compared case-insensitively, and a default-domain qualified
name such as `ORCL.example.com` matches the recognized base name `ORCL`.

## Events (stdout)

One JSON object per line, flushed immediately. Diagnostics go to stderr only,
so `docker logs` output can be split cleanly.

```json
{"event":"tcp_open","ts":"2026-12-13T12:00:00.000Z","src":"203.0.113.7","sport":50123}
{"event":"connect","ts":"2026-12-13T12:00:00.001Z","src":"203.0.113.7","sport":50123,"service":null,"command":"version","program":null,"bytes":90,"packet_type":1,"client_version":"0x0136"}
{"event":"accept","ts":"2026-12-13T12:00:00.002Z","src":"203.0.113.7","sport":50123,"service":null,"command":"version","bytes":77,"connect_bytes":90}
```

Unknown service:

```json
{"event":"connect","ts":"...","src":"203.0.113.7","sport":50124,"service":"NOPE","command":null,"program":null,"bytes":92,"packet_type":1,"client_version":"0x0136"}
{"event":"refuse","ts":"...","src":"203.0.113.7","sport":50124,"service":"NOPE","command":null,"error":12514,"bytes":103,"connect_bytes":92}
```

| Field | Meaning |
|-------|---------|
| `event` | `tcp_open`, `connect`, `accept`, `refuse`, `data`, `ack`, `abort`, `resend`, `marker`, `control`, `packet`, `invalid`, or `error` |
| `ts` | UTC timestamp, millisecond precision |
| `src`, `sport` | TCP peer address and source port (recorded on every TNS event) |
| `service` | Parsed `SERVICE_NAME` or `SID` (the client's spelling; `null` if absent) |
| `command` | Parsed `COMMAND`, lower-cased (`version` for tnsping; `null` if absent) |
| `program` | Parsed `PROGRAM` from the connect descriptor, if present |
| `packet_type` | Numeric TNS type |
| `bytes` | For `tcp_open`/`connect`/`data`/control packets: bytes received. For `accept`/`refuse`: bytes sent in the response |
| `connect_bytes` | Size of the CONNECT packet that triggered an ACCEPT/REFUSE |
| `client_version` | CONNECT NS version as hex (`0x0136` for the classic tnsping probe) |
| `phase` | `connect_data`, `post_response`, or `initial` where relevant |
| `error`, `reason`, `detail` | ORA error code or failure reason for refuse/error/invalid events |

`hp_tns_bytes_total` counts **received** bytes only; response bytes are not
included.

## Metrics

```bash
curl -s http://127.0.0.1:9104/metrics
```

The endpoint is Prometheus text format (`text/plain; version=0.0.4`), contains
no labels, and exposes:

| Metric | Type | Meaning |
|--------|------|---------|
| `hp_tns_connections_total` | counter | TCP connections accepted |
| `hp_tns_active` | gauge | TCP connections currently open |
| `hp_tns_accept_total` | counter | TNS ACCEPT packets successfully sent |
| `hp_tns_refuse_total` | counter | TNS REFUSE packets successfully sent |
| `hp_tns_bytes_total` | counter | Bytes received from TNS clients |
| `hp_tns_data_total` | counter | TNS DATA (type 6) packets received |

Example:

```text
# HELP hp_tns_connections_total TCP connections accepted by the TNS listener.
# TYPE hp_tns_connections_total counter
hp_tns_connections_total 3
# HELP hp_tns_active Currently open TCP connections.
# TYPE hp_tns_active gauge
hp_tns_active 0
# HELP hp_tns_accept_total TNS ACCEPT packets sent.
# TYPE hp_tns_accept_total counter
hp_tns_accept_total 2
# HELP hp_tns_refuse_total TNS REFUSE packets sent.
# TYPE hp_tns_refuse_total counter
hp_tns_refuse_total 1
# HELP hp_tns_bytes_total Bytes received from TNS clients.
# TYPE hp_tns_bytes_total counter
hp_tns_bytes_total 275
# HELP hp_tns_data_total TNS DATA packets received.
# TYPE hp_tns_data_total counter
hp_tns_data_total 1
```

## Testing

### tnsping

With an Oracle client installed:

```bash
tnsping 127.0.0.1:1521/ORCL          # EZCONNECT; expect OK (n msec)
tnsping 127.0.0.1:1521/XEPDB1        # recognized PDB service; expect OK
tnsping 127.0.0.1:1521/NO_SUCH_DB    # unknown service; expect TNS-12514
```

The `COMMAND=version` CONNECT is accepted even when no service is present, as
real listeners do for a bare version probe.

### Minimal Python CONNECT probe (stdlib only)

This is the same packet shape used by `scripts/test-backends.sh`; it sends a
90-byte tnsping-style CONNECT and requires a type-2 ACCEPT containing `ERR=0`:

```python
import socket, struct

HOST, PORT = "127.0.0.1", 1521
cmd = b"(CONNECT_DATA=(COMMAND=version))"

# 58-byte CONNECT preamble (connect data starts at offset 0x3a).
pkt = bytearray([
    0, 0, 0, 0, 1, 0, 0, 0,                    # TNS header (length patched)
    0x01, 0x36, 0x01, 0x2c, 0, 0, 0x08, 0,     # version, compat, options, SDU
    0x7f, 0xff, 0x7f, 0x08, 0, 0, 0, 1,        # TDU, proto, line turn, value-of-one
    0, 0, 0, 0x3a,                              # connect-data len (patched), offset
    0, 0, 0, 0,                                 # max receive data
    0, 0, 0, 0, 0, 0, 0, 0,                     # reserved
    0, 0, 0, 0, 0x34, 0xe6, 0, 0,               # flags / ANO data
    0, 1, 0, 0, 0, 0, 0, 0, 0, 0,               # tail to offset 0x3a
])
pkt += cmd
struct.pack_into(">H", pkt, 0, len(pkt))       # TNS length includes header
struct.pack_into(">H", pkt, 24, len(cmd))      # connect-data length


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


with socket.create_connection((HOST, PORT), timeout=5) as s:
    s.sendall(pkt)
    header = recv_exact(s, 8)
    length, ptype = struct.unpack(">H", header[:2])[0], header[4]
    body = recv_exact(s, length - 8)

print("type", ptype, "length", length)
print(body.decode("latin-1", "replace"))
assert ptype == 2 and b"(ERR=0)" in body
```

To exercise the REFUSE path, replace `cmd` with
`b"(CONNECT_DATA=(SERVICE_NAME=NO_SUCH_DB))"`; the patched lengths adapt, and
the response should be type 4 with `(ERR=12514)` in the body. To exercise the
recognized-LOGIN path, use `(CONNECT_DATA=(SERVICE_NAME=ORCL))`; the response is
type 2 and the server then waits briefly for DATA before closing.

### Metrics and logs

```bash
curl -s http://127.0.0.1:9104/metrics | grep '^hp_tns'
docker logs --tail 20 hp-oracle
```

## Protocol fidelity: faithful vs. simulated

### Faithful to the wire protocol

- 8-byte TNS header: 16-bit big-endian length (including header), packet
  checksum, packet type, reserved byte, header checksum. All header fields are
  parsed; checksums are zero because checksumming is disabled in the simulated
  negotiation (as in the reference captures this was modeled on).
- CONNECT data length/offset at body offsets `0x10`/`0x12` (packet offsets
  `0x18`/`0x1a`) and descriptor extraction from ASCII. The classic 90-byte
  `tnsping` CONNECT (`(CONNECT_DATA=(COMMAND=version))` at offset `0x3a`) is
  parsed correctly.
- ACCEPT (type 2) layout: version, global service options, SDU, max TDU,
  value-of-one, accept-data length, accept-data offset `0x20`, connect flags
  `0x41 0x01`, 8 bytes before the data, then
  `(DESCRIPTION=(TMP=)(VSNNUM=169869568)(ERR=0))`. Accept data is located at
  packet offset 32, and the length field matches the description length. This
  is the layout documented by Wireshark and zgrab2 and seen in real 9.x/10.x
  listener captures.
- REFUSE (type 4) uses the same framing as the project's existing
  `hp/sim/db.py` simulator and carries a realistic ORA-12514 error stack with a
  non-zero VSNNUM.
- Response counters, source IPs, and byte counts reflect actual packets.

### Simulated / limited

- **No database.** There is no Oracle Net/TTC login, no authentication, no SQL,
  and no data. After a recognized LOGIN is ACCEPTed, the connection is observed
  briefly and then closed; clients will see EOF / TNS lost contact instead of a
  database session or ORA-01017.
- **Fixed listener identity.** VSNNUM is fixed (default 169869568, Oracle
  10.2.0.1.0), NS version is 10.2-era (`0x0139`, negotiated down for older
  clients), SDU is 8192, and TDU is 32767. There is no per-instance version,
  patch-level, or SDU/TDU negotiation beyond echoing a plausible value.
- **No checksum validation or generation.** The checksum and header-checksum
  fields are parsed and emitted as zero. Clients that insist on negotiated
  checksums are not supported.
- **No large-SDU accept fields.** The simulator deliberately stays below NS
  version 315, so the extended 32-bit SDU / flags fields used by newer captures
  are not emitted.
- **No TCPS/SSL (2484), IPC, REDIRECT (type 5), connection broker, failover, or
  service registration.** There is no `lsnrctl status/services` equivalent and
  no listener command channel; only CONNECT/version, REFUSE, and passive DATA
  observation are implemented.
- **Connect-data continuation is best effort.** A descriptor split across a
  following DATA packet is appended and re-parsed with a short wait, but full
  TNS fragmentation/reassembly is not implemented.
- **No rate limiting.** A slow client can hold a connection for up to
  `HP_TNS_CONNECT_TIMEOUT` seconds; protect the service with the honeypot
  network/firewall and container limits.
- **IPv4-oriented.** The default binds `0.0.0.0`; IPv6 can be selected with
  `HP_TNS_HOST=::` but is not exercised by the project.
- **Docker source-IP caveat.** `src` is the TCP peer inside the container. With
  published ports, external source addresses are normally preserved by Docker's
  NAT, but connections originating on the Docker host itself (for example
  `127.0.0.1` tests) may appear as the bridge gateway. Use the honeypot capture
  path or host networking if exact client IPs matter.

### tnsping compatibility note

The ACCEPT is built to the documented real-listener layout and contains
`ERR=0`, which is the condition `tnsping` checks. The repository's
`scripts/test-backends.sh` probe (which accepts type 2 or 4) is satisfied by
this response. A live Oracle client/`tnsping` was not available in the build
environment used to create this backend, so end-to-end tnsping output has not
been verified here; the wire layout was cross-checked against the protocol
references below and against the exact CONNECT bytes used by the project test.

## Protocol references

- Wireshark TNS dissector (`packet-tns.c`), field layout for CONNECT/ACCEPT:
  <https://github.com/wireshark/wireshark/blob/master/epan/dissectors/packet-tns.c>
- zgrab2 `modules/oracle` (TNS header, ACCEPT `DataOffset=0x20`, `Unknown18`,
  value-of-one): <https://pkg.go.dev/github.com/zmap/zgrab2/modules/oracle>
- The Sprawl, "Oracle TNS listener" research (tnsping ACCEPT with
  `(DESCRIPTION=(TMP=)(VSNNUM=...)(ERR=0))`):
  <https://web.archive.org/web/20170317133116/http://thesprawl.org/research/oracle-tns-listener/>
- Ian Redfern's Net8/TNS protocol paper (reposted by Pythian):
  <https://www.pythian.com/blog/repost-oracle-protocol>
