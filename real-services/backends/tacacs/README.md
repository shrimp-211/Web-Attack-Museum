# hp-tacacs -- real TACACS+ backend

Container image for a real TACACS+ server backing the `hp` honeypot. It builds
the [`kravietz/tac_plus`](https://github.com/kravietz/tac_plus) fork at the pinned
commit `b60fe36236d7b77d2d33ab8ca5cc8872745ce9aa` on Ubuntu 24.04 and runs it in
the foreground as an isolated, low-privilege service.

The image is intentionally tiny and stateless: no host mounts are required.
TACACS+ authentication results go to stdout so `docker logs` and hp-core's
`hp/real.py` collector can consume them; accounting records are written to a
container-local file under `/var/log/tac_plus`.

Files in this directory:

| File | Purpose |
| --- | --- |
| `Dockerfile` | Multi-stage build; pins the source commit; final image contains only `/opt/tac_plus`, the config and runtime libs. |
| `tac_plus.conf` | Shared key, four synthetic users, `exec` authorization, accounting path. Copied in as `root:root` mode `0600`. |
| `README.md` | This document. |

## Build

The build context is this directory (the repository-root `.dockerignore` does
not affect it):

```bash
cd /opt/honeypot/real-services/backends/tacacs
docker build -t hp-tacacs:1.0 .
```

The source tarball is downloaded at build time from
`https://codeload.github.com/kravietz/tac_plus/tar.gz/<commit>`, so the build
host needs HTTPS egress to GitHub. The commit SHA is an `ARG`; override it only
deliberately:

```bash
docker build --build-arg TAC_PLUS_COMMIT=<40-hex-commit> -t hp-tacacs:test .
```

The recipe mirrors the build already used on the server
(`build-essential flex bison libwrap0-dev libnsl-dev libcrypt-dev`;
`--prefix=/opt/tac_plus --sysconfdir=/etc/tac_plus`). The container build was
not executed in the authoring environment.

## Run

The project's monitoring stack expects the container to be named `hp-tacacs`
and to be reachable as `hp-tacacs:49` on the `hp-real` bridge network
(`real-services/prometheus.yml`). Create the network if it does not exist:

```bash
docker network inspect hp-real >/dev/null 2>&1 || \
  docker network create --driver bridge --subnet 172.31.250.0/24 \
    --opt com.docker.network.bridge.name=hp-real0 hp-real
```

Run the backend:

```bash
docker run -d --name hp-tacacs --restart unless-stopped \
  --network hp-real \
  --memory 96m --cpus 0.25 --pids-limit 64 \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges \
  --log-driver json-file --log-opt max-size=20m --log-opt max-file=3 \
  -p 49:49/tcp \
  hp-tacacs:1.0
```

The entrypoint starts a minimal BusyBox `syslogd` that forwards `/dev/log`
to stdout, because `tac_plus` sends authentication results (`login query ...
accepted/rejected`, `login failure`) to syslog rather than the `-l` file. This is
what feeds `PROBE`/`AUTH` events into hp-core's REAL collector.

### Capabilities: NET_BIND_SERVICE alone is not enough

`tac_plus` starts as root, binds TCP/49, then calls `setgid`/`setuid` to drop to
`tacacs` (`-U tacacs -Q tacacs`). With `--cap-drop ALL`, the root process needs:

- `NET_BIND_SERVICE` to bind port 49;
- `SETUID` and `SETGID` to drop to uid/gid 10001 (`tacacs`).

Without `SETUID`/`SETGID` the privilege drop fails and the daemon exits. The
container is therefore not rootless; it starts as root with a minimal
capability set and drops immediately after binding. `no-new-privileges` stays
effective because no setuid/file-capability binary is involved.

### Port 49 routing and publishing

The container listens on TCP/49 (`EXPOSE 49/tcp`). Port 49 is one of the
project's `dedicated_app_ports`, so `scripts/hp-net.sh` explicitly excludes it
from the nftables REDIRECT to the hp-core dispatcher (10101). This is what lets
a real TACACS+ backend serve external clients on the standard port.

- Publish `-p 49:49/tcp` for a listener reachable from outside the Docker
  network and for hp-core's `hp_backend_up{service="tacacs"}` probe, which
  checks `127.0.0.1:49` from the host-network core container.
- Omit `-p 49:49/tcp` only for a monitoring-only deployment; Prometheus/blackbox
  still reaches `hp-tacacs:49` over `hp-real`, but host port 49 remains closed
  and hp-core's backend probe reports down.
- If host TCP/49 is already occupied by another process, free it rather than
  remapping to an arbitrary host port: any host port not in `reserved_ports` or
  `dedicated_app_ports` is redirected by nftables to the hp-core dispatcher.
  Add a deliberate exception to the settings/hp-net.sh lists if remapping is
  unavoidable.

Do not attach this container to `--network host`; it is designed for the
isolated `hp-real` bridge.

## Synthetic credentials

These are honeypot bait placeholders committed to this repository. Replace every
`CHANGE_ME_*` value with your own random value before building an image (and
keep the client/test scripts in sync via `TACACS_KEY` / `TACACS_PASSWORD`):

| User | Password placeholder |
| --- | --- |
| `admin` | `CHANGE_ME_TACACS_ADMIN_PASSWORD` |
| `netops` | `CHANGE_ME_TACACS_NETOPS_PASSWORD` |
| `svc_backup` | `CHANGE_ME_TACACS_BACKUP_PASSWORD` |
| `readonly` | `CHANGE_ME_TACACS_READONLY_PASSWORD` |

Shared key placeholder: `CHANGE_ME_TACACS_SHARED_KEY`.

Each user has `service = exec { default attribute = permit }` for authorization.
The key and passwords are baked into the image. Anyone with access to the image
or the config can read them, and any TACACS+ client that knows the shared key
can authenticate. Rotate by editing `tac_plus.conf` and rebuilding.

## Logs and hp-core integration

```bash
docker logs -f hp-tacacs
```

Expected lines include:

```text
connect from 203.0.113.10
login query for 'admin' port tty0 from 203.0.113.10 accepted
login query for 'admin' port tty0 from 203.0.113.10 rejected
```

`hp/real.py` matches `connect from <ip>` and
`login query for '<user>' port <port> from <ip> accepted|rejected` to emit
`CONNECT` and `REAL/AUTH` events. Keep `-d 1` and `-l /dev/stdout` in the
container command: removing `-l /dev/stdout` sends logs to syslog instead, and
hp-core will see no TACACS+ events.

Accounting packets, when sent by a client, are appended to
`/var/log/tac_plus/accounting.log` (mode `0600`, owner `tacacs`). That file is
inside the container's writable layer: it does not require a host mount, grows
until the container is removed, and is lost on removal. Authentication logging
on stdout is the primary signal for the honeypot; the accounting file is
supplementary. If you run with `--read-only`, mount a size-bounded tmpfs at
`/var/log/tac_plus` (data becomes ephemeral and the file is created at runtime
under the daemon's umask).

## Healthcheck

The image ships a `HEALTHCHECK` that greps `/proc/net/tcp` for an IPv4 listener
on `0.0.0.0:49` (`0031` hex, state `0A`). It does not open a TCP connection, so
it creates no fake `connect from` lines or hp-core events. Check it with:

```bash
docker inspect --format '{{.State.Health.Status}}' hp-tacacs   # healthy
```

The check assumes the default port 49 and IPv4 bind. If you override the
command with a different port or address, disable the healthcheck.

## Test with a TACACS+ client

Run the client on the Docker host (or another trusted machine that can reach the
published port). One working option is the Python `tacacs_plus` package:

```bash
python3 -m pip install --user tacacs_plus

python3 - <<'PY'
from tacacs_plus.client import TACACSClient

client = TACACSClient(
    "127.0.0.1", 49,
    "CHANGE_ME_TACACS_SHARED_KEY",
    timeout=10,
)

print("good password valid:", client.authenticate("admin", "CHANGE_ME_TACACS_ADMIN_PASSWORD").valid)
print("bad password valid: ", client.authenticate("admin", "wrong-password").valid)
PY
```

Expected output is `good password valid: True` and `bad password valid: False`.
If the port is not published, replace `127.0.0.1` with the container address
from `docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' hp-tacacs`.
The Python library's API can change between releases; consult its documentation
if the calls above do not match your installed version.

After the test, confirm the matching `login query ... accepted` / `rejected`
lines with `docker logs hp-tacacs`, and confirm hp-core ingests them as
`origin=REAL`, `event_type=AUTH` events. A wrong shared key produces no
authentication result (the server logs an invalid packet / decrypt failure).

## Security caveats

- **Historical vulnerabilities.** The Cisco/Shrubbery `tac_plus` lineage has a
  long history of memory-safety and protocol-parsing defects. This image pins a
  specific fork commit, not a supported distribution package; rebuild when
  upstream fixes land. Treat the listening port as hostile-facing code.
- **Isolation.** Run only on the dedicated `hp-real` bridge with
  `--cap-drop ALL`, `--security-opt no-new-privileges`, memory/CPU/PID limits,
  and the project's nftables egress block (`hp_real` drops forwarded traffic
  from `hp-real0` out of `eth0`). The daemon needs no outbound connectivity.
  Do not add host mounts; none are required.
- **No TLS.** This build does not enable TLS. TACACS+ obfuscates packet bodies
  with the shared secret (MD5-based) but is not a substitute for modern
  transport encryption. Never send real credentials or reuse the key/passwords.
- **Known secrets.** The committed key and passwords are placeholders only. Replace
  them before deployment; the image and config must not leave the honeypot boundary and
  must not be used as a management TACACS+ server.
- **Root start.** The process starts as root to bind a privileged port and then
  drops to `tacacs`. Keep the capability set minimal (`NET_BIND_SERVICE`,
  `SETUID`, `SETGID`), and do not add `SYS_ADMIN`, `NET_ADMIN`, or mount the
  Docker socket.
- **Accounting growth.** `/var/log/tac_plus/accounting.log` lives in the
  container writable layer and is not rotated by the image. Recreate the
  container periodically or use a bounded tmpfs; do not use a host bind mount
  just to persist it unless you accept the added host exposure.
