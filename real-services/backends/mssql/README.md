# hp-mssql 鈥?real TDS / SQL Server-compatible honeypot backend

Real, interactive **TDS** endpoint backed by **Babelfish for PostgreSQL 16.2**
(image `zekiguven/babelfish:v4.1-pg16.2`). This is *not* Microsoft SQL Server:
Babelfish implements a large T-SQL subset and the TDS wire protocol on top of
PostgreSQL, so scanners and SQL clients get real parser, authentication, error
and query behaviour instead of a protocol simulation.

```
attacker / scanner
        |
        | TDS 1433/tcp (host, published by Docker)
        v
+-------------------- hp-real docker network (172.31.250.0/24) --------------------+
|  hp-mssql container (postgres UID/GID 1000)                                     |
|                                                                                 |
|    TDS listener :1433  <-- Babelfish TDS extension inside PostgreSQL            |
|    PostgreSQL 16.2     (port 5432 internal only, never published)               |
|    /data               <-- volume hp-mssql-data (owned 1000:1000)               |
|    virtual T-SQL DB master; user DB corpdb; physical DB babelfish_db           |
+---------------------------------------------------------------------------------+
```

## Ports and endpoints

| Host | Container | Protocol | Notes |
|---|---|---|---|
| `1433/tcp` (all interfaces) | `1433/tcp` | TDS | The only published port. External scanners hit this directly. |
| not published | `5432/tcp` | PostgreSQL | Native PG stays internal to the container/network. |

Use the virtual database **`master`** for initial/admin connections (and for
`CREATE DATABASE` / `CREATE LOGIN`); once `corpdb` exists, TDS clients may also
set it as the initial database or reach it with `USE corpdb` / `-D corpdb`.
The physical database `babelfish_db` (passed to the image as `-d`) is not a
T-SQL database and must not be used as the client database name.

Container networking is `hp-real`. The honeypot's `hp_real` nftables table
blocks container egress to `eth0` while allowing established/related replies,
so the backend answers inbound TDS but cannot call out.

### Port 1433 and the honeypot REDIRECT

`hp2` redirects every non-excluded TCP port to the honeypot. For a real backend
on 1433, the port must be excluded in `hp_tcp`. `scripts/hp-net.sh` honours
`dedicated_app_ports` (and `reserved_ports`) from `config/settings.json`; the
default includes **`dedicated_app_ports: [49, 1433, 1521]`**. After changing
settings, re-apply the rules:

```bash
bash /opt/honeypot/scripts/hp-net.sh start
```

`setup.sh` checks the live `ip hp_tcp` table and prints a warning if 1433 does
not appear to be excluded. Once 1433 is excluded, external traffic to 1433
reaches this real backend instead of `hp-core`'s simulated MSSQL handler
(which remains available on other/unmapped ports and inside the simulator).

## Resource footprint

| Item | Value (estimate) |
|---|---|
| Image | `zekiguven/babelfish:v4.1-pg16.2` 鈥?multi-GB on disk (PostgreSQL 16.2 + Babelfish) |
| Idle memory | roughly 300鈥?50 MiB RSS; container limited to **512 MiB** |
| CPU / PID limits | `1.0` CPU, `256` PIDs |
| First start | 20鈥?0 s to initialize `/data/postgres`; `setup.sh` waits up to 180 s |
| Logs | Docker json-file, 50 MiB 脳 3 files |

The reference host has only 1.6 GB RAM and already runs `hp-core` plus the
Gitea/Grafana/Prometheus stack, so adding this backend is tight. Check
`docker stats hp-mssql` and lower other limits or `MSSQL` memory as needed.
The 512 MiB limit is intentionally conservative for a honeypot.

## Deployment

### Automated (recommended)

Prerequisites on the host:

```bash
apt-get install -y freetds-bin        # provides tsql
```

Run as root (Docker access, volume ownership):

```bash
sudo bash /opt/honeypot/real-services/backends/mssql/setup.sh
```

`setup.sh` is idempotent and performs:

1. verifies root, Docker daemon and `tsql`;
2. creates the `hp-real` bridge network if missing;
3. creates `hp-mssql-data`, `chown 1000:1000`, `chmod 700`;
4. creates `hp-mssql` from the image (or starts an existing container) with
   resource limits, `cap-drop ALL` + minimal caps, `no-new-privileges`, log
   rotation, `-v hp-mssql-data:/data`, `-p 1433:1433` and the image arguments
   `-u hpsql -p '...' -d babelfish_db`;
5. polls TCP/1433 and a real `tsql` login to `master` until ready;
6. applies PostgreSQL logging via `psql` (one `ALTER SYSTEM` per `-c`) and
   restarts the container so the settings take effect;
7. creates `corpdb` as a standalone batch if missing, then feeds `seed.sql`
   through `tsql` stdin (the bcrypt `$` hashes are never shell-interpolated);
8. verifies the seed counts and checks that `dbadmin` can read `corpdb`;
9. warns if nftables still redirects 1433 into the honeypot.

Re-running the script re-applies logging (same values), restarts the container
(brief TDS downtime) and re-runs the guarded SQL. Data is preserved.

Environment overrides: `MSSQL_CONTAINER`, `MSSQL_IMAGE`, `MSSQL_VOLUME`,
`MSSQL_NETWORK`, `MSSQL_HOST`, `MSSQL_PORT`, `MSSQL_SA_USER`,
`MSSQL_SA_PASSWORD`, `MSSQL_INIT_DB`, `MSSQL_WAIT_SECONDS`, `MSSQL_PSQL_BIN`,
`MSSQL_SEED_FILE`, `MSSQL_PULL` (`0` disables pulling).

> `corpdb`, `dbadmin` and the dbadmin password are fixed in `seed.sql`. If you
> change the SA password via `MSSQL_SA_PASSWORD`, an already-initialized volume
> keeps the old password; a fresh volume is initialized with the new one.

### Manual container command (reference)

```bash
docker network create --driver bridge --subnet 172.31.250.0/24 \
  --opt com.docker.network.bridge.name=hp-real0 hp-real   # if absent
docker volume create hp-mssql-data
chown -R 1000:1000 "$(docker volume inspect -f '{{.Mountpoint}}' hp-mssql-data)"
chmod 700 "$(docker volume inspect -f '{{.Mountpoint}}' hp-mssql-data)"

docker run -d --name hp-mssql --restart unless-stopped \
  --hostname corp-sql01 --network hp-real \
  --memory 512m --cpus 1.0 --pids-limit 256 \
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
  --cap-add DAC_OVERRIDE --cap-add FOWNER \
  --security-opt no-new-privileges \
  --log-driver json-file --log-opt max-size=50m --log-opt max-file=3 \
  -v hp-mssql-data:/data -p 1433:1433 \
  zekiguven/babelfish:v4.1-pg16.2 \
  -u hpsql -p 'CHANGE_ME_MSSQL_SA_PASSWORD' -d babelfish_db
```

Then still run `setup.sh` to apply logging and seed `corpdb`.

## Synthetic credentials and data

All accounts and secrets below are **fictional honeypot lure data**. They do
not grant access to any real system. Do not reuse these passwords anywhere.

| Purpose | Login | Password | Notes |
|---|---|---|---|
| Setup / T-SQL admin | `hpsql` | `CHANGE_ME_MSSQL_SA_PASSWORD` | Created by the image at first initialization; used by `setup.sh`. |
| Lure DB administrator | `dbadmin` | `CHANGE_ME_MSSQL_ADMIN_PASSWORD` | Created by `seed.sql`; made owner of `corpdb` (equivalent to full DB access). |
| Database | - | - | `corpdb` (T-SQL); connect to `master` first. |

Seed objects in `corpdb`:

| Table | Rows | Contents |
|---|---|---|
| `dbo.users` | 5 | Synthetic staff/service accounts, bcrypt-style and SHA-256-style hash strings. |
| `dbo.customers` | 6 | Fictional CRM accounts with internal notes. |
| `dbo.secrets` | 6 | Clearly fake lure values marked `FAKE`/`HPLAB`/`Synthetic` (AWS-style keys, Stripe-style key, SMTP, VPN PSK, JWT secret). |
| `dbo.notes` | 4 | Fictional internal memos (access reviews, backup test, VPN window, vendor onboarding). |

`seed.sql` is fully idempotent: database/login/user/table creation is guarded,
and every row is inserted with `WHERE NOT EXISTS`. `go` is lowercase because it
is a FreeTDS `tsql` batch separator, not server SQL (uppercase `GO` makes
`tsql` print its version banner). Feed the file on stdin:

```bash
tsql -H 127.0.0.1 -p 1433 -U hpsql -P 'CHANGE_ME_MSSQL_SA_PASSWORD' -D master \
  < /opt/honeypot/real-services/backends/mssql/seed.sql
```

### Verification

```bash
tsql -H 127.0.0.1 -p 1433 -U hpsql -P 'CHANGE_ME_MSSQL_SA_PASSWORD' -D master
```

At the `1>` prompt:

```sql
SELECT name FROM sys.databases;
go
USE corpdb;
go
SELECT COUNT(*) FROM dbo.users;
go
```

As the lure administrator:

```bash
tsql -H 127.0.0.1 -p 1433 -U dbadmin -P 'CHANGE_ME_MSSQL_ADMIN_PASSWORD' -D corpdb
```

Both logins should return real T-SQL result sets from `corpdb`.

## Logging

`setup.sh` enables PostgreSQL audit logging and restarts the container:

```bash
docker exec -u postgres hp-mssql /opt/babelfish/4.1.0/bin/psql -d postgres \
  -c "ALTER SYSTEM SET log_connections = 'on';"
docker exec -u postgres hp-mssql /opt/babelfish/4.1.0/bin/psql -d postgres \
  -c "ALTER SYSTEM SET log_disconnections = 'on';"
docker exec -u postgres hp-mssql /opt/babelfish/4.1.0/bin/psql -d postgres \
  -c "ALTER SYSTEM SET log_statement = 'all';"
docker exec -u postgres hp-mssql /opt/babelfish/4.1.0/bin/psql -d postgres \
  -c "ALTER SYSTEM SET log_line_prefix = '%m [%p] %h %u@%d ';"
docker restart hp-mssql
```

Use **one `ALTER SYSTEM` per `-c`**: multiple statements in a single `psql -c`
run inside a transaction block and fail (`cannot run inside a transaction block`).
View logs with:

```bash
docker logs -f hp-mssql
```

`log_statement = 'all'` is verbose and attacker scans will generate volume;
Docker rotation (50 MiB 脳 3) bounds disk use. Note that `hp/real.py` only tails
`hp-gitea` and `hp-grafana`, so these container logs are **not** yet ingested
into the hp-core REAL event chain automatically. Add `hp-mssql` to
`CONTAINERS` in `hp/real.py` if event ingestion is required.

## Security model

- **Synthetic only.** No real credentials, keys or customer data; lure values
  include obvious `FAKE`/`HPLAB`/`Synthetic` markers. Passwords above are
  disposable.
- **Network isolation.** Container joins `hp-real`; the nftables `hp_real`
  forward chain drops new egress from `hp-real0` to `eth0`. Only 1433 is
  published; PostgreSQL 5432 is not exposed. No host bind mounts.
- **Least privilege.** `cap-drop ALL` plus `CHOWN`, `SETUID`, `SETGID`,
  `DAC_OVERRIDE`, `FOWNER` (needed by the PostgreSQL entrypoint),
  `no-new-privileges`, non-root postgres UID 1000, 512 MiB / 0.8 CPU / 256 PID
  limits, and a `0700` data volume owned by 1000:1000.
- **Exposed by design.** Port 1433 is a real, internet-reachable service.
  Treat the container as an attack surface: keep the image patched, do not
  reuse passwords, do not place real data in `corpdb`, and monitor
  `docker logs` / host resources.
- The image receives the SA password as a process argument (its documented
  interface); a root user on the host can see it via Docker tooling. It is
  synthetic and volume-scoped.

## Limitations

- **Babelfish is not Microsoft SQL Server.** It implements a broad T-SQL
  subset and TDS, but not SQL Server internals: no SQL Agent, replication,
  linked servers, CLR, SSIS/SSAS/SSRS, and some DMVs/system procedures,
  collations and cross-database behaviours differ. Complex vendor SQL may fail.
- **Database model.** `master` and `tempdb` are virtual Babelfish databases;
  `babelfish_db` is the physical PostgreSQL database. Start TDS sessions on
  `master` for administrative work, then `USE corpdb` (or connect with
  `-D corpdb`). Databases created directly on the native PostgreSQL port are
  not visible as T-SQL databases.
- **Role/ownership model (Babelfish 4.1).** `ALTER ROLE db_owner ADD MEMBER`
  requires Babelfish 4.5+/5.1+. `seed.sql` instead runs
  `ALTER AUTHORIZATION ON DATABASE::corpdb TO dbadmin` (supported since 3.4)
  plus explicit table grants. If `setup.sh` warns that dbadmin cannot read,
  see Troubleshooting.
- **TLS.** No TDS TLS is configured in this deployment. Clients that require
  encryption (`Encrypt=Strict`/`Mandatory`) may fail; use FreeTDS `tsql` as
  shown, or a client configured to trust/disable encryption for this synthetic
  service.
- **No automatic event ingestion.** See the logging note above; logs are
  Docker-local unless wired into `hp/real.py`.
- **Single instance, no backup.** `hp-mssql-data` is the only state. Reset by
  removing container + volume. The SA password is fixed at first
  initialization of the volume.
- On the 1.6 GB reference host, memory is the main constraint; this backend is
  best enabled when capacity allows.

## Troubleshooting

**Container not ready / exits**

```bash
docker ps -a --filter name=hp-mssql
docker logs --tail 100 hp-mssql
docker volume inspect hp-mssql-data
```

Check the volume path is owned by `1000:1000` and mode `0700`, then re-run
`setup.sh`. First initialization takes 20鈥?0 s; the script waits up to
`MSSQL_WAIT_SECONDS` (default 180).

**Login fails with the default password**

If the volume was initialized with a different `MSSQL_SA_PASSWORD`, the old
password remains. Either use the original password or recreate the volume
(destructive):

```bash
docker rm -f hp-mssql
docker volume rm hp-mssql-data
bash /opt/honeypot/real-services/backends/mssql/setup.sh
```

**External clients reach the honeypot, not MSSQL**

Confirm 1433 is excluded from the honeypot redirect (see *Port 1433 and the
honeypot REDIRECT* above):

```bash
nft list table ip hp_tcp | grep -w 1433
bash /opt/honeypot/scripts/hp-net.sh start
```

**`dbadmin` cannot access `corpdb`**

First retry the T-SQL ownership change as `hpsql` against `master`:

```bash
printf "ALTER AUTHORIZATION ON DATABASE::corpdb TO dbadmin;\ngo\n" | \
  tsql -H 127.0.0.1 -p 1433 -U hpsql -P 'CHANGE_ME_MSSQL_SA_PASSWORD' -D master
```

Then re-run `setup.sh` and test again. If the user mapping itself is missing,
recreate it as `hpsql` against `corpdb`:

```bash
printf "USE corpdb;\ngo\nCREATE USER dbadmin FOR LOGIN dbadmin;\ngo\n" | \
  tsql -H 127.0.0.1 -p 1433 -U hpsql -P 'CHANGE_ME_MSSQL_SA_PASSWORD' -D master
```

Do not rename the physical PostgreSQL database directly: Babelfish manages
the T-SQL database catalog, and depending on the Babelfish mode the physical
objects may not be named `corpdb`.

**`tsql` missing**

```bash
apt-get install -y freetds-bin
```

## Files

| File | Purpose |
|---|---|
| `setup.sh` | Idempotent deploy + logging + seed + verification (run on host as root). |
| `seed.sql` | Idempotent `corpdb` schema, synthetic lure data, access grants, verification SELECTs. |
| `README.md` | This document. |

