#!/usr/bin/env bash
# ============================================================================
# hp-mssql deployment + initialization
# ----------------------------------------------------------------------------
# Runs a real TDS (SQL Server wire protocol) endpoint backed by Babelfish for
# PostgreSQL 16.2. Idempotent: safe to re-run.
#
# Host prerequisites: root, docker, freetds-bin (tsql), curl not required.
# Container facts: data volume mounted at /data, owned by UID/GID 1000;
# first start initializes PostgreSQL (20-30 s). TDS clients must connect to
# the virtual database "master".
# ============================================================================
set -euo pipefail

CONTAINER="${MSSQL_CONTAINER:-hp-mssql}"
IMAGE="${MSSQL_IMAGE:-zekiguven/babelfish:v4.1-pg16.2}"
VOLUME="${MSSQL_VOLUME:-hp-mssql-data}"
NETWORK="${MSSQL_NETWORK:-hp-real}"
HOST="${MSSQL_HOST:-127.0.0.1}"
PORT="${MSSQL_PORT:-1433}"
SA_USER="${MSSQL_SA_USER:-hpsql}"
SA_PASSWORD="${MSSQL_SA_PASSWORD:?set MSSQL_SA_PASSWORD}"
INIT_DB="${MSSQL_INIT_DB:-babelfish_db}"
WAIT_SECONDS="${MSSQL_WAIT_SECONDS:-180}"
PULL_IMAGE="${MSSQL_PULL:-1}"
PSQL_BIN="${MSSQL_PSQL_BIN:-/opt/babelfish/4.1.0/bin/psql}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SEED_FILE="${MSSQL_SEED_FILE:-${SCRIPT_DIR}/seed.sql}"

# Fixed by seed.sql; do not override independently of that file.
DB_NAME="corpdb"
ADMIN_LOGIN="dbadmin"
ADMIN_PASSWORD="${MSSQL_ADMIN_PASSWORD:?set MSSQL_ADMIN_PASSWORD}"

SEED_LOG="$(mktemp -t hp-mssql-seed.XXXXXX)"
SEED_RENDERED="$(mktemp -t hp-mssql-seed-rendered.XXXXXX)"
cleanup() { rm -f "$SEED_LOG" "$SEED_RENDERED"; }
trap cleanup EXIT

log() { printf '[hp-mssql] %s\n' "$*"; }
die() { printf '[hp-mssql] ERROR: %s\n' "$*" >&2; exit 1; }

# ----------------------------------------------------------------------------
# Preconditions
# ----------------------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "must run as root"
command -v docker >/dev/null 2>&1 || die "docker not installed"
docker info >/dev/null 2>&1 || die "docker daemon not reachable"
command -v tsql >/dev/null 2>&1 || die "tsql not found; install freetds-bin (apt-get install -y freetds-bin)"
command -v timeout >/dev/null 2>&1 || die "coreutils timeout not found"
[ -r "$SEED_FILE" ] || die "seed.sql not found or unreadable: $SEED_FILE"
[ -n "$CONTAINER" ] || die "empty container name"
[ -n "$HOST" ] || die "empty MSSQL_HOST"
[[ "$HOST" =~ ^[A-Za-z0-9_.:-]+$ ]] || die "invalid MSSQL_HOST: ${HOST}"
[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] ||
  die "invalid MSSQL_PORT: ${PORT}"
[[ "$WAIT_SECONDS" =~ ^[0-9]+$ ]] || die "invalid MSSQL_WAIT_SECONDS: ${WAIT_SECONDS}"

# ----------------------------------------------------------------------------
# Docker network + data volume (must be UID/GID 1000)
# ----------------------------------------------------------------------------
if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
  log "creating docker network ${NETWORK}"
  if [ "$NETWORK" = "hp-real" ]; then
    docker network create --driver bridge --subnet 172.31.250.0/24 \
      --opt com.docker.network.bridge.name=hp-real0 "$NETWORK" >/dev/null ||
      die "failed to create network ${NETWORK}"
  else
    docker network create "$NETWORK" >/dev/null ||
      die "failed to create network ${NETWORK}"
  fi
fi

if ! docker volume inspect "$VOLUME" >/dev/null 2>&1; then
  log "creating data volume ${VOLUME}"
  docker volume create "$VOLUME" >/dev/null || die "failed to create volume ${VOLUME}"
fi
VOLUME_PATH="$(docker volume inspect -f '{{.Mountpoint}}' "$VOLUME")"
[ -n "$VOLUME_PATH" ] || die "could not resolve mountpoint of volume ${VOLUME}"
log "preparing ${VOLUME} (${VOLUME_PATH}) for postgres UID/GID 1000"
chown -R 1000:1000 "$VOLUME_PATH"
chmod 700 "$VOLUME_PATH"

# ----------------------------------------------------------------------------
# Container
# ----------------------------------------------------------------------------
if docker container inspect "$CONTAINER" >/dev/null 2>&1; then
  log "container ${CONTAINER} already exists; ensuring it is running"
  # docker start is a no-op when the container is already running; ignore a
  # nonzero here and let the readiness probe below surface the real error.
  docker start "$CONTAINER" >/dev/null 2>&1 || true
  if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || echo false)" != "true" ]; then
    log "WARNING: container did not stay running; recent logs:"
    docker logs --tail 40 "$CONTAINER" >&2 || true
  fi
else
  # Fail early if the host port is held by something else.
  if command -v ss >/dev/null 2>&1; then
    LISTENERS="$(ss -ltnH 2>/dev/null | awk '{print $4}' || true)"
    if grep -qE "[:.]${PORT}$" <<<"$LISTENERS"; then
      die "host port ${PORT} is already in use; stop the other listener or set MSSQL_PORT"
    fi
  fi

  if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    if [ "$PULL_IMAGE" = "1" ]; then
      log "pulling ${IMAGE} (first run can take several minutes)"
      docker pull "$IMAGE" >/dev/null || die "failed to pull image ${IMAGE}"
    else
      die "image ${IMAGE} is not present and MSSQL_PULL=0"
    fi
  fi

  log "creating container ${CONTAINER}"
  docker run -d --name "$CONTAINER" --restart unless-stopped \
    --hostname corp-sql01 \
    --network "$NETWORK" \
    --memory 512m --memory-swap 512m --cpus 0.8 --pids-limit 256 \
    --cap-drop ALL \
    --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
    --cap-add DAC_OVERRIDE --cap-add FOWNER \
    --security-opt no-new-privileges \
    --log-driver json-file --log-opt max-size=50m --log-opt max-file=3 \
    -v "${VOLUME}:/data" \
    -p "${PORT}:1433" \
    "$IMAGE" -u "$SA_USER" -p "$SA_PASSWORD" -d "$INIT_DB" >/dev/null ||
    die "failed to create container ${CONTAINER}"
fi

# ----------------------------------------------------------------------------
# Data volume must back /data; else a recreated container would lose state.
# ----------------------------------------------------------------------------
DATA_MOUNT="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Type}}:{{.Name}}{{end}}{{end}}' "$CONTAINER" 2>/dev/null || true)"
case "$DATA_MOUNT" in
  "volume:${VOLUME}") : ;;
  *)
    die "container ${CONTAINER} does not mount volume ${VOLUME} at /data (found: ${DATA_MOUNT:-none}); recreate it with: docker rm -f ${CONTAINER} && bash $0"
    ;;
esac

CURRENT_IMAGE="$(docker inspect -f '{{.Config.Image}}' "$CONTAINER" 2>/dev/null || true)"
if [ -n "$CURRENT_IMAGE" ] && [ "$CURRENT_IMAGE" != "$IMAGE" ]; then
  log "WARNING: existing container uses image ${CURRENT_IMAGE}, expected ${IMAGE}; recreate to apply the new image"
fi

# ----------------------------------------------------------------------------
# Published port must be host:${PORT} -> container:1433
# ----------------------------------------------------------------------------
MAPPING="$(docker port "$CONTAINER" 1433/tcp 2>/dev/null || true)"
[ -n "$MAPPING" ] ||
  die "container ${CONTAINER} does not publish 1433/tcp; recreate it with: docker rm -f ${CONTAINER} && bash $0"
if ! grep -qE "[:.]${PORT}$" <<<"$MAPPING"; then
  die "container publishes 1433/tcp as '${MAPPING}', expected host port ${PORT}; recreate it with: docker rm -f ${CONTAINER} && bash $0"
fi
if ! grep -qE "(0\.0\.0\.0|\[::\]):${PORT}$" <<<"$MAPPING"; then
  log "WARNING: 1433/tcp is not published on all interfaces (${MAPPING}); external scanners may not reach it"
fi
log "published tcp/${PORT} -> ${CONTAINER}:1433"

# ----------------------------------------------------------------------------
# Readiness helpers
# ----------------------------------------------------------------------------
port_open() {
  timeout 3 bash -c "exec 3<>/dev/tcp/${HOST}/${PORT}" >/dev/null 2>&1
}

tsql_cmd() {
  local db="$1"
  timeout 15 tsql -H "$HOST" -p "$PORT" -U "$SA_USER" -P "$SA_PASSWORD" -D "$db"
}

wait_for_tds() {
  local start=$SECONDS
  local deadline=$((start + WAIT_SECONDS))
  local out=""
  while [ "$SECONDS" -lt "$deadline" ]; do
    if port_open; then
      out="$(printf "SELECT 'HP_TDS_READY' AS hp_ready;\ngo\n" | tsql_cmd master 2>&1 || true)"
      if grep -q 'HP_TDS_READY' <<<"$out"; then
        log "TDS endpoint ready after $((SECONDS - start))s wait"
        return 0
      fi
    fi
    sleep 2
  done
  return 1
}

if ! wait_for_tds; then
  log "last container log lines:"
  docker logs --tail 40 "$CONTAINER" >&2 || true
  die "TDS endpoint did not become ready within ${WAIT_SECONDS}s (first start initializes /data/postgres)"
fi

# ----------------------------------------------------------------------------
# PostgreSQL audit logging (one ALTER SYSTEM per -c; multi-statement -c fails)
# ----------------------------------------------------------------------------
if ! docker exec -u postgres "$CONTAINER" "$PSQL_BIN" --version >/dev/null 2>&1; then
  die "psql not found at ${PSQL_BIN} in ${CONTAINER}; override with MSSQL_PSQL_BIN"
fi

apply_setting() {
  local name="$1" value="$2"
  if ! docker exec -u postgres "$CONTAINER" "$PSQL_BIN" -X -q \
       -v ON_ERROR_STOP=1 -d postgres \
       -c "ALTER SYSTEM SET ${name} = ${value};" >/dev/null; then
    die "failed to apply ALTER SYSTEM SET ${name}; inspect: docker logs --tail 50 ${CONTAINER}"
  fi
}

log "enabling connection and statement logging"
apply_setting log_connections "'on'"
apply_setting log_disconnections "'on'"
apply_setting log_statement "'all'"
apply_setting log_line_prefix "'%m [%p] %h %u@%d '"

log "restarting ${CONTAINER} to apply PostgreSQL settings"
docker restart "$CONTAINER" >/dev/null ||
  die "failed to restart container ${CONTAINER}"
if ! wait_for_tds; then
  log "last container log lines:"
  docker logs --tail 60 "$CONTAINER" >&2 || true
  die "TDS endpoint did not return after restart"
fi

# ----------------------------------------------------------------------------
# Database + seed
# ----------------------------------------------------------------------------
database_present() {
  local out=""
  out="$(printf "USE %s;\ngo\nSELECT CASE WHEN DB_NAME() = '%s' THEN 'HP_DB_PRESENT' ELSE 'HP_DB_MISSING' END AS db_state;\ngo\n" \
    "$DB_NAME" "$DB_NAME" | tsql_cmd master 2>&1 || true)"
  grep -q 'HP_DB_PRESENT' <<<"$out"
}

ensure_database() {
  if database_present; then
    log "database ${DB_NAME} already present"
    return 0
  fi
  log "creating database ${DB_NAME} as a standalone batch"
  local out=""
  out="$(printf "CREATE DATABASE %s;\ngo\n" "$DB_NAME" | tsql_cmd master 2>&1 || true)"
  if ! database_present; then
    # Tolerate a race / stale existence probe: Msg 1801 = database exists.
    if grep -qiE 'already exists|Msg 1801' <<<"$out"; then
      log "database ${DB_NAME} already exists (server reported it)"
      return 0
    fi
    printf '%s\n' "$out" >&2
    die "could not create database ${DB_NAME}"
  fi
  log "database ${DB_NAME} created"
}

run_seed() {
  log "applying ${SEED_FILE} (idempotent)"
  # The seed template keeps only a placeholder so no password is committed.
  MSSQL_ADMIN_PASSWORD="$ADMIN_PASSWORD" python3 - "$SEED_FILE" "$SEED_RENDERED" <<'PY'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8").read()
text = text.replace("__MSSQL_ADMIN_PASSWORD__",
                    os.environ["MSSQL_ADMIN_PASSWORD"].replace("'", "''"))
open(dst, "w", encoding="utf-8").write(text)
PY
  # tsql may return nonzero on individual SQL batch errors while later batches
  # still succeed. Do not abort here: verify_seed() is the source of truth and
  # prints the captured log on failure.
  if ! timeout 180 tsql -H "$HOST" -p "$PORT" -U "$SA_USER" -P "$SA_PASSWORD" \
       -D master < "$SEED_RENDERED" >"$SEED_LOG" 2>&1; then
    log "tsql returned nonzero while applying seed.sql; verifying state next"
  fi
}

verify_seed() {
  local out=""
  out="$(printf "SELECT CASE WHEN (SELECT COUNT(*) FROM dbo.users) >= 5 AND (SELECT COUNT(*) FROM dbo.customers) >= 6 AND (SELECT COUNT(*) FROM dbo.secrets) >= 6 AND (SELECT COUNT(*) FROM dbo.notes) >= 4 THEN 'HP_SEED_OK' ELSE 'HP_SEED_INCOMPLETE' END AS seed_state;\ngo\n" \
    | tsql_cmd "$DB_NAME" 2>&1 || true)"
  if ! grep -q 'HP_SEED_OK' <<<"$out"; then
    printf '%s\n' "$out" >&2
    log "seed.sql output tail:"
    tail -n 100 "$SEED_LOG" >&2 || true
    die "seed verification failed (expected dbo.users, dbo.customers, dbo.secrets, dbo.notes)"
  fi
  log "seed verified: dbo.users, dbo.customers, dbo.secrets, dbo.notes"
}

check_admin_access() {
  local out=""
  out="$(printf "SELECT CASE WHEN COUNT(*) >= 5 THEN 'HP_DBADMIN_OK' ELSE 'HP_DBADMIN_NO_ROWS' END AS admin_state FROM dbo.users;\ngo\n" \
    | timeout 15 tsql -H "$HOST" -p "$PORT" -U "$ADMIN_LOGIN" -P "$ADMIN_PASSWORD" \
      -D "$DB_NAME" 2>&1 || true)"
  if grep -q 'HP_DBADMIN_OK' <<<"$out"; then
    log "verified ${ADMIN_LOGIN} can read ${DB_NAME}.dbo.users"
    return 0
  fi
  log "WARNING: ${ADMIN_LOGIN} could not read ${DB_NAME}.dbo.users"
  log "         Babelfish 4.1 lacks ALTER ROLE db_owner ADD MEMBER (4.5+/5.1+)."
  log "         seed.sql uses ALTER AUTHORIZATION ON DATABASE::corpdb TO dbadmin"
  log "         plus explicit table grants. Manual fallback: connect as ${SA_USER}"
  log "         to master and run ALTER AUTHORIZATION ON DATABASE::corpdb TO dbadmin,"
  log "         then re-run this script. See README.md troubleshooting."
  return 0
}

ensure_database
run_seed
verify_seed
check_admin_access

# ----------------------------------------------------------------------------
# Warn if the honeypot nftables REDIRECT still captures tcp/1433
# ----------------------------------------------------------------------------
if command -v nft >/dev/null 2>&1; then
  RULES="$(nft list table ip hp_tcp 2>/dev/null || true)"
  if [ -n "$RULES" ] && ! grep -qE "(^|[^0-9])${PORT}([^0-9]|$)" <<<"$RULES"; then
    log "WARNING: nftables table ip hp_tcp does not appear to exclude tcp/${PORT}."
    log "         External clients would be redirected to the honeypot instead."
    log "         Ensure ${PORT} is in dedicated_app_ports (or reserved_ports) in"
    log "         /opt/honeypot/config/settings.json, then run:"
    log "           bash /opt/honeypot/scripts/hp-net.sh start"
  fi
fi

STATUS="$(docker inspect -f '{{.State.Status}}' "$CONTAINER" 2>/dev/null || echo unknown)"
log "hp-mssql is ready"
log "  container : ${CONTAINER} (${STATUS})"
log "  endpoint  : ${HOST}:${PORT} (TDS) -> ${CONTAINER}:1433"
log "  database  : connect to master, then USE ${DB_NAME}"
log "  logins    : ${SA_USER} (setup/admin), ${ADMIN_LOGIN} (${DB_NAME} owner)"
log "  logs      : docker logs -f ${CONTAINER}"
