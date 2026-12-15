#!/usr/bin/env bash
# Deploy dedicated application-level high-fidelity backends on their native
# ports: TACACS+ (49, real tac_plus), MSSQL/TDS (1433, Babelfish/PostgreSQL),
# Oracle TNS listener (1521, protocol-faithful simulator).
# The ports are excluded from the full-port nftables REDIRECT so Docker can
# publish the containers directly. Everything else remains honeypot-owned.
set -euo pipefail

INSTALL_DIR=/opt/honeypot
NET=hp-real
MSSQL_USER="${MSSQL_USER:-hpsql}"
: "${MSSQL_SA_PASSWORD:?set MSSQL_SA_PASSWORD before running}"
: "${MSSQL_ADMIN_PASSWORD:?set MSSQL_ADMIN_PASSWORD before running}"
# setup.sh uses a named volume hp-mssql-data (owned by postgres UID 1000).
GRAFANA_ADMIN="${GRAFANA_ADMIN:-sysadmin}"
: "${GRAFANA_PASS:?set GRAFANA_PASS before running}"
GRAFANA_PORT="${GRAFANA_PORT:-65533}"
export MSSQL_SA_PASSWORD MSSQL_ADMIN_PASSWORD
MSSQL_PASS_ENC="$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$MSSQL_SA_PASSWORD")"

[ "$(id -u)" = "0" ] || { echo "must run as root" >&2; exit 1; }
command -v docker >/dev/null || { echo "docker required" >&2; exit 1; }
if ! command -v tsql >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq freetds-bin >/dev/null 2>&1 || true
fi
docker network inspect "$NET" >/dev/null 2>&1 || \
  docker network create --driver bridge --subnet 172.31.250.0/24 \
    --opt com.docker.network.bridge.name=hp-real0 "$NET"

# On-demand real backend images (SSH/HTTP/FTP/MQTT/DNS bases + redis).
if [ -x "$INSTALL_DIR/real-services/dynamic/build.sh" ]; then
  bash "$INSTALL_DIR/real-services/dynamic/build.sh" || \
    echo "WARN: dynamic backend image build encountered an error" >&2
fi

# Remove any lab/test instance from earlier verification.
docker rm -f hp-mssql-test hp-tacacs-test hp-oracle-test >/dev/null 2>&1 || true
if [ -f /tmp/tac_plus_test.pid ]; then
  kill "$(cat /tmp/tac_plus_test.pid)" 2>/dev/null || true
  rm -f /tmp/tac_plus_test.pid
fi
pkill -f '/opt/tac_plus/sbin/tac_plus' 2>/dev/null || true

# 49/1433/1521 get dedicated Docker backends; hp-net.sh reads this list.
python3 - "$INSTALL_DIR/config/settings.json" <<'PY'
import json, sys
p = sys.argv[1]
s = json.load(open(p))
s["dedicated_app_ports"] = [49, 1433, 1521]
json.dump(s, open(p, "w"), ensure_ascii=False, indent=2)
PY

# ---- TACACS+ -------------------------------------------------------------
echo "building hp-tacacs..."
docker build -t hp-tacacs:1.0 "$INSTALL_DIR/real-services/backends/tacacs"
docker rm -f hp-tacacs >/dev/null 2>&1 || true
docker run -d --name hp-tacacs --restart unless-stopped \
  --network "$NET" --memory 96m --cpus 0.25 --pids-limit 64 \
  --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges \
  --log-driver json-file --log-opt max-size=20m --log-opt max-file=3 \
  -p 49:49 hp-tacacs:1.0 >/dev/null

# ---- MSSQL / Babelfish ---------------------------------------------------
# setup.sh owns the named volume, container creation, logging and seeding.
docker rm -f hp-mssql >/dev/null 2>&1 || true
bash "$INSTALL_DIR/real-services/backends/mssql/setup.sh"

# ---- Oracle TNS listener -------------------------------------------------
echo "building hp-oracle..."
docker build -t hp-oracle:1.0 "$INSTALL_DIR/real-services/backends/oracle"
docker rm -f hp-oracle >/dev/null 2>&1 || true
docker run -d --name hp-oracle --restart unless-stopped \
  --network "$NET" --memory 96m --cpus 0.2 --pids-limit 64 \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges \
  --log-driver json-file --log-opt max-size=20m --log-opt max-file=3 \
  -p 1521:1521 -p 127.0.0.1:9104:9104 hp-oracle:1.0 >/dev/null

# ---- publish ports outside the honeypot REDIRECT -------------------------
bash "$INSTALL_DIR/scripts/hp-net.sh" start

# ---- wait for the real backends -----------------------------------------
for i in $(seq 1 60); do
  if (echo > /dev/tcp/127.0.0.1/49) >/dev/null 2>&1; then break; fi
  sleep 2
done
for i in $(seq 1 90); do
  if (echo > /dev/tcp/127.0.0.1/1433) >/dev/null 2>&1; then break; fi
  sleep 2
done
sleep 2

# ---- seed/logging for MSSQL ---------------------------------------------
if [ -x "$INSTALL_DIR/real-services/backends/mssql/setup.sh" ]; then
  MSSQL_SA_PASSWORD="$MSSQL_SA_PASSWORD" MSSQL_ADMIN_PASSWORD="$MSSQL_ADMIN_PASSWORD" \
    bash "$INSTALL_DIR/real-services/backends/mssql/setup.sh" || \
    echo "WARN: MSSQL setup.sh returned non-zero" >&2
fi

# ---- monitoring sidecars -------------------------------------------------
docker rm -f hp-blackbox >/dev/null 2>&1 || true
docker run -d --name hp-blackbox --restart unless-stopped \
  --network "$NET" --memory 48m --cpus 0.15 --pids-limit 40 \
  --cap-drop ALL --security-opt no-new-privileges \
  -v "$INSTALL_DIR/real-services/blackbox.yml:/etc/blackbox_exporter/config.yml:ro" \
  -p 127.0.0.1:9115:9115 \
  prom/blackbox-exporter:v0.25.0 >/dev/null

docker rm -f hp-mssql-exporter >/dev/null 2>&1 || true
docker run -d --name hp-mssql-exporter --restart unless-stopped \
  --network "$NET" --memory 48m --cpus 0.15 --pids-limit 40 \
  --cap-drop ALL --security-opt no-new-privileges \
  -e DATA_SOURCE_NAME="postgresql://${MSSQL_USER}:${MSSQL_PASS_ENC}@hp-mssql:5432/babelfish_db?sslmode=disable" \
  -p 127.0.0.1:9187:9187 \
  prometheuscommunity/postgres-exporter:v0.15.0 >/dev/null

docker restart hp-prometheus >/dev/null

# ---- refresh Grafana dashboard ------------------------------------------
python3 - "$GRAFANA_ADMIN" "$GRAFANA_PASS" "$GRAFANA_PORT" \
  "$INSTALL_DIR/real-services/grafana-dashboard.json" <<'PY' || true
import base64, json, sys, time, urllib.request
user, pw, port, dashfile = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
base = f"http://127.0.0.1:{port}"
def req(path, method="GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + path, data=data, method=method,
                               headers={"Authorization": "Basic " + auth,
                                        "Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=10) as resp:
        return json.loads(resp.read())
for _ in range(30):
    try:
        req("/api/health"); break
    except Exception:
        time.sleep(1)
dashboard = json.load(open(dashfile))
req("/api/dashboards/db", "POST", {"dashboard": dashboard, "overwrite": True})
print("grafana dashboard updated")
PY

echo "== containers =="
docker ps --format '  {{.Names}}  {{.Status}}  {{.Ports}}' | grep -E 'hp-(tacacs|mssql|oracle|blackbox|mssql-exporter)'
echo "== listening =="
ss -ltnp | grep -E ':(49|1433|1521|9104|9115|9187) ' || true
echo "== prometheus targets =="
curl -s http://127.0.0.1:9090/api/v1/targets | \
  python3 -c 'import sys,json;d=json.load(sys.stdin);print(sorted((t["labels"].get("job"),t["labels"].get("service"),t["health"]) for t in d["data"]["activeTargets"]))'
