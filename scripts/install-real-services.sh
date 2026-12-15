#!/usr/bin/env bash
# Real operational stack in Docker: Gitea, Grafana, Prometheus, Alertmanager,
# node-exporter + metrics wiring. Backend apps keep their native container ports.
set -euo pipefail

INSTALL_DIR=/opt/honeypot
GITEA_PORT="${GITEA_PORT:-65532}"
GRAFANA_PORT="${GRAFANA_PORT:-65533}"
GITEA_ADMIN="${GITEA_ADMIN:-sysadmin}"
: "${GITEA_PASS:?set GITEA_PASS before running}"
GRAFANA_ADMIN="${GRAFANA_ADMIN:-sysadmin}"
: "${GRAFANA_PASS:?set GRAFANA_PASS before running}"
: "${MSSQL_SA_PASSWORD:?set MSSQL_SA_PASSWORD before running}"
MSSQL_PASS_ENC="$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$MSSQL_SA_PASSWORD")"
PUBLIC_IP="${PUBLIC_IP:-$(python3 -c "import json;print(json.load(open('$INSTALL_DIR/config/settings.json'))['public_ip'])")}"
NET=hp-real

[ "$(id -u)" = "0" ] || { echo "must run as root" >&2; exit 1; }
command -v docker >/dev/null || {
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io
  systemctl enable --now docker
}

docker network inspect "$NET" >/dev/null 2>&1 || \
  docker network create --driver bridge --subnet 172.31.250.0/24 \
    --opt com.docker.network.bridge.name=hp-real0 "$NET"

mkdir -p "$INSTALL_DIR/real-services"

# ---- Gitea (native container port 3000) ----------------------------------
docker volume create hp-gitea-data >/dev/null
chown -R 1000:1000 "$(docker volume inspect -f '{{.Mountpoint}}' hp-gitea-data)"
docker rm -f hp-gitea >/dev/null 2>&1 || true
docker run -d --name hp-gitea --restart unless-stopped \
  --network "$NET" --memory 320m --cpus 0.7 --pids-limit 128 \
  --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
  --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges \
  -v hp-gitea-data:/data -p "${GITEA_PORT}:3000" \
  -e GITEA__server__ROOT_URL="http://${PUBLIC_IP}:${GITEA_PORT}/" \
  -e GITEA__server__HTTP_PORT=3000 \
  -e GITEA__server__DISABLE_SSH=true \
  -e GITEA__server__OFFLINE_MODE=true \
  -e GITEA__database__DB_TYPE=sqlite3 \
  -e GITEA__security__INSTALL_LOCK=true \
  -e GITEA__service__DISABLE_REGISTRATION=true \
  -e GITEA__repository__DEFAULT_BRANCH=main \
  -e GITEA__log__MODE=console \
  -e GITEA__metrics__ENABLED=true \
  -e GITEA__metrics__ENABLED_ISSUE_BY_REPOSITORY=false \
  -e GITEA__metrics__ENABLED_ISSUE_BY_LABEL=false \
  gitea/gitea:1.21 >/dev/null
for i in $(seq 1 60); do
  curl -sf -m 2 "http://127.0.0.1:${GITEA_PORT}/api/v1/version" >/dev/null && break
  sleep 2
done
docker exec -u git hp-gitea gitea admin user create --admin \
  --username "$GITEA_ADMIN" --password "$GITEA_PASS" \
  --email "${GITEA_ADMIN}@home.lan" --must-change-password=false >/dev/null 2>&1 || true
for repo in homelab-infra monitoring-stack website; do
  curl -s -u "${GITEA_ADMIN}:${GITEA_PASS}" -H 'Content-Type: application/json' \
    -d "{\"name\":\"${repo}\",\"description\":\"Fictional ${repo} repository\",\"private\":false,\"auto_init\":true}" \
    "http://127.0.0.1:${GITEA_PORT}/api/v1/user/repos" >/dev/null || true
done

# ---- Grafana (native container port 3000; local 3000 + public 65533) ------
docker volume create hp-grafana-data >/dev/null
chown -R 472:472 "$(docker volume inspect -f '{{.Mountpoint}}' hp-grafana-data)"
docker rm -f hp-grafana >/dev/null 2>&1 || true
docker run -d --name hp-grafana --restart unless-stopped \
  --network "$NET" --memory 256m --cpus 0.5 --pids-limit 100 \
  --cap-drop ALL --security-opt no-new-privileges \
  -v hp-grafana-data:/var/lib/grafana \
  -p "127.0.0.1:3000:3000" -p "${GRAFANA_PORT}:3000" \
  -e GF_SECURITY_ADMIN_USER="$GRAFANA_ADMIN" \
  -e GF_SECURITY_ADMIN_PASSWORD="$GRAFANA_PASS" \
  -e GF_USERS_ALLOW_SIGN_UP=false \
  -e GF_ANALYTICS_REPORTING_ENABLED=false \
  -e GF_ANALYTICS_CHECK_FOR_UPDATES=false \
  -e GF_METRICS_ENABLED=true \
  -e GF_METRICS_INTERVAL_SECONDS=15 \
  -e GF_SERVER_ROOT_URL="http://${PUBLIC_IP}:${GRAFANA_PORT}/" \
  -e GF_SERVER_DOMAIN="$PUBLIC_IP" \
  grafana/grafana:10.2.3 >/dev/null
for i in $(seq 1 60); do
  curl -sf -m 2 "http://127.0.0.1:${GRAFANA_PORT}/api/health" >/dev/null && break
  sleep 2
done

# ---- node-exporter --------------------------------------------------------
docker rm -f hp-node-exporter >/dev/null 2>&1 || true
docker run -d --name hp-node-exporter --restart unless-stopped \
  --network "$NET" --memory 64m --cpus 0.2 --pids-limit 50 \
  --cap-drop ALL --security-opt no-new-privileges \
  -v /:/host:ro,rslave -p 127.0.0.1:9100:9100 \
  prom/node-exporter:v1.7.0 --path.rootfs=/host >/dev/null

# ---- blackbox-exporter (TCP probes for dedicated backends) ---------------
docker rm -f hp-blackbox >/dev/null 2>&1 || true
docker run -d --name hp-blackbox --restart unless-stopped \
  --network "$NET" --memory 48m --cpus 0.15 --pids-limit 40 \
  --cap-drop ALL --security-opt no-new-privileges \
  -v "$INSTALL_DIR/real-services/blackbox.yml:/etc/blackbox_exporter/config.yml:ro" \
  -p 127.0.0.1:9115:9115 \
  prom/blackbox-exporter:v0.25.0 >/dev/null

# ---- PostgreSQL exporter for the Babelfish-backed MSSQL service -----------
docker rm -f hp-mssql-exporter >/dev/null 2>&1 || true
docker run -d --name hp-mssql-exporter --restart unless-stopped \
  --network "$NET" --memory 48m --cpus 0.15 --pids-limit 40 \
  --cap-drop ALL --security-opt no-new-privileges \
  -e DATA_SOURCE_NAME="postgresql://hpsql:${MSSQL_PASS_ENC}@hp-mssql:5432/babelfish_db?sslmode=disable" \
  -p 127.0.0.1:9187:9187 \
  prometheuscommunity/postgres-exporter:v0.15.0 >/dev/null

# ---- Alertmanager --------------------------------------------------------
docker volume create hp-alertmanager-data >/dev/null
chown -R 65534:65534 "$(docker volume inspect -f '{{.Mountpoint}}' hp-alertmanager-data)"
docker rm -f hp-alertmanager >/dev/null 2>&1 || true
docker run -d --name hp-alertmanager --restart unless-stopped \
  --network "$NET" --memory 64m --cpus 0.2 --pids-limit 50 \
  --cap-drop ALL --security-opt no-new-privileges \
  -v "$INSTALL_DIR/real-services/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro" \
  -v hp-alertmanager-data:/alertmanager -p 127.0.0.1:9093:9093 \
  prom/alertmanager:v0.26.0 >/dev/null

# ---- Prometheus ----------------------------------------------------------
docker volume create hp-prometheus-data >/dev/null
chown -R 65534:65534 "$(docker volume inspect -f '{{.Mountpoint}}' hp-prometheus-data)"
docker rm -f hp-prometheus >/dev/null 2>&1 || true
docker run -d --name hp-prometheus --restart unless-stopped \
  --network "$NET" --memory 192m --cpus 0.4 --pids-limit 100 \
  --cap-drop ALL --security-opt no-new-privileges \
  --add-host=host.docker.internal:host-gateway \
  -v "$INSTALL_DIR/real-services/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  -v "$INSTALL_DIR/real-services/alerts.yml:/etc/prometheus/alerts.yml:ro" \
  -v hp-prometheus-data:/prometheus -p 127.0.0.1:9090:9090 \
  prom/prometheus:v2.50.1 \
  --config.file=/etc/prometheus/prometheus.yml \
  --storage.tsdb.path=/prometheus \
  --storage.tsdb.retention.time=7d >/dev/null

# ---- Grafana datasource + dashboard -------------------------------------
python3 - "$GRAFANA_ADMIN" "$GRAFANA_PASS" "$GRAFANA_PORT" "$INSTALL_DIR/real-services/grafana-dashboard.json" <<'PY'
import base64, json, sys, time, urllib.request
user, pw, port, dashfile = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
base = f"http://127.0.0.1:{port}"
def req(path, method="GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + path, data=data, method=method,
        headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=15) as resp:
        return json.loads(resp.read() or b"{}")
for _ in range(20):
    try:
        req("/api/health"); break
    except Exception:
        time.sleep(1)
try:
    ds = req("/api/datasources", "POST", {
        "name": "Prometheus", "uid": "prometheus", "type": "prometheus",
        "access": "proxy", "url": "http://hp-prometheus:9090", "isDefault": True})
except Exception:
    ds = None
try:
    dashboard = json.load(open(dashfile))
    req("/api/dashboards/db", "POST", {"dashboard": dashboard, "overwrite": True})
except Exception as exc:
    print("dashboard provisioning failed:", exc)
PY

# Re-apply nftables (hp_real blocks container egress; reserved ports stay)
/opt/honeypot/scripts/hp-net.sh start

echo "real operational stack:"
docker ps --format '  {{.Names}}  {{.Status}}  {{.Ports}}'
echo "  Gitea      http://${PUBLIC_IP}:${GITEA_PORT}/  (container :3000)"
echo "  Grafana    http://${PUBLIC_IP}:${GRAFANA_PORT}/  http://127.0.0.1:3000/  (container :3000)"
echo "  Prometheus http://127.0.0.1:9090/  (container :9090)"
echo "  Alertmanager http://127.0.0.1:9093/  (container :9093)"
echo "  node-exporter http://127.0.0.1:9100/metrics  (container :9100)"
echo "  blackbox      http://127.0.0.1:9115/  (container :9115)"
echo "  mssql PG exp  http://127.0.0.1:9187/metrics  (container :9187)"
echo "  hp-core metrics http://host.docker.internal:9101/metrics"
