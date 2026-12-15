#!/usr/bin/env bash
# Apply the full-retention update on an existing honeypot host. Run as root
# after the updated source tree has been synced to /opt/honeypot. Preserves
# existing config values/evidence; only enables full retention and deploys the
# Lumen container when it is not already present.
set -euo pipefail

INSTALL_DIR=/opt/honeypot
[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }
[ -d "$INSTALL_DIR/config" ] || { echo "$INSTALL_DIR/config missing" >&2; exit 1; }
cd "$INSTALL_DIR"

BACKUP="/root/hp-config-backup-$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$BACKUP"
for f in settings.json personas.json ai.env; do
  if [ -e "config/$f" ]; then cp -a "config/$f" "$BACKUP/"; fi
done
echo "config backup: $BACKUP"

PY="$INSTALL_DIR/venv/bin/python"
[ -x "$PY" ] || PY="$(command -v python3)"
"$PY" - "$INSTALL_DIR/config/settings.json" <<'PY'
import json, os, sys, tempfile
path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    s = json.load(f)
s["retention_days"] = 0
s.setdefault("capture", {})["full"] = True
s["capture"]["pcap"] = True
limits = s.setdefault("limits", {})
limits["max_http_body"] = 0  # 0 = retain complete request bodies
reserved = {int(p) for p in (s.get("reserved_ports") or [])}
reserved |= {65530, 65531, 65532, 65533, 8099}
s["reserved_ports"] = sorted(reserved)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".settings.")
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(s, f, ensure_ascii=False, indent=2)
os.replace(tmp, path)
os.chmod(path, 0o600)
print("settings updated: retention_days=0 capture.full=true reserved_ports=", s["reserved_ports"])
PY

install -m 644 "$INSTALL_DIR/systemd/hp-pcap.service" /etc/systemd/system/hp-pcap.service
systemctl daemon-reload
systemctl restart hp-pcap.service

avail=$(df -Pk / | awk 'NR==2 {print $4}')
if [ "$avail" -lt 300000 ]; then
  echo "ERROR: need at least 300MB free for image build; available ${avail}KB" >&2
  exit 1
fi

bash "$INSTALL_DIR/scripts/hp-net.sh" start
bash "$INSTALL_DIR/scripts/install-core-container.sh"

if docker container inspect hp-lumen >/dev/null 2>&1; then
  echo "hp-lumen container already exists; inspect it before replacing" >&2
else
  ( cd "$INSTALL_DIR/real-services/personal" && PUBLISH_ADDR=0.0.0.0 bash deploy.sh )
fi

echo "=== containers ==="
docker ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}'
echo "=== services ==="
systemctl is-active hp-net hp-pcap ssh-admin 2>/dev/null || true
echo "=== endpoints ==="
curl -fsS --max-time 5 http://127.0.0.1:8099/healthz && echo
curl -fsS --max-time 5 http://127.0.0.1:9101/metrics | head -5 || true
