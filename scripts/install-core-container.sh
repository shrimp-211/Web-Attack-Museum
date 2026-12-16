#!/usr/bin/env bash
# Build and run the full protocol simulator (hp-core) as a host-network
# Docker container. The nftables/pcap host services stay on the host.
set -euo pipefail

INSTALL_DIR=/opt/honeypot
DATA_DIR=/var/lib/honeypot
SOCK=/var/run/docker.sock

[ "$(id -u)" = "0" ] || { echo "must run as root" >&2; exit 1; }
command -v docker >/dev/null || { echo "docker required" >&2; exit 1; }
DOCKER_ACCESS=()
case "${HP_ATTACH_DOCKER:-1}" in
  1)
    [ -S "$SOCK" ] || { echo "docker socket missing" >&2; exit 1; }
    DOCKER_ACCESS=(-v "$SOCK":/var/run/docker.sock:rw)
    ;;
  0) echo "hp-core Docker API access disabled" ;;
  *) echo "HP_ATTACH_DOCKER must be 0 or 1" >&2; exit 1 ;;
esac

echo "building hp-core image..."
docker build -t hp-core:2.3 "$INSTALL_DIR"
mkdir -p /var/lib/hp-dynamic-auth
chmod 700 /var/lib/hp-dynamic-auth

echo "stopping systemd core (container will own the ports)"
systemctl disable --now hp-core.service 2>/dev/null || true

docker rm -f hp-core >/dev/null 2>&1 || true
METRICS_BRIDGE="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null || true)"
docker run -d --name hp-core --restart unless-stopped --network host \
  --memory 512m --cpus 1.5 --pids-limit 1024 \
  --ulimit nofile=65535:65535 \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges \
  --log-driver json-file --log-opt max-size=50m --log-opt max-file=3 \
  -v "$INSTALL_DIR/config":/opt/honeypot/config:rw \
  -v "$DATA_DIR":/var/lib/honeypot:rw \
  -v /var/lib/hp-dynamic-auth:/var/lib/hp-dynamic-auth:ro \
  -v /var/lib/hp-pcap:/var/lib/hp-pcap:ro \
  "${DOCKER_ACCESS[@]}" \
  -e HP_HOME=/opt/honeypot -e HP_DATA=/var/lib/honeypot \
  -e HP_METRICS_BRIDGE="$METRICS_BRIDGE" \
  -e HP_PCAP_DIR=/var/lib/hp-pcap \
  hp-core:2.3

sleep 4
docker ps --format '{{.Names}} {{.Status}}'
curl -s -m 5 http://127.0.0.1:9101/metrics | head -5
