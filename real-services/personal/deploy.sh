#!/usr/bin/env bash
# Build and (re)start Lumen as an isolated real backend.
# Run on the honeypot host from the directory containing this file.
set -euo pipefail

IMAGE="${IMAGE:-hp-lumen:1.4.2}"
NAME="${NAME:-hp-lumen}"
DATA="${DATA:-/var/lib/hp-lumen}"
NET="${NET:-hp-real}"

PUBLISH_ADDR="${PUBLISH_ADDR:-127.0.0.1}"
if [[ ! -e "$DATA" && ! -L "$DATA" ]]; then
  install -d -m 0700 -o 10001 -g 10001 "$DATA"
fi
# Avoid modifying an existing directory (or following a symlink) blindly.
if [[ -L "$DATA" || ! -d "$DATA" || $(stat -c %u "$DATA") != 10001 || $(stat -c %a "$DATA") != 700 ]]; then
  echo 'Lumen data directory must be a real 0700 directory owned by UID 10001; check permissions.' >&2
  exit 1
fi
if docker container inspect "$NAME" >/dev/null 2>&1; then
  echo 'Container already exists. Check data and plan a manual replacement first.' >&2
  exit 1
fi
docker build -t "$IMAGE" .
docker run -d --name "$NAME" --network "$NET" \
  --publish "$PUBLISH_ADDR:8099:5000" \
  --restart no \
  --memory 96m --memory-swap 96m --cpus 0.25 --pids-limit 64 \
  --cap-drop ALL --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,size=16m \
  -v "$DATA:/data:rw" \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=2 \
  "$IMAGE"
sleep 2
ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME")"
echo "container=$NAME ip=$ip port=5000 data=$DATA"
curl -fsS --max-time 5 "http://$ip:5000/healthz" && echo
echo "admin password: $DATA/admin-password.txt (if generated)"
