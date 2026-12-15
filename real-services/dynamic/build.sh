#!/usr/bin/env bash
# Build/pull the dynamic real-backend images used by hp/dynbackends.py.
set -euo pipefail
cd "$(dirname "$0")"
docker build -t hp-dyn-ssh:1.0 ssh
docker build -t hp-dyn-ftp:1.0 ftp
docker build -t hp-dyn-http:1.0 http
docker build -t hp-dyn-mqtt:1.0 mqtt
docker build -t hp-dyn-dns:1.0 dns
docker pull redis:7-alpine
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep -E 'hp-dyn-|redis' || true
