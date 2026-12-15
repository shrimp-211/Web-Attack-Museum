#!/bin/sh
# Synthetic deployment helper for the honeypot.
set -eu
cd /srv/www/portal
docker compose pull
docker compose up -d --remove-orphans
curl -fsS http://127.0.0.1:8080/health || true
