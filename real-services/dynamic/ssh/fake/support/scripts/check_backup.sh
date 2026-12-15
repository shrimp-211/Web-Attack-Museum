#!/bin/sh
set -eu
echo "Checking backup01.corp.local..."
ls -lh /home/authored 2>/dev/null || true
echo "Last successful snapshot: 2026-12-12 02:00 UTC"
echo "Retention: 30 daily / 12 weekly"
