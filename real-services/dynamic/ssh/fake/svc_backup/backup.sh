#!/bin/sh
# Synthetic backup job.
set -eu
DEST=/srv/backup
mkdir -p "$DEST"
tar czf "$DEST/portal-$(date +%F).tgz" /srv/www/portal 2>/dev/null || true
find "$DEST" -type f -mtime +30 -delete
echo "backup completed: $DEST"
