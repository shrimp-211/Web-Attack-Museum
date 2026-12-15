#!/bin/sh
set -eu
mkdir -p /run/sshd /var/log/hp-auth /home
if [ -d /opt/hp-fake-home ]; then
  cp -a /opt/hp-fake-home/. /home/ 2>/dev/null || true
  for u in admin support svc_backup; do
    [ -d "/home/$u" ] && chown -R "$u:$u" "/home/$u" 2>/dev/null || true
  done
  find /home -type d -exec chmod 755 {} + 2>/dev/null || true
  find /home -type f -exec chmod 644 {} + 2>/dev/null || true
  find /home -name '*.sh' -exec chmod 755 {} + 2>/dev/null || true
  chmod 600 /home/admin/.bash_history /home/admin/projects/portal/.env \
    /home/admin/notes/vpn-access.txt 2>/dev/null || true
  chmod 700 /home/svc_backup/.aws 2>/dev/null || true
fi
chmod 700 /var/log/hp-auth 2>/dev/null || true
exec /usr/sbin/sshd -D -e
