#!/bin/sh
set -eu
mkdir -p /var/run/vsftpd/empty /var/log/hp-auth
chmod 700 /var/log/hp-auth 2>/dev/null || true
exec /usr/sbin/vsftpd /etc/vsftpd.conf
