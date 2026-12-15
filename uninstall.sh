#!/usr/bin/env bash
# Remove services and network rules. Data is kept unless --purge.
set -euo pipefail
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
[ "$(id -u)" = "0" ] || { echo "must run as root" >&2; exit 1; }

systemctl stop hp-pcap.service 2>/dev/null || true
systemctl stop hp-core.service 2>/dev/null || true
systemctl stop hp-net.service 2>/dev/null || true
systemctl disable hp-pcap.service hp-core.service hp-net.service 2>/dev/null || true
command -v docker >/dev/null && docker rm -f hp-core \
  hp-tacacs hp-mssql hp-oracle hp-blackbox hp-mssql-exporter >/dev/null 2>&1 || true

if [ -x /opt/honeypot/scripts/hp-net.sh ]; then
  /opt/honeypot/scripts/hp-net.sh stop || true
else
  nft delete table ip hp_tcp 2>/dev/null || true
  nft delete table ip hp_udp 2>/dev/null || true
  ip rule del fwmark 0x233 table 120 2>/dev/null || true
  ip route flush table 120 2>/dev/null || true
fi

rm -f /etc/systemd/system/hp-net.service /etc/systemd/system/hp-core.service /etc/systemd/system/hp-pcap.service
systemctl daemon-reload

echo "honeypot services removed. Admin sshd configuration was never modified."
if [ "$PURGE" = "1" ]; then
  command -v docker >/dev/null && docker volume rm hp-mssql-data >/dev/null 2>&1 || true
  rm -rf /opt/honeypot /var/lib/honeypot /var/lib/hp-pcap
  echo "code and data purged."
else
  echo "code kept at /opt/honeypot, data at /var/lib/honeypot (use --purge to delete)."
fi
