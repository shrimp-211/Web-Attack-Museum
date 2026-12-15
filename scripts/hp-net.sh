#!/usr/bin/env bash
# nftables full-port redirection + TPROXY policy routing for the honeypot.
set -euo pipefail

HP_HOME="${HP_HOME:-/opt/honeypot}"
SETTINGS="${HP_HOME}/config/settings.json"
PY="${HP_HOME}/venv/bin/python"
[ -x "$PY" ] || PY="$(command -v python3)"
ACTION="${1:-start}"

if [ ! -f "$SETTINGS" ]; then
  echo "settings.json not found: $SETTINGS" >&2
  exit 1
fi

eval "$("$PY" - "$SETTINGS" <<'PYEOF'
import json, sys
s = json.load(open(sys.argv[1]))
iface = s.get("net_interface", "eth0")
admin = int(s.get("admin_ssh_port", 22))
tcp = int(s.get("tcp_proxy_port", 10101))
udp = int(s.get("udp_proxy_port", 10102))
web = int(s.get("web", {}).get("port", 8787))
direct = s.get("ssh_direct_ports", []) or []
reserved = s.get("reserved_ports", [65530, 65531, 65532, 65533]) or []
# Always keep the real Lumen publish port out of the honeypot redirect scope.
reserved = sorted({int(p) for p in reserved} | {65530, 65531, 65532, 65533, 8099})
dedicated = s.get("dedicated_app_ports", [49, 1433, 1521]) or []
pasv = s.get("ftp_pasv_ports", [50000, 50100]) or [50000, 50100]
excl = sorted({admin, tcp, web, *[int(p) for p in direct],
               *[int(p) for p in reserved], *[int(p) for p in dedicated]})
print(f'IFACE="{iface}"')
print('EXCL_TCP="' + ", ".join(str(x) for x in excl) + '"')
print(f"PROXY_TCP={tcp}")
print(f"PROXY_UDP={udp}")
print(f"PASV_LO={int(pasv[0])}")
print(f"PASV_HI={int(pasv[1])}")
PYEOF
)"

stop_rules() {
  nft delete table ip hp_tcp 2>/dev/null || true
  nft delete table ip hp_udp 2>/dev/null || true
  nft delete table ip hp_real 2>/dev/null || true
  ip rule del fwmark 0x233 table 120 2>/dev/null || true
  ip route flush table 120 2>/dev/null || true
}

if [ "$ACTION" = "stop" ]; then
  stop_rules
  echo "honeypot net rules removed"
  exit 0
fi

if ! command -v nft >/dev/null 2>&1; then
  echo "nftables not installed" >&2
  exit 1
fi

modprobe nf_tproxy_ipv4 2>/dev/null || true
stop_rules

# TPROXY requires policy routing for marked packets.
ip rule add fwmark 0x233 table 120 priority 120
ip route add local 0.0.0.0/0 dev lo table 120

nft -f - <<EOF
table ip hp_tcp {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    ct state established,related accept
    iifname "$IFACE" tcp dport 65530-65533 accept
    iifname "$IFACE" tcp dport { $EXCL_TCP } accept
    iifname "$IFACE" tcp dport $PASV_LO-$PASV_HI accept
    iifname "$IFACE" meta l4proto tcp redirect to :$PROXY_TCP
  }
}
table ip hp_udp {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    ct state established,related accept
    iifname "$IFACE" udp dport 65530-65533 accept
    iifname "$IFACE" udp dport { 68, 546, $PROXY_UDP } accept
    iifname "$IFACE" meta l4proto udp meta mark set 0x233 tproxy to 127.0.0.1:$PROXY_UDP
  }
}
table ip hp_real {
  chain forward {
    type filter hook forward priority filter; policy accept;
    ct state established,related accept
    iifname "hp-real0" oifname "eth0" drop
  }
}
EOF

echo "honeypot net rules installed (iface=$IFACE tcp=$PROXY_TCP udp=$PROXY_UDP admin=$EXCL_TCP)"
