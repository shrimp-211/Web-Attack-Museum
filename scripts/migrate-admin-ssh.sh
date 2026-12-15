#!/usr/bin/env bash
# Move the real admin sshd from 22 to 65530 and hand 22 to the honeypot.
#
#   --prepare   start a second, standalone sshd on 65530 (22 keeps working)
#   --finalize  stop socket-activated sshd on 22, honeypot takes over 22
#   --rollback  stop 65530 sshd, restore the original ssh.socket on 22
#
# Ubuntu 24.04 runs sshd via ssh.socket, so changing `Port` in sshd_config
# alone has no effect. --prepare uses an independent unit instead.
#
# Run --finalize ONLY from a session that is already logged in on port 65530,
# and only after the cloud security group allows 65530.
set -euo pipefail

NEW_PORT=65530
SETTINGS=/opt/honeypot/config/settings.json
UNIT=/etc/systemd/system/ssh-admin.service
MODE="${1:---prepare}"

[ "$(id -u)" = "0" ] || { echo "must run as root" >&2; exit 1; }
[ -f "$SETTINGS" ] || { echo "missing $SETTINGS" >&2; exit 1; }

py() { /opt/honeypot/venv/bin/python "$@"; }

set_settings() {
  local admin="$1" add22="$2"
  py - "$SETTINGS" "$admin" "$add22" <<'PYEOF'
import json, sys
path, admin, add22 = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1"
s = json.load(open(path))
s["admin_ssh_port"] = admin
direct = [int(p) for p in s.get("ssh_direct_ports", [])]
direct = [p for p in direct if p != admin]
if add22 and 22 not in direct:
    direct.append(22)
if not add22 and 22 in direct:
    direct.remove(22)
s["ssh_direct_ports"] = sorted(set(direct))
json.dump(s, open(path, "w"), indent=2)
print("admin_ssh_port=%d ssh_direct_ports=%s" % (s["admin_ssh_port"], s["ssh_direct_ports"]))
PYEOF
}

install_admin_unit() {
  cat > "$UNIT" <<EOF
[Unit]
Description=Standalone admin SSH on port $NEW_PORT
Documentation=man:sshd(8) man:sshd_config(5)
After=network.target

[Service]
Type=notify
RuntimeDirectory=sshd
RuntimeDirectoryMode=0755
ExecStart=/usr/sbin/sshd -D -p $NEW_PORT -o PidFile=/run/sshd-admin.pid
ExecReload=/bin/kill -HUP \$MAINPID
KillMode=process
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

case "$MODE" in
  --prepare)
    install_admin_unit
    systemctl enable ssh-admin.service >/dev/null
    systemctl restart ssh-admin.service
    sleep 1
    if ! systemctl is-active --quiet ssh-admin.service; then
      journalctl -u ssh-admin.service -n 20 --no-pager
      exit 1
    fi
    echo "Standalone admin sshd now listens on $NEW_PORT; port 22 is untouched."
    ss -lntp | grep -E ":(22|$NEW_PORT)\b" || true
    echo
    echo "NEXT: open $NEW_PORT in the cloud security group, then from a SECOND"
    echo "terminal verify:  ssh -p $NEW_PORT root@<server>"
    echo "Only after that succeeds, run --finalize from the $NEW_PORT session:"
    echo "  $0 --finalize"
    ;;
  --finalize)
    if ! systemctl is-active --quiet ssh-admin.service || ! ss -lnt | grep -q ":$NEW_PORT\b"; then
      echo "ssh-admin is not listening on $NEW_PORT; run --prepare first" >&2
      exit 1
    fi
    echo "Stopping the old socket-activated sshd on 22 (this may end sessions on 22)."
    systemctl disable --now ssh.socket 2>/dev/null || true
    systemctl disable --now ssh.service 2>/dev/null || true
    systemctl stop ssh.service 2>/dev/null || true
    # ssh.service owns RuntimeDirectory=/run/sshd; stopping it removes the
    # directory while ssh-admin (65530) is still running. Recreate it before
    # any new admin connection arrives.
    mkdir -p /run/sshd && chmod 0755 /run/sshd
    port_banner_ok() {
      timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$NEW_PORT; IFS= read -r -t 4 line <&3; echo \"\$line\"" 2>/dev/null | grep -q '^SSH-'
    }
    if ! port_banner_ok; then
      echo "ERROR: sshd on $NEW_PORT is not answering after stopping ssh.service." >&2
      echo "Restoring the original ssh.socket on 22..." >&2
      systemctl enable --now ssh.socket || true
      exit 1
    fi
    set_settings "$NEW_PORT" 1
    systemctl restart hp-net.service
    systemctl restart hp-core.service
    sleep 1
    if ! port_banner_ok; then
      echo "WARNING: $NEW_PORT did not answer after honeypot restart; use the cloud console." >&2
    fi
    echo "Admin SSH is now on $NEW_PORT; honeypot owns port 22."
    ss -lntp | grep -E ":(22|$NEW_PORT|2222)\b" || true
    ;;
  --rollback)
    echo "Restoring the original socket-activated sshd on 22..."
    systemctl disable --now ssh-admin.service 2>/dev/null || true
    # Release port 22 from the honeypot first, then let ssh.socket bind it.
    set_settings 22 0
    systemctl restart hp-net.service
    systemctl restart hp-core.service
    systemctl enable --now ssh.socket
    echo "Admin SSH back on 22; honeypot no longer binds 22."
    ss -lntp | grep -E ":(22|$NEW_PORT|2222)\b" || true
    ;;
  *)
    echo "usage: $0 [--prepare|--finalize|--rollback]" >&2
    exit 1
    ;;
esac
