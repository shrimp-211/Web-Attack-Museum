#!/usr/bin/env bash
# Full-Port Hybrid Honeypot v2.1 installer (Ubuntu 22.04/24.04, root).
set -euo pipefail

INSTALL_DIR="/opt/honeypot"
DATA_DIR="/var/lib/honeypot"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PUBLIC_IP="${PUBLIC_IP:-}"
RUN_SELFTEST=0
[ "${1:-}" = "--selftest" ] && RUN_SELFTEST=1

log() { printf '\033[1;32m[hp]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[hp] %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "must run as root"
command -v python3 >/dev/null || die "python3 missing"

# ---- packages --------------------------------------------------------------
need_apt=0
command -v nft >/dev/null || need_apt=1
command -v tcpdump >/dev/null || need_apt=1
python3 -c 'import ensurepip' >/dev/null 2>&1 || need_apt=1
if [ "$need_apt" = "1" ]; then
  log "installing base packages"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv nftables tcpdump
fi

# ---- copy source -----------------------------------------------------------
if [ "$SRC_DIR" != "$INSTALL_DIR" ]; then
  log "copying source to $INSTALL_DIR"
  mkdir -p "$INSTALL_DIR/config"
  cp -a "$SRC_DIR/hp" "$INSTALL_DIR/"
  cp -a "$SRC_DIR/scripts" "$INSTALL_DIR/"
  cp -a "$SRC_DIR/systemd" "$INSTALL_DIR/"
  cp -a "$SRC_DIR/tests" "$INSTALL_DIR/"
  cp -a "$SRC_DIR/real-services" "$INSTALL_DIR/" 2>/dev/null || true
  cp -a "$SRC_DIR/Dockerfile" "$SRC_DIR/.dockerignore" "$INSTALL_DIR/" 2>/dev/null || true
  cp -a "$SRC_DIR/config/"{personas,port_catalog_raw,software_catalog}.json "$INSTALL_DIR/config/"
  if [ ! -e "$INSTALL_DIR/config/dyn_backends.json" ] && [ ! -e "$INSTALL_DIR/config/dyn_backends.template.json" ]; then
    cp -a "$SRC_DIR/config/dyn_backends.json" "$INSTALL_DIR/config/"
  fi
  cp -a "$SRC_DIR/config/settings.template.json" "$INSTALL_DIR/config/"
  cp -a "$SRC_DIR/config/ai.env.example" "$INSTALL_DIR/config/" 2>/dev/null || true
else
  mkdir -p "$INSTALL_DIR/config"
fi

# ---- data dirs -------------------------------------------------------------
mkdir -p "$DATA_DIR"/{events,data,creds,keys,quarantine,reports,logs}
chmod 700 "$DATA_DIR" "$DATA_DIR/keys" "$DATA_DIR/creds"
# PCAP is written by tcpdump's unprivileged user, so keep it outside the 0700 root.
mkdir -p /var/lib/hp-pcap
if getent passwd tcpdump >/dev/null; then
  chown tcpdump:tcpdump /var/lib/hp-pcap
fi
chmod 750 /var/lib/hp-pcap

# ---- python env ------------------------------------------------------------
if [ ! -x "$INSTALL_DIR/venv/bin/python" ]; then
  log "creating venv"
  python3 -m venv "$INSTALL_DIR/venv"
fi
log "installing python dependencies (paramiko, cryptography)"
"$INSTALL_DIR/venv/bin/pip" install -q --disable-pip-version-check --upgrade pip >/dev/null
"$INSTALL_DIR/venv/bin/pip" install -q --disable-pip-version-check paramiko cryptography

log "generating SSH host keys and TLS certificate"
( cd "$INSTALL_DIR" && HP_HOME="$INSTALL_DIR" HP_DATA="$DATA_DIR" "$INSTALL_DIR/venv/bin/python" -m hp.setup_keys )

# ---- settings --------------------------------------------------------------
if [ ! -f "$INSTALL_DIR/config/settings.json" ]; then
  cp "$INSTALL_DIR/config/settings.template.json" "$INSTALL_DIR/config/settings.json"
fi
"$INSTALL_DIR/venv/bin/python" - "$INSTALL_DIR/config/settings.json" "$PUBLIC_IP" <<'PYEOF'
import json, secrets, sys
path, public_ip = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
s = json.load(open(path))
if not s.get("web", {}).get("token"):
    s.setdefault("web", {})["token"] = secrets.token_urlsafe(24)
if public_ip:
    s["public_ip"] = public_ip
# never let the admin port be faked by the honeypot
admin = int(s.get("admin_ssh_port", 22))
s["ssh_direct_ports"] = [int(p) for p in s.get("ssh_direct_ports", [])]
s["ssh_direct_ports"] = [p for p in s["ssh_direct_ports"] if p != admin]
json.dump(s, open(path, "w"), indent=2)
PYEOF
chmod 600 "$INSTALL_DIR/config/settings.json"
chmod +x "$INSTALL_DIR/scripts/hp-net.sh" "$INSTALL_DIR/scripts/migrate-admin-ssh.sh" 2>/dev/null || true

# ---- systemd ---------------------------------------------------------------
install -m 644 "$INSTALL_DIR/systemd/hp-net.service" /etc/systemd/system/hp-net.service
install -m 644 "$INSTALL_DIR/systemd/hp-core.service" /etc/systemd/system/hp-core.service
install -m 644 "$INSTALL_DIR/systemd/hp-pcap.service" /etc/systemd/system/hp-pcap.service
systemctl daemon-reload
systemctl enable hp-net.service >/dev/null
systemctl enable hp-core.service >/dev/null
systemctl enable hp-pcap.service >/dev/null

log "starting network redirection + core"
systemctl restart hp-net.service
systemctl restart hp-core.service
systemctl restart hp-pcap.service

sleep 2
if ! systemctl is-active --quiet hp-core.service; then
  echo "--- journal ---"
  journalctl -u hp-core.service -n 30 --no-pager || true
  die "hp-core failed to start"
fi

TOKEN="$("$INSTALL_DIR/venv/bin/python" -c "import json;print(json.load(open('$INSTALL_DIR/config/settings.json'))['web']['token'])")"
ADMIN_PORT="$("$INSTALL_DIR/venv/bin/python" -c "import json;print(json.load(open('$INSTALL_DIR/config/settings.json'))['admin_ssh_port'])")"
PUBLIC_IP_OUT="$("$INSTALL_DIR/venv/bin/python" -c "import json;print(json.load(open('$INSTALL_DIR/config/settings.json'))['public_ip'])")"
WEB_PORT="$("$INSTALL_DIR/venv/bin/python" -c "import json;print(json.load(open('$INSTALL_DIR/config/settings.json'))['web']['port'])")"

log "listening sockets:"
ss -lntp | grep -E ':(10101|2222|8787)\b' || true
log "nftables:"
nft list tables | grep hp_ || true

if [ "$RUN_SELFTEST" = "1" ]; then
  log "running self-test"
  cd "$INSTALL_DIR" && "$INSTALL_DIR/venv/bin/python" "$INSTALL_DIR/tests/selftest.py"
fi

cat <<EOF

============================================================
 Full-Port Hybrid Honeypot v2.1 deployed
============================================================
 Admin SSH port        : $ADMIN_PORT  (real sshd, never intercepted)
 Reserved real ports   : 65530-65533 (never intercepted by the honeypot)
 Full-port TCP proxy   : 10101 (nftables REDIRECT, 1-65535)
 Full-port UDP proxy   : 10102 (nftables TPROXY, 1-65535)
 SSH simulator         : 22/2222 (after admin migration), 830 NETCONF
 Web console           : 127.0.0.1:$WEB_PORT (localhost only)
 Console token         : $TOKEN

 SSH tunnel from your workstation:
   ssh -N -L $WEB_PORT:127.0.0.1:$WEB_PORT root@$PUBLIC_IP_OUT
 Then open:
   http://127.0.0.1:$WEB_PORT/?token=$TOKEN

 Logs      : journalctl -u hp-core -f
 Events    : $DATA_DIR/events/*.jsonl
 Evidence  : $DATA_DIR/reports/
 PCAP      : /var/lib/hp-pcap/

 IMPORTANT: Aliyun security group must allow the honeypot ports.
 After opening all ports you may migrate admin SSH to 65530:
   $INSTALL_DIR/scripts/migrate-admin-ssh.sh --prepare
   (verify  ssh -p 65530 root@server  from a second terminal)
   $INSTALL_DIR/scripts/migrate-admin-ssh.sh --finalize
 The finalize step stops the socket-activated sshd on 22 and recreates
 /run/sshd; run it from the 65530 session. Rollback with --rollback.
============================================================
EOF
