#!/bin/sh
# hp-capture.sh - best-effort PAM credential capture for the hp honeypot.
#
# Installed as /usr/local/bin/hp-capture.sh and referenced from:
#   /etc/pam.d/sshd   (service ssh)
#   /etc/pam.d/vsftpd (service ftp)
#
# PRIVACY: this script exists only for the isolated hp honeypot. It writes
# attacker-supplied credentials to the host-mounted auth directory and never
# to the container image or its writable layer. The images declare
# /var/log/hp-auth as a VOLUME and the manager bind-mounts
# /var/lib/hp-dynamic-auth there (see services.json).
#
# RELIABILITY: the PAM rule is "optional" and this script always exits 0.
# Filesystem operations are time-limited and failure-tolerant, so a broken,
# read-only or slow auth mount cannot prevent a login.

set -u
umask 077

LOG_DIR="${HP_AUTH_LOG_DIR:-/var/log/hp-auth}"
LOG_FILE="${LOG_DIR}/auth.jsonl"

# pam_exec writes the authentication token (the password) to stdin and closes
# it. No token exists for e.g. public-key SSH authentication, so do not record
# an empty password in that case.
password=""
captured=0
if IFS= read -r password; then
    captured=1
elif [ -n "$password" ]; then
    # Some pam_exec versions omit the trailing newline.
    captured=1
fi
[ "$captured" -eq 1 ] || exit 0

# Map the PAM service name (PAM_SERVICE) to the protocol attackers see.
case "${PAM_SERVICE:-}" in
    sshd|ssh)   service="ssh" ;;
    vsftpd|ftp) service="ftp" ;;
    *)          service="${PAM_SERVICE:-unknown}" ;;
esac

# Drop CR bytes some clients send; keep every other character for analysis.
password=$(printf '%s' "$password" | tr -d '\r')

username="${PAM_USER:-unknown}"
src="${PAM_RHOST:-unknown}"
[ -n "$username" ] || username="unknown"
[ -n "$src" ] || src="unknown"
ts=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) || ts=""

# Run a command with a short, hard timeout when coreutils timeout exists.
limit() {
    if command -v timeout >/dev/null 2>&1; then
        timeout -k 1 2 "$@"
    else
        "$@"
    fi
}

# Bootstrap the host-mounted directory. All best-effort.
limit mkdir -p "$LOG_DIR" >/dev/null 2>&1 || true
limit chmod 700 "$LOG_DIR" >/dev/null 2>&1 || true
limit touch "$LOG_FILE" >/dev/null 2>&1 || true
limit chmod 600 "$LOG_FILE" >/dev/null 2>&1 || true

# Build one valid JSON object. jq reads the password from stdin so it never
# appears in a process argument list. The shipped SSH/FTP images install jq.
line=""
if command -v jq >/dev/null 2>&1; then
    line=$(printf '%s' "$password" | jq -Rsc \
        --arg ts "$ts" \
        --arg service "$service" \
        --arg username "$username" \
        --arg src "$src" \
        '{ts:$ts,service:$service,username:$username,password:.,src:$src}' \
        2>/dev/null) || line=""
fi

if [ -z "$line" ]; then
    # Shell fallback. Escape JSON metacharacters and strip control bytes;
    # literal tabs are escaped. Newlines cannot occur because stdin is read
    # as a single line.
    json_escape() {
        printf '%s' "$1" \
            | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$(printf '\t')/\\\\t/g" \
            | LC_ALL=C tr -d '\001-\010\013\014\016-\037'
    }
    line=$(printf '{"ts":"%s","service":"%s","username":"%s","password":"%s","src":"%s"}' \
        "$(json_escape "$ts")" "$(json_escape "$service")" \
        "$(json_escape "$username")" "$(json_escape "$password")" \
        "$(json_escape "$src")" 2>/dev/null) || line=""
fi

[ -n "$line" ] || exit 0

# Append atomically. If the host mount is unavailable or stalled, note the
# failure on stderr (pam_exec "quiet" keeps it out of the auth decision) and
# still return success so PAM can continue to pam_unix.
if ! printf '%s\n' "$line" | limit sh -c 'cat >>"$1"' _ "$LOG_FILE" 2>/dev/null; then
    printf 'hp-capture: could not append auth record (service=%s user=%s)\n' \
        "$service" "$username" >&2 2>/dev/null || true
fi

exit 0
