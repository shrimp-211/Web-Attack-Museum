# Dynamic real backends

On-demand Docker services started by `hp/dynbackends.py` when a port is first
requested.  Hot services are pinned/prestarted. Site definitions live in
`config/dyn_backends.json`. The opt-in Caddy, Apache HTTP Server, NATS and
Valkey profiles are defined in `hp/backend_profiles.py` and controlled by
`dynamic_backends.profiles` in `config/settings.json`. See the
[setup and validation steps](../../README.md#新增的四个可选后端).
The following table lists a subset of the original services.

| Service | Image | Internal port | Notes |
|---|---|---|---|
| ssh | `hp-dyn-ssh:1.0` | 22 | OpenSSH, synthetic accounts, PAM credential capture |
| http | `hp-dyn-http:1.0` | 80 | real nginx default intranet page |
| ftp | `hp-dyn-ftp:1.0` | 21 | real vsftpd, PAM credential capture |
| redis | `redis:7-alpine` | 6379 | real Redis, no auth |
| mqtt | `hp-dyn-mqtt:1.0` | 1883 | real Mosquitto, anonymous |

SSH accounts: `admin` / `support` / `svc_backup`. Passwords are placeholders by
default (`CHANGE_ME_DYNAMIC_*_PASSWORD`) and can be overridden at image build
time with `--build-arg HP_DYNAMIC_ADMIN_PASSWORD=...` (and the support/backup
equivalents). FTP uses the same synthetic accounts.

SSH/FTP PAM hooks append every username/password attempt to
`/var/lib/hp-dynamic-auth/auth.jsonl` on the host (mounted read-only into
hp-core); `DynamicAuthCollector` stores it in CBPI. The backend containers see
hp-core's proxy address as the connection source, not the original scanner IP.

Build: `bash real-services/dynamic/build.sh`.

Security: containers run on `hp-real`, cap-drop ALL plus only the listed caps,
memory/CPU/PID limits, no host mounts except the credential log directory.
They are stopped after the configured TTL unless pinned as hot.  No TLS is
enabled on HTTP/SSH/FTP/MQTT; this is intentional for a honeypot.
