#!/bin/sh
# Forward tac_plus's syslog auth lines to the container's stdout so Docker
# logs / hp.real can parse them. tac_plus itself writes only startup lines to
# the -l file; accepted/rejected auth events go to /dev/log.
set -eu
/bin/busybox syslogd -n -O /dev/stdout &
exec /opt/tac_plus/sbin/tac_plus "$@"
