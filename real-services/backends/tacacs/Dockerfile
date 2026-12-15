# hp-tacacs: real TACACS+ backend for the hp honeypot.
#
# Build (context is this directory):
#   docker build -t hp-tacacs:1.0 .
#
# The source commit is pinned in TAC_PLUS_COMMIT. Override only intentionally:
#   docker build --build-arg TAC_PLUS_COMMIT=<40-hex-commit> -t hp-tacacs:test .
#
# The container starts as root so tac_plus can bind TCP/49 and then drop to
# uid/gid 10001 (tacacs) via -U/-Q. It therefore needs NET_BIND_SERVICE,
# SETUID and SETGID capabilities; see README.md.

ARG TAC_PLUS_COMMIT=b60fe36236d7b77d2d33ab8ca5cc8872745ce9aa

# ---------------------------------------------------------------------------
# Build stage: compile the pinned kravietz/tac_plus fork.
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS build

ARG TAC_PLUS_COMMIT
ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      flex \
      bison \
      libwrap0-dev \
      libnsl-dev \
      libcrypt-dev \
      ca-certificates \
      curl \
 && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    curl -fsSL --retry 5 --retry-delay 2 \
         -o /tmp/tac_plus.tar.gz \
         "https://codeload.github.com/kravietz/tac_plus/tar.gz/${TAC_PLUS_COMMIT}"; \
    mkdir -p /usr/src/tac_plus; \
    tar -xzf /tmp/tac_plus.tar.gz -C /usr/src/tac_plus --strip-components=1; \
    cd /usr/src/tac_plus; \
    ./configure --prefix=/opt/tac_plus --sysconfdir=/etc/tac_plus; \
    make; \
    make install; \
    rm -f /tmp/tac_plus.tar.gz

# ---------------------------------------------------------------------------
# Runtime stage: only the installed prefix plus the shared libraries needed by
# tac_plus. No compiler, curl, package lists or build tree remain.
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS runtime

ARG DEBIAN_FRONTEND=noninteractive

LABEL org.opencontainers.image.title="hp-tacacs" \
      org.opencontainers.image.description="Real TACACS+ backend (kravietz/tac_plus) for the hp honeypot" \
      org.opencontainers.image.source="https://github.com/kravietz/tac_plus"

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libwrap0 \
      libnsl2 \
      libcrypt1 \
      busybox-static \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 tacacs \
 && useradd --uid 10001 --gid tacacs \
      --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tacacs \
 && install -d -m 0755 /etc/tac_plus \
 && install -d -m 0700 -o tacacs -g tacacs /var/log/tac_plus \
 && touch /var/log/tac_plus/accounting.log \
 && chown tacacs:tacacs /var/log/tac_plus/accounting.log \
 && chmod 0600 /var/log/tac_plus/accounting.log

COPY --from=build /opt/tac_plus /opt/tac_plus
COPY tac_plus.conf /etc/tac_plus/tac_plus.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh

# Make libtacacs.so.1 resolvable even if the build's RPATH is absent, then lock
# down the config: it contains the shared key and is read by root before the
# daemon drops privileges.
RUN printf '%s\n' '/opt/tac_plus/lib' > /etc/ld.so.conf.d/tac_plus.conf \
 && ldconfig \
 && chown -R root:root /opt/tac_plus \
 && chown root:root /etc/tac_plus/tac_plus.conf \
 && chmod 0600 /etc/tac_plus/tac_plus.conf

EXPOSE 49/tcp

# Inspect the kernel socket table instead of opening TCP/49: a connect-based
# probe would itself appear as a TACACS+ connection in the logs and in
# hp-core's REAL event stream. 0031 hex == port 49, 0A == LISTEN.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["/bin/sh", "-c", "grep -Eq '^ *[0-9]+: 00000000:0031 00000000:0000 0A ' /proc/net/tcp"]

# tac_plus writes authentication results through syslog, not its -l file.
# The entrypoint runs a tiny in-container syslogd that forwards /dev/log to
# stdout, then execs tac_plus in the foreground. -l /dev/stdout keeps startup
# diagnostics visible as well.
ENTRYPOINT ["/entrypoint.sh"]
CMD ["-G", "-d", "1", "-C", "/etc/tac_plus/tac_plus.conf", "-B", "0.0.0.0", "-p", "49", "-l", "/dev/stdout", "-U", "tacacs", "-Q", "tacacs"]
