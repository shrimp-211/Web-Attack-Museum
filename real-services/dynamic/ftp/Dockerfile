FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends vsftpd python3 passwd ca-certificates \
 && rm -rf /var/lib/apt/lists/*

ARG HP_DYNAMIC_ADMIN_PASSWORD=CHANGE_ME_DYNAMIC_ADMIN_PASSWORD
ARG HP_DYNAMIC_SUPPORT_PASSWORD=CHANGE_ME_DYNAMIC_SUPPORT_PASSWORD
ARG HP_DYNAMIC_BACKUP_PASSWORD=CHANGE_ME_DYNAMIC_BACKUP_PASSWORD
RUN useradd -m -s /bin/bash admin \
 && useradd -m -s /bin/bash support \
 && useradd -m -s /bin/bash svc_backup \
 && echo "admin:${HP_DYNAMIC_ADMIN_PASSWORD}" | chpasswd \
 && echo "support:${HP_DYNAMIC_SUPPORT_PASSWORD}" | chpasswd \
 && echo "svc_backup:${HP_DYNAMIC_BACKUP_PASSWORD}" | chpasswd \
 && mkdir -p /var/run/vsftpd/empty /var/log/hp-auth \
 && chmod 700 /var/log/hp-auth

COPY vsftpd.conf /etc/vsftpd.conf
COPY hp-capture.py /usr/local/bin/hp-capture.py
RUN chmod 0755 /usr/local/bin/hp-capture.py \
 && sed -i '/^@include common-auth/i auth optional pam_exec.so expose_authtok quiet /usr/local/bin/hp-capture.py' /etc/pam.d/vsftpd
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh

EXPOSE 21
ENTRYPOINT ["/entrypoint.sh"]
