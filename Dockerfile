FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends docker-cli ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/honeypot
COPY hp /opt/honeypot/hp
COPY config/personas.json config/settings.template.json config/port_catalog_raw.json config/software_catalog.json /opt/honeypot/config/
RUN pip install --no-cache-dir --disable-pip-version-check paramiko cryptography

ENV HP_HOME=/opt/honeypot
ENV HP_DATA=/var/lib/honeypot
ENV HP_PCAP_DIR=/var/lib/hp-pcap
ENV PYTHONUNBUFFERED=1

EXPOSE 9101 65531
ENTRYPOINT ["python", "-m", "hp"]
