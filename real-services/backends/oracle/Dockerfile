# hp-oracle: Oracle TNS listener simulator (stdlib-only Python).
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HP_TNS_PORT=1521 \
    HP_TNS_METRICS_PORT=9104 \
    HP_TNS_SERVICES=ORCL,ORCLPDB1,XEPDB1,PROD,CORP

# Dedicated unprivileged user.  Binding 1521 inside the container requires
# CAP_NET_BIND_SERVICE when the container is started with --cap-drop ALL:
#   docker run ... --cap-drop ALL --cap-add NET_BIND_SERVICE ...
RUN groupadd --gid 10001 hp \
    && useradd --uid 10001 --gid hp --no-create-home \
       --home-dir /app --shell /bin/false hp

WORKDIR /app
COPY --chown=hp:hp tns_server.py /app/tns_server.py

USER hp

# 1521/tcp: Oracle TNS listener; 9104/tcp: Prometheus metrics.
EXPOSE 1521 9104

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9104/metrics', timeout=2)"

ENTRYPOINT ["python", "-u", "/app/tns_server.py"]
