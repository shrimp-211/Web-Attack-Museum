FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LUMEN_DATA=/data

RUN pip install --no-cache-dir "flask==3.1.0" "gunicorn==23.0.0" \
 && useradd --system --uid 10001 --create-home lumen \
 && mkdir -p /data/uploads \
 && chown -R lumen:lumen /data

WORKDIR /app
COPY app.py ./
COPY templates ./templates
COPY static ./static

USER lumen
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=2)"

CMD ["gunicorn", "--workers", "1", "--threads", "4", "--bind", "0.0.0.0:5000", \
     "--error-logfile", "-", "app:app"]
