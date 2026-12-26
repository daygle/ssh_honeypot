FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv/daygle

COPY requirements.txt ./
RUN pip install --require-hashes -r requirements.txt

COPY app ./app

# Unprivileged runtime user; all state lives in the /data volume.
RUN chmod -R a=rX /srv/daygle/app && \
    useradd --system --create-home --uid 10001 daygle \
    && mkdir -p /data \
    && chown daygle:daygle /data

USER daygle

# VACUUM writes a full copy of the database; /tmp is memory in the container.
ENV DATA_DIR=/data \
    SQLITE_TMPDIR=/data \
    WEB_PORT=8080 \
    HONEYPOT_PORT=22

EXPOSE 22 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('WEB_PORT', '8080'), timeout=4)"

CMD ["python", "-m", "app"]
