# syntax=docker/dockerfile:1

# Base image pinned by digest for reproducible builds; Dependabot proposes digest updates weekly.

# ---- build stage: compilers stay here and never reach the runtime image
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
# requirements.txt is a lock file: every package, direct or transitive, pinned with its hashes,
# so each build installs exactly the tested versions and rejects tampered downloads.
COPY requirements.txt .
RUN pip install --require-hashes -r requirements.txt

# ---- runtime stage
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS runtime
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    AUDITOR_DB_PATH=/data/auditor.db
RUN useradd --create-home --uid 10001 auditor \
    && mkdir /data && chown auditor:auditor /data
COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
# Copy an explicit allow-list (not `COPY . .`): secrets such as .env can never
# end up in an image layer, even if .dockerignore is missing or wrong.
COPY --chown=auditor:auditor auditor/ ./auditor/
COPY --chown=auditor:auditor web/ ./web/
USER auditor
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://localhost:{os.environ[\"PORT\"]}/healthz', timeout=4)"
# One worker on purpose: audit jobs and their live progress live in this process.
CMD ["sh", "-c", "exec uvicorn web.main:create_app --factory --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*'"]
