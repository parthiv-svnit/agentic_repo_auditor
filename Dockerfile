# syntax=docker/dockerfile:1

# Images pinned by digest for reproducible builds; Dependabot proposes digest updates monthly.

# uv, only to turn uv.lock into a hash-pinned requirements list (never reaches the runtime image)
FROM ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 AS uv

# ---- build stage: compilers stay here and never reach the runtime image
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
# uv.lock pins every package, direct or transitive, with its hashes. Export the web extra and
# install it in hash-checking mode: each build gets exactly the tested versions and a tampered
# download fails the build.
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
RUN uv export --frozen --no-dev --extra web --no-emit-project --no-header -o requirements.txt \
    && pip install --require-hashes -r requirements.txt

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
