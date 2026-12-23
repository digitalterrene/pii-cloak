# Multi-stage production Dockerfile for PII Cloak (non-root, slim, zero-egress)
# Tip: Pin `python:3.12-slim@sha256:<digest>` in release CI for reproducible builds,
# and pass `--no-install-recommends` if adding OS packages via `apt-get install`.
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build
COPY pyproject.toml README.md ./
COPY src ./src

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install ".[api,redis]"

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PII_CLOAK_HOST=0.0.0.0 \
    PII_CLOAK_PORT=8080

RUN groupadd --system appgroup && useradd --system --gid appgroup --home /app appuser
WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health/live', timeout=3)"

CMD ["pii-cloak-api"]
