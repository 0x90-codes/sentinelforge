# syntax=docker/dockerfile:1

# ---- Dashboard build -------------------------------------------------------
FROM node:22-alpine AS dashboard
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- Runtime ---------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SENTINELFORGE_HOST=0.0.0.0 \
    SENTINELFORGE_PORT=8000 \
    SENTINELFORGE_DATA_DIR=/data \
    SENTINELFORGE_FRONTEND_DIST=/app/frontend/dist

RUN groupadd --system sentinel \
    && useradd --system --gid sentinel --home /app sentinel

WORKDIR /app
COPY backend/ /app/backend/
RUN pip install --no-cache-dir /app/backend
COPY --from=dashboard /build/dist /app/frontend/dist

RUN mkdir -p /data && chown -R sentinel:sentinel /data /app
USER sentinel

EXPOSE 8000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4)"

CMD ["sentinelforge", "serve", "--host", "0.0.0.0", "--port", "8000"]
