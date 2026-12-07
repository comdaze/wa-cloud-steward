# Portal image (design 9). Build context: the repository root.
#   docker build -f usecases/monitoring/portal/Dockerfile -t service-screener-portal .
FROM node:20-slim AS frontend
WORKDIR /ui
COPY cloudscape-ui/package.json cloudscape-ui/package-lock.json ./
RUN npm ci
COPY cloudscape-ui/ ./
RUN npm run build:portal

FROM python:3.12-slim
# signxml runs on lxml/cryptography wheels (amd64 and arm64): no xmlsec1 or compiler is needed.
RUN useradd --system --uid 10001 --home /app portal
WORKDIR /app
COPY usecases/monitoring/portal/backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY usecases/monitoring/portal/backend/portal /app/portal
COPY usecases/monitoring/src/shared/monitor /app/monitor
COPY frameworks/WA/catalog.json /app/wa-catalog.json
COPY --from=frontend /ui/dist-portal /app/static
ENV PYTHONPATH=/app STATIC_DIR=/app/static PORTAL_PORT=8080 PYTHONUNBUFFERED=1 \
    WA_CATALOG_PATH=/app/wa-catalog.json
USER portal
EXPOSE 8080
CMD ["sh", "-c", "exec uvicorn --factory portal.app:app_from_env --host 0.0.0.0 --port ${PORTAL_PORT} --no-server-header --proxy-headers --forwarded-allow-ips='*'"]
