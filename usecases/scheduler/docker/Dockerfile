# Service Screener scheduler image, built from this repository (not a public image).
#
# Build from the repository root so the scanner code is the checked-out commit:
#   docker build -f usecases/scheduler/docker/Dockerfile -t screener-scheduler .
#
# Pin the base image by digest in production, e.g.
#   docker build --build-arg BASE_IMAGE=python:3.12-slim@sha256:<digest> ...
ARG BASE_IMAGE=python:3.12-slim
FROM --platform=linux/amd64 ${BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first, so code changes reuse this layer. No AWS CLI, jq or git:
# the entrypoint uses Python and boto3 for JSON checks and S3 uploads.
COPY requirements.txt /app/requirements.txt
RUN python3 -m pip install -r /app/requirements.txt

# .dockerignore keeps credentials, local scan output and virtualenvs out of the image.
COPY . /app

# Run as an unprivileged user; the scanner writes its output under /app.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin screener \
    && chown -R screener:screener /app \
    && chmod 0755 /app/usecases/scheduler/docker/docker-entrypoint.sh
USER 10001

ENTRYPOINT ["/app/usecases/scheduler/docker/docker-entrypoint.sh"]
