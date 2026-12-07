# Service Screener monitoring scan image (design 4.3, 8 "镜像").
#
# CodeBuild builds it from the commit in ScannerGitRef, from the repository root:
#   docker build -f usecases/monitoring/image/Dockerfile \
#     --build-arg SCANNER_GIT_REF=<commit> -t <ecr-repo>:<commit> .
# The stack references the pushed image by digest and records it on every run.
#
# Pin the base image by digest in production. In the China Regions, mirror it
# into your own ECR repository first and pass BASE_IMAGE=<that repository>@sha256:...
ARG BASE_IMAGE=public.ecr.aws/docker/library/python:3.12-slim
FROM --platform=linux/amd64 ${BASE_IMAGE}

ARG SCANNER_GIT_REF=unknown
ARG PIP_INDEX_URL=https://pypi.org/simple
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SCANNER_HOME=/opt/service-screener \
    SCANNER_GIT_REF=${SCANNER_GIT_REF}

WORKDIR /opt/service-screener

COPY requirements.txt ./requirements.txt
# "-e ." in requirements.txt needs setup.py; install the rest first for layer reuse.
RUN grep -v '^-e ' requirements.txt > /tmp/requirements.txt \
    && python3 -m pip install --index-url "${PIP_INDEX_URL}" -r /tmp/requirements.txt

# .dockerignore keeps credentials, local scan output and virtualenvs out of the image.
COPY . .

# The scanner writes reports, checkpoints and __fork under its work directory,
# and the scan job replaces frameworks/WA/catalog.json with the run catalog.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin screener \
    && chown -R screener:screener /opt/service-screener
USER 10001

ENTRYPOINT ["python3", "/opt/service-screener/usecases/monitoring/image/entrypoint.py"]
CMD ["scan"]
