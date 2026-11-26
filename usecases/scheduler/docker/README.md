The scheduler image is built from this repository, so the scanner in the image is the commit you check out. There is no public default image: the CDK stack requires `SCREENER_IMAGE`.

## Prerequisites
Install Docker and the AWS CLI, and create an ECR repository in the same partition and Region as the scheduler stack.

## Build and push
Run from the repository root (the build context must be the repository, not this folder):
```
## Build the image (the Dockerfile is in usecases/scheduler/docker)
docker build -f usecases/scheduler/docker/Dockerfile -t screener-scheduler .

## Push to ECR (AWS China example; use amazonaws.com in commercial Regions)
aws ecr get-login-password --region cn-north-1 | \
  docker login --username AWS --password-stdin <account>.dkr.ecr.cn-north-1.amazonaws.com.cn
docker tag screener-scheduler <account>.dkr.ecr.cn-north-1.amazonaws.com.cn/screener-scheduler:<tag>
docker push <account>.dkr.ecr.cn-north-1.amazonaws.com.cn/screener-scheduler:<tag>
```
Deploy with the pushed digest, which `docker push` prints:
```
export SCREENER_IMAGE="<account>.dkr.ecr.cn-north-1.amazonaws.com.cn/screener-scheduler@sha256:<digest>"
```

## What the image contains
- `python:3.12-slim` (override with `--build-arg BASE_IMAGE=python:3.12-slim@sha256:<digest>` to pin it), the packages in `requirements.txt`, and the repository files allowed by `.dockerignore`. Credentials, `crossAccounts.json`, local scan output and virtualenvs are excluded.
- No AWS CLI, jq or git. The entrypoint validates `CROSSACCOUNTS` and uploads results with Python and boto3.
- The scan runs as the unprivileged user `screener` (uid 10001).
