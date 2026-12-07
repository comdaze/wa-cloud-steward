# Validator Lambda image (design 6.3): cfn-lint + cfn-guard. Build context: usecases/monitoring/remediation/validator.
# cfn-guard 3.4.0 (aarch64) is downloaded to a file and verified against a pinned sha256 before it is unpacked.
FROM public.ecr.aws/lambda/python:3.12-arm64
ARG CFN_GUARD_VERSION=3.4.0
ARG CFN_GUARD_SHA256=81493294293c2c2378d9e8b057367c7cd2e3acf9e2a3af67ef5e26be3c298385
RUN dnf install -y tar gzip && dnf clean all
RUN curl -fsSL -o /tmp/g.tgz "https://github.com/aws-cloudformation/cloudformation-guard/releases/download/${CFN_GUARD_VERSION}/cfn-guard-v3-aarch64-ubuntu-latest.tar.gz"
RUN echo "${CFN_GUARD_SHA256}  /tmp/g.tgz" > /tmp/g.sha && sha256sum -c /tmp/g.sha
RUN mkdir -p /opt/cfn-guard && tar -xzf /tmp/g.tgz -C /tmp && cp /tmp/cfn-guard-v3-aarch64-ubuntu-latest/cfn-guard /opt/cfn-guard/cfn-guard && rm -rf /tmp/g.tgz /tmp/g.sha /tmp/cfn-guard-v3-aarch64-ubuntu-latest
COPY requirements.txt ${LAMBDA_TASK_ROOT}/
RUN pip install --no-cache-dir -r requirements.txt
COPY handler.py rules.guard ${LAMBDA_TASK_ROOT}/
CMD ["handler.handler"]
