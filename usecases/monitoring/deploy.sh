#!/usr/bin/env bash
# Deploy the continuous-monitoring stack into the current AWS account and Region (design 10).
#
# Order: ECR + CodeBuild -> build the scan image from SCANNER_GIT_REF -> monitoring stack with the
# image digest -> the deployment (management) account's ServiceScreenerRole stack.
#
# Required environment:
#   ORGANIZATION_ID        o-xxxxxxxxxx
#   CONFIG_WRITER_ARNS     comma-separated IAM role/user ARNs allowed to write plans and exceptions
#   ALLOWED_EMAIL_DOMAINS  e.g. example.com
# Optional:
#   SCANNER_GIT_REF        commit to build (default: git rev-parse HEAD; the tree must be clean)
#   REPORT_READER_ARNS     who may open reports in the bucket (default: CONFIG_WRITER_ARNS)
#   MAX_VCPUS (16), KMS_KEY_ARN, VPC_ID + SUBNET_IDS (+ SUBNETS_ARE_PUBLIC=false), LOG_RETENTION_DAYS
#   BASE_IMAGE, PIP_INDEX_URL  scan image build inputs (China: an ECR mirror of python:3.12-slim, a PyPI mirror)
#   DEPLOY_MANAGEMENT_ROLE=false  skip the ServiceScreenerRole stack in this account
#   ROLE_SOURCE_PATTERNS   extra source role patterns kept in that stack (e.g. the Identity Center operator role)
#   DEPLOY_MCP=true        also run phase 2 (deploy_mcp.sh): GSI migration 1 -> 2a -> 2b -> 3, MCP package upload,
#                          the MCP Runtime stack, then the monitoring stack again with the MCP role in
#                          REPORT_READER_ARNS. Needs MCP_INVOKER_ARNS; see deploy_mcp.sh for the rest.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY="$(cd "$HERE/../.." && pwd)"
INFRA="$HERE/src/infra"
: "${ORGANIZATION_ID:?ORGANIZATION_ID is required}"
: "${CONFIG_WRITER_ARNS:?CONFIG_WRITER_ARNS is required}"
: "${ALLOWED_EMAIL_DOMAINS:?ALLOWED_EMAIL_DOMAINS is required}"

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region || true)}}"
: "${REGION:?set AWS_REGION}"
export AWS_REGION="$REGION" CDK_DEFAULT_REGION="$REGION"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
PARTITION="$(aws sts get-caller-identity --query Arn --output text | cut -d: -f2)"
export CDK_DEFAULT_ACCOUNT="$ACCOUNT"

if [[ -z "${SCANNER_GIT_REF:-}" ]]; then
  if [[ -n "$(git -C "$REPOSITORY" status --porcelain)" ]]; then
    echo "error: the working tree has uncommitted changes; commit them or set SCANNER_GIT_REF" >&2
    exit 1
  fi
  SCANNER_GIT_REF="$(git -C "$REPOSITORY" rev-parse HEAD)"
fi
SCANNER_GIT_REF="$(git -C "$REPOSITORY" rev-parse --verify "${SCANNER_GIT_REF}^{commit}")"
export SCANNER_GIT_REF
echo "Account $ACCOUNT ($PARTITION), Region $REGION, scanner commit $SCANNER_GIT_REF"

cd "$INFRA"
if python3 -c 'import aws_cdk, constructs' 2>/dev/null; then
  :  # CDK libraries already installed (for example a uv-managed virtualenv without pip)
else
  python3 -m pip install -q -r requirements.txt
fi

output() { aws cloudformation describe-stacks --stack-name "$1" \
  --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text; }

echo "== 1/4 image repository and build project"
MONITORING_STAGE=image npx --yes aws-cdk@2 deploy ServiceScreenerMonitoringImage --require-approval never
REPO_NAME="$(output ServiceScreenerMonitoringImage RepositoryName)"
REPO_URI="$(output ServiceScreenerMonitoringImage RepositoryUri)"
PROJECT="$(output ServiceScreenerMonitoringImage BuildProject)"
SOURCE_BUCKET="$(output ServiceScreenerMonitoringImage BuildSourceBucket)"

echo "== 2/4 scan image for $SCANNER_GIT_REF"
if ! aws ecr describe-images --repository-name "$REPO_NAME" --image-ids imageTag="$SCANNER_GIT_REF" >/dev/null 2>&1; then
  ARCHIVE="$(mktemp -d)/scanner.zip"
  git -C "$REPOSITORY" archive --format=zip -o "$ARCHIVE" "$SCANNER_GIT_REF"
  aws s3 cp "$ARCHIVE" "s3://$SOURCE_BUCKET/source/scanner.zip" --only-show-errors
  OVERRIDES=(name=SCANNER_GIT_REF,value="$SCANNER_GIT_REF")
  [[ -n "${BASE_IMAGE:-}" ]] && OVERRIDES+=(name=BASE_IMAGE,value="$BASE_IMAGE")
  [[ -n "${PIP_INDEX_URL:-}" ]] && OVERRIDES+=(name=PIP_INDEX_URL,value="$PIP_INDEX_URL")
  BUILD_ID="$(aws codebuild start-build --project-name "$PROJECT" \
    --environment-variables-override "${OVERRIDES[@]}" --query build.id --output text)"
  echo "CodeBuild $BUILD_ID"
  while true; do
    STATUS="$(aws codebuild batch-get-builds --ids "$BUILD_ID" --query 'builds[0].buildStatus' --output text)"
    [[ "$STATUS" != "IN_PROGRESS" ]] && break
    sleep 20
  done
  if [[ "$STATUS" != "SUCCEEDED" ]]; then
    echo "error: image build $BUILD_ID ended $STATUS; see its CloudWatch log" >&2
    exit 1
  fi
fi
DIGEST="$(aws ecr describe-images --repository-name "$REPO_NAME" --image-ids imageTag="$SCANNER_GIT_REF" \
  --query 'imageDetails[0].imageDigest' --output text)"
export SCANNER_IMAGE="$REPO_URI@$DIGEST"
echo "Image $SCANNER_IMAGE"

echo "== 3/4 monitoring stack"
npx --yes aws-cdk@2 deploy "${STACK_NAME:-ServiceScreenerMonitoring}" --require-approval never
TASK_ROLE_ARN="$(output "${STACK_NAME:-ServiceScreenerMonitoring}" OutScanTaskRoleArn)"

echo "== 3b audit trail for plan and exception writes"
AUDIT_STATUS="skipped (CONFIG_AUDIT_TRAIL=false)"
if [[ "${CONFIG_AUDIT_TRAIL:-true}" != "false" ]]; then
  export AUDIT_TABLE_ARNS="$(output "${STACK_NAME:-ServiceScreenerMonitoring}" OutPlansTableArn),$(output "${STACK_NAME:-ServiceScreenerMonitoring}" OutExceptionsTableArn)"
  if MONITORING_STAGE=audit npx --yes aws-cdk@2 deploy ServiceScreenerMonitoringAudit --require-approval never; then
    AUDIT_STATUS="enabled"
  else
    # Some accounts reject DynamoDB data event selectors; the monitoring stack stays deployed.
    AUDIT_STATUS="FAILED: plan and exception writes are NOT audited by CloudTrail in this account"
    echo "warning: $AUDIT_STATUS" >&2
  fi
fi

echo "== 4/4 ServiceScreenerRole in this account"
if [[ "${DEPLOY_MANAGEMENT_ROLE:-true}" == "true" ]]; then
  PATTERNS="$TASK_ROLE_ARN"
  [[ -n "${ROLE_SOURCE_PATTERNS:-}" ]] && PATTERNS="$PATTERNS,$ROLE_SOURCE_PATTERNS"
  aws cloudformation deploy --stack-name ServiceScreenerRole-Monitoring \
    --template-file "$REPOSITORY/usecases/organization-scan/service-screener-role.yml" \
    --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset \
    --parameter-overrides RoleName=ServiceScreenerRole SourceAccountId="$ACCOUNT" \
      OrganizationId="$ORGANIZATION_ID" "SourceRoleArnPattern=$PATTERNS"
else
  echo "skipped (DEPLOY_MANAGEMENT_ROLE=false)"
fi

MCP_STATUS="skipped (DEPLOY_MCP is not true)"
if [[ "${DEPLOY_MCP:-false}" == "true" ]]; then
  source "$HERE/deploy_mcp.sh"
  deploy_mcp
  MCP_STATUS="deployed; audit trail: $MCP_AUDIT_STATUS"
fi

cat <<EOF

Done. Config-write audit trail: $AUDIT_STATUS
MCP server: $MCP_STATUS
Next steps:
  1. Member accounts: update the ServiceScreenerRole StackSet so SourceRoleArnPattern also contains
       $TASK_ROLE_ARN
     (keep the Identity Center operator pattern; see usecases/organization-scan/README.zh-CN.md).
  2. Webhooks: store each channel as a secret named service-screener-monitor/webhook/<name>.
  3. Add a plan:  python3 $HERE/scripts/monitor.py plan put $HERE/scripts/examples/plan.org-china.json
  4. Run it now:  python3 $HERE/scripts/monitor.py run trigger <plan_id>
EOF
