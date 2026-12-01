#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_TEMPLATE="${SCRIPT_DIR}/service-screener-role.yml"

usage() {
  cat <<'EOF'
Create or update an Organizations-managed StackSet for ServiceScreenerRole.

The script is read-only unless --apply is present. Plan mode still calls STS,
Organizations, and CloudFormation validation APIs to verify the target.

Required:
  --profile NAME                    Organization management/delegated-admin profile
  --region REGION                  StackSet control and single target Region; it selects the
                                    partition (cn-north-1/cn-northwest-1 = aws-cn, others = aws)
  --organization-id ID             Expected Organization ID (o-...)
  --source-role-arn-pattern ARN     Source role ARN pattern allowed to assume the role, normally
                                    the Identity Center operator role; repeat (up to 5) to also
                                    trust e.g. the scheduled-scan task role. An update replaces
                                    the whole list, so pass every pattern to keep
  --ou-id ID                        Target root/OU ID; repeat for multiple targets

Optional:
  --source-account-id ID            Defaults to the profile's current account
  --role-name NAME                  Default: ServiceScreenerRole
  --stack-set-name NAME             Default: ServiceScreenerRole
  --template PATH                   Default: service-screener-role.yml beside this script
  --call-as SELF|DELEGATED_ADMIN    Default: SELF
  --stack-set-action create|update  Default: create
  --instance-action create|update   Default: create
  --failure-tolerance PERCENT       Default: 10
  --max-concurrent PERCENT          Default: 25
  --activate-organizations-access   Activate trusted access before deployment; management only
  --apply                           Perform changes after validation; otherwise print the plan
  -h, --help                        Show this help

Examples:
  # Read-only validation and plan
  ./deploy-stackset.sh \
    --profile org-a-admin \
    --region cn-north-1 \
    --organization-id o-example1234 \
    --source-role-arn-pattern \
      'arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_ServiceScreenerOrgOperator_*' \
    --ou-id ou-abcd-production

  # First deployment after reviewing the plan
  ./deploy-stackset.sh <same options> --activate-organizations-access --apply

  # Apply a changed template to existing instances
  ./deploy-stackset.sh <same options> \
    --stack-set-action update --instance-action update --apply
EOF
}

fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

print_command() {
  printf '  '
  printf '%q ' "$@"
  printf '\n'
}

wait_for_operation() {
  local operation_id="$1"
  local status
  while true; do
    status="$("${AWS[@]}" cloudformation describe-stack-set-operation \
      --stack-set-name "$STACK_SET_NAME" \
      --operation-id "$operation_id" \
      --call-as "$CALL_AS" \
      --query 'StackSetOperation.Status' \
      --output text)"
    case "$status" in
      SUCCEEDED)
        printf 'StackSet operation %s succeeded.\n' "$operation_id"
        return 0
        ;;
      RUNNING|QUEUED|STOPPING)
        printf 'StackSet operation %s: %s\n' "$operation_id" "$status"
        sleep 10
        ;;
      *)
        printf 'StackSet operation %s failed with status %s.\n' "$operation_id" "$status" >&2
        "${AWS[@]}" cloudformation list-stack-set-operation-results \
          --stack-set-name "$STACK_SET_NAME" \
          --operation-id "$operation_id" \
          --call-as "$CALL_AS" \
          --output table >&2 || true
        return 1
        ;;
    esac
  done
}

PROFILE=''
REGION=''
ORGANIZATION_ID=''
SOURCE_ACCOUNT_ID=''
SOURCE_ROLE_ARN_PATTERNS=()
ROLE_NAME='ServiceScreenerRole'
STACK_SET_NAME='ServiceScreenerRole'
TEMPLATE="$DEFAULT_TEMPLATE"
CALL_AS='SELF'
STACK_SET_ACTION='create'
INSTANCE_ACTION='create'
FAILURE_TOLERANCE='10'
MAX_CONCURRENT='25'
ACTIVATE_ACCESS='false'
APPLY='false'
OU_IDS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="${2:-}"; shift 2 ;;
    --region) REGION="${2:-}"; shift 2 ;;
    --organization-id) ORGANIZATION_ID="${2:-}"; shift 2 ;;
    --source-account-id) SOURCE_ACCOUNT_ID="${2:-}"; shift 2 ;;
    --source-role-arn-pattern) SOURCE_ROLE_ARN_PATTERNS+=("${2:-}"); shift 2 ;;
    --role-name) ROLE_NAME="${2:-}"; shift 2 ;;
    --stack-set-name) STACK_SET_NAME="${2:-}"; shift 2 ;;
    --template) TEMPLATE="${2:-}"; shift 2 ;;
    --call-as) CALL_AS="${2:-}"; shift 2 ;;
    --stack-set-action) STACK_SET_ACTION="${2:-}"; shift 2 ;;
    --instance-action) INSTANCE_ACTION="${2:-}"; shift 2 ;;
    --failure-tolerance) FAILURE_TOLERANCE="${2:-}"; shift 2 ;;
    --max-concurrent) MAX_CONCURRENT="${2:-}"; shift 2 ;;
    --ou-id) OU_IDS+=("${2:-}"); shift 2 ;;
    --activate-organizations-access) ACTIVATE_ACCESS='true'; shift ;;
    --apply) APPLY='true'; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done

[[ -n "$PROFILE" ]] || fail '--profile is required'
[[ "$PROFILE" =~ ^[A-Za-z0-9_+=,.@:/-]+$ ]] || fail 'invalid --profile'
# The Region decides the partition; the role template supports aws and aws-cn only.
if [[ "$REGION" =~ ^cn-(north-1|northwest-1)$ ]]; then
  PARTITION='aws-cn'
elif [[ "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ && ! "$REGION" =~ ^(cn|us-gov|us-iso[a-z]*|eu-isoe)- ]]; then
  PARTITION='aws'
else
  fail '--region must be an AWS China Region (cn-north-1, cn-northwest-1) or a commercial AWS Region'
fi
[[ "$ORGANIZATION_ID" =~ ^o-[a-z0-9]{10,32}$ ]] || fail 'invalid --organization-id'
[[ ${#SOURCE_ROLE_ARN_PATTERNS[@]} -gt 0 ]] || fail '--source-role-arn-pattern is required'
[[ ${#SOURCE_ROLE_ARN_PATTERNS[@]} -le 5 ]] || fail 'at most 5 --source-role-arn-pattern values are allowed'
[[ "$ROLE_NAME" =~ ^[A-Za-z0-9_+=,.@-]{1,64}$ ]] || fail 'invalid --role-name'
[[ "$STACK_SET_NAME" =~ ^[A-Za-z][A-Za-z0-9-]{0,127}$ ]] || fail 'invalid --stack-set-name'
[[ "$CALL_AS" == 'SELF' || "$CALL_AS" == 'DELEGATED_ADMIN' ]] || fail 'invalid --call-as'
[[ "$STACK_SET_ACTION" == 'create' || "$STACK_SET_ACTION" == 'update' ]] || fail 'invalid --stack-set-action'
[[ "$INSTANCE_ACTION" == 'create' || "$INSTANCE_ACTION" == 'update' ]] || fail 'invalid --instance-action'
[[ "$FAILURE_TOLERANCE" =~ ^[0-9]+$ && "$FAILURE_TOLERANCE" -le 100 ]] || fail 'invalid --failure-tolerance'
[[ "$MAX_CONCURRENT" =~ ^[0-9]+$ && "$MAX_CONCURRENT" -ge 1 && "$MAX_CONCURRENT" -le 100 ]] || fail 'invalid --max-concurrent'
[[ -f "$TEMPLATE" ]] || fail "template not found: $TEMPLATE"
[[ ${#OU_IDS[@]} -gt 0 ]] || fail 'at least one --ou-id is required'
for ou_id in "${OU_IDS[@]}"; do
  [[ "$ou_id" =~ ^(r-[a-z0-9]{4,32}|ou-[a-z0-9]{4,32}-[a-z0-9]{8,32})$ ]] || fail "invalid root/OU ID: $ou_id"
done
if [[ "$ACTIVATE_ACCESS" == 'true' && "$CALL_AS" == 'DELEGATED_ADMIN' ]]; then
  fail '--activate-organizations-access must be run from the management account with --call-as SELF'
fi

AWS=(aws --profile "$PROFILE" --region "$REGION")
IDENTITY_ACCOUNT="$("${AWS[@]}" sts get-caller-identity --query Account --output text)"
IDENTITY_ARN="$("${AWS[@]}" sts get-caller-identity --query Arn --output text)"
[[ "$IDENTITY_ACCOUNT" =~ ^[0-9]{12}$ ]] || fail 'STS returned an invalid account ID'
[[ "$IDENTITY_ARN" == "arn:${PARTITION}:"* ]] || fail "profile resolved outside ${PARTITION}: $IDENTITY_ARN"

if [[ -z "$SOURCE_ACCOUNT_ID" ]]; then
  SOURCE_ACCOUNT_ID="$IDENTITY_ACCOUNT"
fi
[[ "$SOURCE_ACCOUNT_ID" =~ ^[0-9]{12}$ ]] || fail 'invalid --source-account-id'
# The patterns are the only trust narrowing below the source account, so the last path
# segment needs a literal name; only a trailing * (the SSO role suffix) is allowed. Commas
# separate the template's list values, so a pattern cannot contain one.
SOURCE_ROLE_REGEX="^arn:${PARTITION}:iam::${SOURCE_ACCOUNT_ID}:role/([A-Za-z0-9+=.@_-]+/)*[A-Za-z0-9+=.@_-]+[*]?$"
for source_role_pattern in "${SOURCE_ROLE_ARN_PATTERNS[@]}"; do
  [[ "$source_role_pattern" =~ $SOURCE_ROLE_REGEX ]] || \
    fail "--source-role-arn-pattern must name an ${PARTITION} IAM role in the source account (role/* is not allowed, no commas): ${source_role_pattern}"
done
SOURCE_ROLE_ARN_PATTERN_LIST="$(IFS=,; printf '%s' "${SOURCE_ROLE_ARN_PATTERNS[*]}")"

ACTUAL_ORGANIZATION_ID="$("${AWS[@]}" organizations describe-organization --query 'Organization.Id' --output text)"
[[ "$ACTUAL_ORGANIZATION_ID" == "$ORGANIZATION_ID" ]] || \
  fail "profile resolved to organization ${ACTUAL_ORGANIZATION_ID}, expected ${ORGANIZATION_ID}"
SOURCE_ORGANIZATION_ACCOUNT="$("${AWS[@]}" organizations describe-account \
  --account-id "$SOURCE_ACCOUNT_ID" --query 'Account.Id' --output text)"
[[ "$SOURCE_ORGANIZATION_ACCOUNT" == "$SOURCE_ACCOUNT_ID" ]] || \
  fail "source account ${SOURCE_ACCOUNT_ID} is not visible in organization ${ORGANIZATION_ID}"

printf 'Validating CloudFormation template in %s...\n' "$REGION"
"${AWS[@]}" cloudformation validate-template --template-body "file://${TEMPLATE}" >/dev/null

OU_CSV="$(IFS=,; printf '%s' "${OU_IDS[*]}")"
# JSON instead of shorthand: shorthand would split the comma-separated pattern list. Every
# value was validated above and contains no quote or backslash.
PARAMETERS="[{\"ParameterKey\":\"RoleName\",\"ParameterValue\":\"${ROLE_NAME}\"},\
{\"ParameterKey\":\"SourceAccountId\",\"ParameterValue\":\"${SOURCE_ACCOUNT_ID}\"},\
{\"ParameterKey\":\"OrganizationId\",\"ParameterValue\":\"${ORGANIZATION_ID}\"},\
{\"ParameterKey\":\"SourceRoleArnPattern\",\"ParameterValue\":\"${SOURCE_ROLE_ARN_PATTERN_LIST}\"}]"
OPERATION_PREFERENCES="FailureTolerancePercentage=${FAILURE_TOLERANCE},MaxConcurrentPercentage=${MAX_CONCURRENT}"

CREATE_STACK_SET=("${AWS[@]}" cloudformation create-stack-set
  --stack-set-name "$STACK_SET_NAME"
  --template-body "file://${TEMPLATE}"
  --permission-model SERVICE_MANAGED
  --auto-deployment 'Enabled=true,RetainStacksOnAccountRemoval=false'
  --capabilities CAPABILITY_NAMED_IAM
  --parameters "$PARAMETERS"
  --call-as "$CALL_AS"
  --tags Key=ManagedBy,Value=ServiceScreener)

UPDATE_STACK_SET=("${AWS[@]}" cloudformation update-stack-set
  --stack-set-name "$STACK_SET_NAME"
  --template-body "file://${TEMPLATE}"
  --auto-deployment 'Enabled=true,RetainStacksOnAccountRemoval=false'
  --capabilities CAPABILITY_NAMED_IAM
  --parameters "$PARAMETERS"
  --call-as "$CALL_AS"
  --operation-preferences "$OPERATION_PREFERENCES"
  --query OperationId
  --output text)

STACK_INSTANCES=("${AWS[@]}" cloudformation "${INSTANCE_ACTION}-stack-instances"
  --stack-set-name "$STACK_SET_NAME"
  --deployment-targets "OrganizationalUnitIds=${OU_CSV}"
  --regions "$REGION"
  --operation-preferences "$OPERATION_PREFERENCES"
  --call-as "$CALL_AS"
  --query OperationId
  --output text)

printf '\nValidated deployment plan\n'
printf '  Caller:       %s\n' "$IDENTITY_ARN"
printf '  Organization: %s\n' "$ORGANIZATION_ID"
printf '  Source acct:  %s\n' "$SOURCE_ACCOUNT_ID"
for source_role_pattern in "${SOURCE_ROLE_ARN_PATTERNS[@]}"; do
  printf '  Source role:  %s\n' "$source_role_pattern"
done
printf '  StackSet:     %s (%s)\n' "$STACK_SET_NAME" "$STACK_SET_ACTION"
printf '  Role:         %s\n' "$ROLE_NAME"
printf '  Target OUs:   %s\n' "$OU_CSV"
printf '  Target Region: %s (one Region only because IAM is global)\n' "$REGION"
printf '  Instances:    %s\n' "$INSTANCE_ACTION"
printf '  Auto deploy:  enabled; remove stack when account leaves target OU\n'

if [[ "$ACTIVATE_ACCESS" == 'true' ]]; then
  printf '  Trusted access: activate before deployment\n'
fi
printf '\nCommands that would change AWS:\n'
if [[ "$ACTIVATE_ACCESS" == 'true' ]]; then
  print_command "${AWS[@]}" cloudformation activate-organizations-access
fi
if [[ "$STACK_SET_ACTION" == 'create' ]]; then
  print_command "${CREATE_STACK_SET[@]}"
else
  print_command "${UPDATE_STACK_SET[@]}"
fi
print_command "${STACK_INSTANCES[@]}"

if [[ "$APPLY" != 'true' ]]; then
  printf '\nPlan only. Re-run with --apply after review. No AWS resources were changed.\n'
  exit 0
fi

printf '\nApplying approved StackSet changes...\n'
if [[ "$ACTIVATE_ACCESS" == 'true' ]]; then
  "${AWS[@]}" cloudformation activate-organizations-access >/dev/null
else
  ACCESS_STATUS="$("${AWS[@]}" cloudformation describe-organizations-access --query Status --output text)"
  [[ "$ACCESS_STATUS" == 'ENABLED' ]] || fail 'StackSets Organizations access is not enabled; review and add --activate-organizations-access'
fi

if [[ "$STACK_SET_ACTION" == 'create' ]]; then
  "${CREATE_STACK_SET[@]}" >/dev/null
else
  UPDATE_OPERATION_ID="$("${UPDATE_STACK_SET[@]}")"
  wait_for_operation "$UPDATE_OPERATION_ID"
fi

INSTANCE_OPERATION_ID="$("${STACK_INSTANCES[@]}")"
wait_for_operation "$INSTANCE_OPERATION_ID"

printf '\nDeployment completed. Verify failed/drifted instances before scanning:\n'
print_command "${AWS[@]}" cloudformation list-stack-instances --stack-set-name "$STACK_SET_NAME" --call-as "$CALL_AS"
