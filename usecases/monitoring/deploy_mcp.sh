# Phase 2 (read-only MCP server) deployment steps, sourced by deploy.sh when DEPLOY_MCP=true.
# Design: docs/design/monitoring-phase2.zh-CN.md section 9 and 10.
#
# Expects from deploy.sh: HERE, REGION, SOURCE_BUCKET, SCANNER_IMAGE (exported), output(), and the phase 1
# environment (ORGANIZATION_ID, CONFIG_WRITER_ARNS, ...). Run from the CDK app directory.
# Required: MCP_INVOKER_ARNS  comma-separated IAM role/user ARN patterns allowed to invoke the Runtime
# Optional: MCP_CREATE_AUDIT_TRAIL (true), MCP_LOG_RETENTION_DAYS (365), KMS_KEY_ARN,
#           MCP_BUILD_SKIP_DEPS=true (build.py --skip-deps, test builds only)
# Every step is idempotent: an existing index is not re-added, a finished backfill reports updated=0.

MCP_ROLE_NAME="ServiceScreenerMonitorMcpRuntime"
MCP_MON_STACK="${STACK_NAME:-ServiceScreenerMonitoring}"
MCP_STACK="${MCP_STACK_NAME:-ServiceScreenerMonitoringMcp}"
MCP_AUDIT="ServiceScreenerMonitoringMcpAudit"
MCP_ZIP_KEY="mcp/service-screener-monitor-mcp.zip"
MCP_USER_READERS="${REPORT_READER_ARNS:-${CONFIG_WRITER_ARNS:-}}"

mcp_has_index() {  # <table> <index>
  aws dynamodb describe-table --table-name "$1" --query 'Table.GlobalSecondaryIndexes[].IndexName' --output text \
    | tr '\t' '\n' | grep -qx "$2"
}

mcp_wait_indexes_active() {  # <table>
  local pending
  while true; do
    pending="$(aws dynamodb describe-table --table-name "$1" \
      --query 'Table.GlobalSecondaryIndexes[?IndexStatus!=`ACTIVE`].IndexName' --output text)"
    [[ -z "$pending" || "$pending" == "None" ]] && return 0
    echo "waiting for indexes: $pending"
    sleep "${MCP_POLL_SECONDS:-30}"
  done
}

# REPORT_READER_ARNS for the monitoring stack: the user's list plus the MCP execution role once it exists.
mcp_reader_arns() {
  local role_arn
  role_arn="$(aws iam get-role --role-name "$MCP_ROLE_NAME" --query Role.Arn --output text 2>/dev/null || true)"
  if [[ -n "$role_arn" && "$role_arn" != "None" && ",$MCP_USER_READERS," != *",$role_arn,"* ]]; then
    echo "$MCP_USER_READERS,$role_arn"
  else
    echo "$MCP_USER_READERS"
  fi
}

mcp_deploy_monitoring() {  # extra environment (MONITORING_GSI_STEP, ...) comes from the caller
  REPORT_READER_ARNS="$(mcp_reader_arns)" npx --yes aws-cdk@2 deploy "$MCP_MON_STACK" --require-approval never
}

mcp_backfill_done() {  # <table>: run the backfill until it reports updated=0, then once more to confirm
  local out
  while true; do
    out="$(python3 "$HERE/scripts/backfill_check_key.py" --table "$1" --region "$REGION")"
    echo "$out"
    [[ "$out" == *"updated=0 "* ]] && break
  done
  out="$(python3 "$HERE/scripts/backfill_check_key.py" --table "$1" --region "$REGION")"
  echo "$out"
  if [[ "$out" != *"updated=0 "* ]]; then
    echo "error: backfill_check_key.py still updates items; stop and investigate" >&2
    return 1
  fi
}

mcp_gsi_migration() {
  local table="$1"
  echo "== 5a GSI step 1: ByCheck + backfill"
  if ! mcp_has_index "$table" ByCheck; then
    MONITORING_GSI_STEP=1 mcp_deploy_monitoring
  fi
  mcp_wait_indexes_active "$table"
  mcp_backfill_done "$table"

  echo "== 5b GSI step 2a: ByAccountV2"
  if ! mcp_has_index "$table" ByAccountV2; then
    MONITORING_GSI_STEP=2 mcp_deploy_monitoring
  fi
  mcp_wait_indexes_active "$table"

  echo "== 5c GSI step 2b: account_states() reads ByAccountV2"
  MONITORING_GSI_STEP=2 MONITORING_ACCOUNT_INDEX_V2=true mcp_deploy_monitoring

  echo "== 5d GSI step 3: drop ByAccount"
  if mcp_has_index "$table" ByAccount; then
    MONITORING_GSI_STEP=3 MONITORING_ACCOUNT_INDEX_V2=true mcp_deploy_monitoring
    mcp_wait_indexes_active "$table"
  else
    echo "ByAccount is already gone"
  fi
}

mcp_build_and_upload() {
  : "${SOURCE_BUCKET:?SOURCE_BUCKET is required}"
  local scratch line zip
  scratch="$(mktemp -d)"
  local args=(--out "$scratch")
  [[ "${MCP_BUILD_SKIP_DEPS:-false}" == "true" ]] && args+=(--skip-deps)
  line="$(python3 "$HERE/mcp/build.py" "${args[@]}" | tail -n 1)"   # "<zip path> (<n> bytes)"
  zip="${line% (*}"
  [[ -f "$zip" ]] || { echo "error: build.py did not produce a zip: $line" >&2; return 1; }
  aws s3 cp "$zip" "s3://$SOURCE_BUCKET/$MCP_ZIP_KEY" --only-show-errors
  MCP_CODE_BUCKET="$SOURCE_BUCKET"
  MCP_CODE_KEY="$MCP_ZIP_KEY"
  MCP_CODE_VERSION_ID="$(aws s3api head-object --bucket "$SOURCE_BUCKET" --key "$MCP_ZIP_KEY" \
    --query VersionId --output text)"
  if [[ -z "$MCP_CODE_VERSION_ID" || "$MCP_CODE_VERSION_ID" == "None" ]]; then
    echo "error: no VersionId for s3://$SOURCE_BUCKET/$MCP_ZIP_KEY (is bucket versioning on?)" >&2
    return 1
  fi
  echo "MCP code package s3://$SOURCE_BUCKET/$MCP_ZIP_KEY version $MCP_CODE_VERSION_ID"
}

# Environment of the MONITORING_STAGE=mcp CDK app, taken from the monitoring stack outputs.
mcp_export_env() {
  export MONITORING_STAGE=mcp MCP_INVOKER_ARNS MCP_CODE_BUCKET MCP_CODE_KEY MCP_CODE_VERSION_ID
  export MCP_REPORT_BUCKET="$(output "$MCP_MON_STACK" OutBucket)"
  export MCP_PLANS_TABLE="$(output "$MCP_MON_STACK" OutPlansTable)"
  export MCP_RUNS_TABLE="$(output "$MCP_MON_STACK" OutRunsTable)"
  export MCP_FINDINGS_TABLE="$(output "$MCP_MON_STACK" OutFindingsTable)"
  export MCP_TREND_TABLE="$(output "$MCP_MON_STACK" OutTrendTable)"
  export MCP_EXCEPTIONS_TABLE="$(output "$MCP_MON_STACK" OutExceptionsTable)"
}

deploy_mcp() {
  : "${MCP_INVOKER_ARNS:?MCP_INVOKER_ARNS is required when DEPLOY_MCP=true}"
  mcp_gsi_migration "$(output "$MCP_MON_STACK" OutFindingsTable)"

  echo "== 6 MCP package"
  mcp_build_and_upload

  echo "== 7 MCP Runtime stack"
  MCP_AUDIT_STATUS="skipped (MCP_CREATE_AUDIT_TRAIL=false)"
  (mcp_export_env; npx --yes aws-cdk@2 deploy "$MCP_STACK" --require-approval never)
  if [[ "${MCP_CREATE_AUDIT_TRAIL:-true}" != "false" ]]; then
    # A rejected advanced selector must not roll back the Runtime: the audit trail is its own stack.
    if (mcp_export_env; npx --yes aws-cdk@2 deploy "$MCP_AUDIT" --require-approval never); then
      MCP_AUDIT_STATUS="enabled"
    else
      MCP_AUDIT_STATUS="FAILED: MCP calls are NOT audited by CloudTrail in this account"
      echo "warning: $MCP_AUDIT_STATUS" >&2
    fi
  fi

  echo "== 8 let the MCP execution role read reports (REPORT_READER_ARNS)"
  mcp_deploy_monitoring
  echo "MCP Runtime: $(output "$MCP_STACK" OutRuntimeArn)"
}
