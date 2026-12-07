"""deploy.sh / deploy_mcp.sh phase 2 flow, run against stub ``aws``, ``npx`` and ``python3`` executables.

Nothing here reaches AWS: the stubs record every call in ``calls.log`` and keep the Findings table's index list
in ``indexes.txt`` (npx deploys of GSI steps 1/2/3 change it the way CloudFormation would).
"""
import os
import subprocess
from pathlib import Path

import pytest

MONITORING = Path(__file__).resolve().parents[1]

AWS = r'''#!/bin/bash
echo "aws $*" >> "$STUB_DIR/calls.log"
case "$1 $2" in
  "cloudformation describe-stacks")
    key="$(echo "$*" | sed -n "s/.*OutputKey=='\([A-Za-z]*\)'.*/\1/p")"; echo "val-$key" ;;
  "dynamodb describe-table")
    if [[ "$*" == *"IndexStatus"* ]]; then cat "$STUB_DIR/pending.txt" 2>/dev/null || true
    else cat "$STUB_DIR/indexes.txt"; fi ;;
  "s3api head-object") echo "${STUB_VERSION_ID-ver123}" ;;
  "iam get-role") [[ -n "${STUB_ROLE_ARN:-}" ]] && echo "$STUB_ROLE_ARN" || exit 254 ;;
esac
exit 0
'''
NPX = r'''#!/bin/bash
echo "npx stack=$4 stage=${MONITORING_STAGE:-} step=${MONITORING_GSI_STEP:-} v2=${MONITORING_ACCOUNT_INDEX_V2:-} readers=${REPORT_READER_ARNS:-} findings=${MCP_FINDINGS_TABLE:-} invokers=${MCP_INVOKER_ARNS:-} version=${MCP_CODE_VERSION_ID:-} bucket=${MCP_CODE_BUCKET:-} key=${MCP_CODE_KEY:-}" >> "$STUB_DIR/calls.log"
[[ "${STUB_FAIL_AUDIT:-}" == 1 && "$4" == *McpAudit ]] && exit 1
idx="$STUB_DIR/indexes.txt"
add() { grep -q "$1" "$idx" || printf '\t%s' "$1" >> "$idx"; }
case "${MONITORING_GSI_STEP:-}" in
  1) add ByCheck ;;
  2) add ByCheck; add ByAccountV2 ;;
  3) printf 'ByCheck\tByAccountV2' > "$idx" ;;
esac
exit 0
'''
PYTHON = r'''#!/bin/bash
echo "python3 $*" >> "$STUB_DIR/calls.log"
case "$1" in
  *build.py) mkdir -p "$3"; echo zip > "$3/service-screener-monitor-mcp.zip"; echo "$3/service-screener-monitor-mcp.zip (3 bytes)" ;;
  *backfill_check_key.py) echo "scanned=1 updated=0 skipped=0" ;;
esac
'''


def run(tmp_path, indexes='ByAccount', **env_extra):
    stubs = tmp_path / 'bin'
    stubs.mkdir()
    for name, body in (('aws', AWS), ('npx', NPX), ('python3', PYTHON)):
        (stubs / name).write_text(body)
        (stubs / name).chmod(0o755)
    (tmp_path / 'indexes.txt').write_text(indexes)
    env_extra = dict({'MCP_INVOKER_ARNS': 'arn:aws-cn:iam::123456789012:role/Reader'}, **env_extra)
    env = dict(os.environ, STUB_DIR=str(tmp_path), PATH='{}:{}'.format(stubs, os.environ['PATH']), HERE=str(MONITORING),
               REGION='cn-north-1', SOURCE_BUCKET='source-bucket', CONFIG_WRITER_ARNS='arn:aws-cn:iam::123456789012:role/Admin',
               MCP_POLL_SECONDS='0', **env_extra)
    script = '''set -euo pipefail
output() { aws cloudformation describe-stacks --stack-name "$1" \\
  --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text; }
source "%s/deploy_mcp.sh"
deploy_mcp
''' % MONITORING
    result = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=60)
    calls = (tmp_path / 'calls.log').read_text().splitlines() if (tmp_path / 'calls.log').exists() else []
    return result, calls


def npx_calls(calls):
    return [c for c in calls if c.startswith('npx')]


def test_scripts_are_valid_bash():
    for name in ('deploy.sh', 'deploy_mcp.sh'):
        subprocess.run(['bash', '-n', str(MONITORING / name)], check=True)


def test_phase_2_is_off_by_default():
    text = (MONITORING / 'deploy.sh').read_text()
    assert '"${DEPLOY_MCP:-false}" == "true"' in text and 'source "$HERE/deploy_mcp.sh"' in text


def test_full_flow_order_and_arguments(tmp_path):
    result, calls = run(tmp_path, STUB_ROLE_ARN='arn:aws-cn:iam::123456789012:role/ServiceScreenerMonitorMcpRuntime')
    assert result.returncode == 0, result.stderr
    deploys = [(c.split()[1], c.split()[2], c.split()[3]) for c in npx_calls(calls)]
    assert deploys == [
        ('stack=ServiceScreenerMonitoring', 'stage=', 'step=1'), ('stack=ServiceScreenerMonitoring', 'stage=', 'step=2'),
        ('stack=ServiceScreenerMonitoring', 'stage=', 'step=2'), ('stack=ServiceScreenerMonitoring', 'stage=', 'step=3'),
        ('stack=ServiceScreenerMonitoringMcp', 'stage=mcp', 'step='),
        ('stack=ServiceScreenerMonitoringMcpAudit', 'stage=mcp', 'step='),
        ('stack=ServiceScreenerMonitoring', 'stage=', 'step=')]
    steps = npx_calls(calls)
    assert 'v2= ' in steps[1] and 'v2=true' in steps[2] and 'v2=true' in steps[3]  # 2a without, 2b and 3 with
    assert any(c.startswith('python3') and 'backfill_check_key.py' in c and '--table val-OutFindingsTable' in c for c in calls)
    mcp = steps[4]
    assert 'version=ver123' in mcp and 'bucket=source-bucket' in mcp and 'key=mcp/service-screener-monitor-mcp.zip' in mcp
    assert 'findings=val-OutFindingsTable' in mcp and 'invokers=arn:aws-cn:iam::123456789012:role/Reader' in mcp
    # the final monitoring deployment keeps the user's readers and adds the MCP role
    assert 'readers=arn:aws-cn:iam::123456789012:role/Admin,arn:aws-cn:iam::123456789012:role/ServiceScreenerMonitorMcpRuntime ' \
        in steps[-1]
    assert (tmp_path / 'indexes.txt').read_text().split() == ['ByCheck', 'ByAccountV2']


def test_existing_indexes_are_skipped(tmp_path):
    result, calls = run(tmp_path, indexes='ByCheck\tByAccountV2')
    assert result.returncode == 0, result.stderr
    steps = [c.split()[3] for c in npx_calls(calls) if 'stage=mcp' not in c]
    assert steps == ['step=2', 'step=']  # only 2b and the final redeploy
    assert 'ByAccount is already gone' in result.stdout


def test_reader_arns_default_to_config_writers_without_role(tmp_path):
    result, calls = run(tmp_path)
    assert result.returncode == 0
    assert 'readers=arn:aws-cn:iam::123456789012:role/Admin ' in npx_calls(calls)[-1]


def test_audit_failure_only_warns(tmp_path):
    result, calls = run(tmp_path, STUB_FAIL_AUDIT='1')
    assert result.returncode == 0
    assert 'NOT audited' in result.stderr
    assert npx_calls(calls)[-1].startswith('npx stack=ServiceScreenerMonitoring ')


def test_invokers_are_required(tmp_path):
    result, calls = run(tmp_path, MCP_INVOKER_ARNS='')
    assert result.returncode != 0 and 'MCP_INVOKER_ARNS is required' in result.stderr
    assert npx_calls(calls) == []


def test_missing_version_id_fails_before_deploying_runtime(tmp_path):
    result, calls = run(tmp_path, STUB_VERSION_ID='None')
    assert result.returncode != 0 and 'versioning' in result.stderr
    assert not any('stage=mcp' in c for c in npx_calls(calls))
