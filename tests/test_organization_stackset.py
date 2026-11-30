import json
import os
import re
import subprocess
from pathlib import Path
import pytest


ROOT = Path(__file__).resolve().parent.parent
USECASE = ROOT / 'usecases' / 'organization-scan'
GUIDE = USECASE / 'README.zh-CN.md'
TEMPLATE = USECASE / 'service-screener-role.yml'
GUARD_RULES = USECASE / 'service-screener-role.guard'
DEPLOY = USECASE / 'deploy-stackset.sh'
DISCOVERY = ROOT / 'skills' / 'aws-service-screener' / 'scripts' / '_org_discovery.py'


def test_member_role_template_is_partition_aware_and_least_privilege():
    template = TEMPLATE.read_text(encoding='utf-8')

    assert 'AWSAgentToolkit: aws-cloudformation@3' in template
    assert 'arn:${AWS::Partition}:iam::aws:policy/ReadOnlyAccess' in template
    assert 'aws:PrincipalArn: !Ref SourceRoleArnPattern' in template
    assert 'aws:PrincipalOrgID: !Ref OrganizationId' in template
    assert 'cloudformation:CreateStack' in template
    assert 'cloudformation:DeleteStack' in template
    assert 'stack/ssv2-*/*' in template
    assert 'AdministratorAccess' not in template
    assert re.search(r'^\s*- iam:PassRole\s*$', template, re.MULTILINE) is None
    # The only statement on every resource is the data-read Deny.
    allows = template.split('        - PolicyName: ServiceScreenerDenyDataReads', 1)[0]
    assert "Resource: '*'" not in allows
    assert 'Effect: Deny' in template and '- s3:GetObject' in template
    assert 'arn:aws:iam::' not in template


def test_guard_rules_cover_trust_read_only_and_marker_boundaries():
    rules = GUARD_RULES.read_text(encoding='utf-8')

    assert 'trust_is_source_role_and_organization_scoped' in rules
    assert 'managed_access_is_partition_aware_read_only' in rules
    assert 'marker_stack_writes_are_exact_and_account_local' in rules
    assert "'cloudformation:CreateStack'" in rules
    assert "'cloudformation:DeleteStack'" in rules
    assert "'iam:PassRole'" not in rules


def test_guide_documents_role_chaining_refresh_and_legacy_limit():
    guide = GUIDE.read_text(encoding='utf-8')

    assert '一小时角色会话与长时间扫描' in guide
    assert 'refreshable credential provider' in guide
    assert '不提前 Assume 任何成员账号' in guide
    assert 'run_org_scan.py' in guide
    assert '--resume-batch' in guide
    assert '旧 `--crossAccounts 1` 模式的限制' in guide
    assert '临时凭证不会写入' in guide
    assert 'CI/CD OIDC' in guide


def test_deployment_script_has_valid_shell_syntax_and_safe_default():
    syntax = subprocess.run(
        ['bash', '-n', str(DEPLOY)], capture_output=True, text=True
    )
    assert syntax.returncode == 0, syntax.stderr

    help_result = subprocess.run(
        [str(DEPLOY), '--help'], capture_output=True, text=True
    )
    assert help_result.returncode == 0
    assert 'read-only unless --apply is present' in help_result.stdout


def test_plan_mode_calls_only_read_only_aws_operations(tmp_path):
    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    calls = tmp_path / 'aws-calls.txt'
    fake_aws = fake_bin / 'aws'
    fake_aws.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "$FAKE_AWS_CALLS"
case "$*" in
  *"sts get-caller-identity --query Account"*) printf '111122223333\\n' ;;
  *"sts get-caller-identity --query Arn"*) printf 'arn:aws-cn:sts::111122223333:assumed-role/AWSReservedSSO_ServiceScreenerOrgOperator_abcd/session\\n' ;;
  *"organizations describe-organization"*) printf 'o-example1234\\n' ;;
  *"organizations describe-account --account-id 111122223333"*) printf '111122223333\\n' ;;
  *"cloudformation validate-template"*) printf '{}\\n' ;;
  *) printf 'unexpected fake AWS call: %s\\n' "$*" >&2; exit 90 ;;
esac
""",
        encoding='utf-8',
    )
    fake_aws.chmod(0o755)
    environment = os.environ.copy()
    environment['PATH'] = '{}:{}'.format(fake_bin, environment['PATH'])
    environment['FAKE_AWS_CALLS'] = str(calls)

    completed = subprocess.run(
        [
            str(DEPLOY),
            '--profile', 'org-a-screener',
            '--region', 'cn-north-1',
            '--organization-id', 'o-example1234',
            '--source-role-arn-pattern',
            'arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/'
            'AWSReservedSSO_ServiceScreenerOrgOperator_*',
            '--ou-id', 'ou-abcd-12345678',
        ],
        cwd=str(ROOT),
        env=environment,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    assert 'Plan only' in completed.stdout
    recorded = calls.read_text(encoding='utf-8')
    assert 'sts get-caller-identity' in recorded
    assert 'organizations describe-organization' in recorded
    assert 'organizations describe-account --account-id 111122223333' in recorded
    assert 'cloudformation validate-template' in recorded
    assert 'create-stack-set' not in recorded
    assert 'create-stack-instances' not in recorded
    assert 'activate-organizations-access' not in recorded


def test_organization_initializer_has_one_canonical_location():
    assert not (ROOT / 'organizationAccountsInit.py').exists()
    assert (ROOT / 'scripts' / 'organizationAccountsInit.py').is_file()


# --- The deployer works in both partitions it supports (aws, aws-cn) ---

DEPLOY_SCRIPT = Path(__file__).resolve().parent.parent / 'usecases' / 'organization-scan' / 'deploy-stackset.sh'


def _plan(tmp_path, region, caller_arn, source_role):
    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir(exist_ok=True)
    fake_aws = fake_bin / 'aws'
    fake_aws.write_text(
        '#!/usr/bin/env bash\n'
        'case "$*" in\n'
        '  *"sts get-caller-identity --query Account"*) printf "111122223333\\n" ;;\n'
        '  *"sts get-caller-identity --query Arn"*) printf "%s\\n" "' + caller_arn + '" ;;\n'
        '  *"organizations describe-organization"*) printf "o-example1234\\n" ;;\n'
        '  *"organizations describe-account"*) printf "111122223333\\n" ;;\n'
        '  *"cloudformation validate-template"*) printf "{}\\n" ;;\n'
        '  *) printf "unexpected fake AWS call: %s\\n" "$*" >&2; exit 90 ;;\n'
        'esac\n', encoding='utf-8')
    fake_aws.chmod(0o755)
    environment = os.environ.copy()
    environment['PATH'] = '{}:{}'.format(fake_bin, environment['PATH'])
    return subprocess.run(
        [str(DEPLOY_SCRIPT), '--profile', 'org-admin', '--region', region,
         '--organization-id', 'o-example1234', '--source-role-arn-pattern', source_role, '--ou-id', 'r-ab12'],
        env=environment, capture_output=True, text=True)


def test_deployer_plans_a_commercial_organization(tmp_path):
    completed = _plan(tmp_path, 'us-east-1', 'arn:aws:sts::111122223333:assumed-role/Admin/s',
                      'arn:aws:iam::111122223333:role/ScannerSource')
    assert completed.returncode == 0, completed.stderr
    assert 'Plan only' in completed.stdout and 'No AWS resources were changed' in completed.stdout


def test_deployer_still_plans_a_china_organization(tmp_path):
    completed = _plan(tmp_path, 'cn-north-1', 'arn:aws-cn:sts::111122223333:assumed-role/Admin/s',
                      'arn:aws-cn:iam::111122223333:role/ScannerSource')
    assert completed.returncode == 0, completed.stderr


@pytest.mark.parametrize('region, caller, role, message', [
    ('us-east-1', 'arn:aws-cn:sts::111122223333:assumed-role/Admin/s',
     'arn:aws:iam::111122223333:role/ScannerSource', 'profile resolved outside aws'),
    ('us-east-1', 'arn:aws:sts::111122223333:assumed-role/Admin/s',
     'arn:aws-cn:iam::111122223333:role/ScannerSource', 'must name an aws IAM role'),
    ('us-east-1', 'arn:aws:sts::111122223333:assumed-role/Admin/s',
     'arn:aws:iam::111122223333:role/*', 'role/* is not allowed'),
    ('us-gov-west-1', 'arn:aws-us-gov:sts::111122223333:assumed-role/Admin/s',
     'arn:aws-us-gov:iam::111122223333:role/ScannerSource', 'must be an AWS China Region'),
])
def test_deployer_rejects_partition_mismatches(tmp_path, region, caller, role, message):
    completed = _plan(tmp_path, region, caller, role)
    assert completed.returncode != 0
    assert message in completed.stderr


def test_guide_source_permission_set_matches_runner_organizations_calls():
    """The documented source permission set grants exactly what discovery calls."""
    section = GUIDE.read_text(encoding='utf-8').split('## 第一步', 1)[1].split('\n## ', 1)[0]
    policy = json.loads(re.search(r'```json\n(.*?)```', section, re.S).group(1))
    granted = {}
    for statement in policy['Statement']:
        assert statement['Effect'] == 'Allow'
        actions = statement['Action'] if isinstance(statement['Action'], list) else [statement['Action']]
        for action in actions:
            granted[action] = statement['Resource']
    source = DISCOVERY.read_text(encoding='utf-8')
    calls = set(re.findall(r"\bclient\.([a-z_]+)\(", source)) - {'get_paginator'}
    calls |= set(re.findall(r"get_paginator\('([a-z_]+)'\)", source))
    expected = {'organizations:' + ''.join(part.title() for part in name.split('_')) for name in calls}
    assert expected == {'organizations:DescribeOrganization', 'organizations:ListAccounts', 'organizations:ListParents'}
    assert set(granted) == expected | {'sts:AssumeRole'}
    assert granted['sts:AssumeRole'] == 'arn:aws-cn:iam::*:role/ServiceScreenerRole'
