"""
Cross-account role and ExternalId handling (Security Agent MEDIUM findings):

- f-123341c0 / f-8b377f4c: an empty per-account ExternalId silently dropped the
  general one, and the assume-role parameters (with the ExternalId) were printed.
- f-8992abca / f-5d775163: the crossAccounts.json generator defaulted to the
  administrator role, accepted no ExternalId, echoed it and wrote the file 0644.
- f-cc63ff87: the legacy member role trusted the whole account for 4 hours with
  CreateStack on any stack and hardcoded the aws partition.
- f-60dcf03c: the StackSet deployer accepted role/* as the source role pattern.
"""
import os
import json
import re
import subprocess
import sys
from pathlib import Path

import botocore.exceptions
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils.CrossAccountsValidator import CrossAccountsValidator  # noqa: E402

LEGACY_TEMPLATE = ROOT / 'usecases' / 'crossAccounts' / 'crossAccountRoleCF.yml'
ORG_TEMPLATE = ROOT / 'usecases' / 'organization-scan' / 'service-screener-role.yml'
DEPLOY = ROOT / 'usecases' / 'organization-scan' / 'deploy-stackset.sh'
INIT = ROOT / 'scripts' / 'organizationAccountsInit.py'


class _Sts:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def assume_role(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail:
            raise botocore.exceptions.ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'no'}}, 'AssumeRole')
        return {'Credentials': {'AccessKeyId': 'AKIA', 'SecretAccessKey': 's', 'SessionToken': 't' * 800}}


def _validator(sts, accounts, general):
    validator = CrossAccountsValidator.__new__(CrossAccountsValidator)
    validator.partition = 'aws-cn'
    validator.REQUIRES_V2TOKEN = False
    validator.ROLEINFO = {}
    validator.crossAccountsDict = {'general': general, 'accountLists': accounts}

    class Session:
        region_name = 'cn-north-1'

        def client(self, *args, **kwargs):
            return sts

    validator.session = Session()
    return validator


def test_empty_account_external_id_falls_back_to_the_general_one():
    sts = _Sts()
    general = {'ExternalId': 'general-secret-value-123', 'RoleName': 'ServiceScreenerAssumeRole'}
    assert _validator(sts, {'111122223333': {'ExternalId': ''}, '222233334444': {}}, general).validateRoles()
    assert [call['ExternalId'] for call in sts.calls] == ['general-secret-value-123'] * 2
    assert sts.calls[0]['RoleArn'] == 'arn:aws-cn:iam::111122223333:role/ServiceScreenerAssumeRole'
    assert 'RoleName' not in sts.calls[0]


def test_missing_role_name_uses_the_default_without_crashing():
    sts = _Sts()
    assert _validator(sts, {'111122223333': {}}, {'ExternalId': 'general-secret-value-123'}).validateRoles()
    assert sts.calls[0]['RoleArn'].endswith(':role/' + CrossAccountsValidator.DEFAULT_ROLENAME)


def test_assume_role_failure_does_not_print_the_external_id(capsys):
    general = {'ExternalId': 'general-secret-value-123', 'RoleName': 'ServiceScreenerAssumeRole'}
    assert not _validator(_Sts(fail=True), {'111122223333': {}}, general).validateRoles()
    out = capsys.readouterr().out
    assert 'general-secret-value-123' not in out
    assert '<redacted>' in out


def test_init_script_defaults_to_the_read_only_role_and_protects_the_secret():
    source = INIT.read_text(encoding='utf-8')
    assert "defaultOrgazinationAccountAccessRole = 'ServiceScreenerAssumeRole'" in source
    assert "ADMIN_ROLE_NAMES = {'OrganizationAccountAccessRole'}" in source
    assert 'secrets.token_urlsafe(24)' in source
    assert 'print("ExternalId: {}".format(externalId))' not in source
    assert '0o600' in source and "open('crossAccounts.json', 'w')" not in source


def test_legacy_member_role_template_is_scoped():
    template = LEGACY_TEMPLATE.read_text(encoding='utf-8')
    assert 'MaxSessionDuration: 3600' in template
    assert 'arn:aws:' not in template
    allows = template.split('        - PolicyName: ServiceScreenerDenyDataReads', 1)[0]
    assert "Resource: '*'" not in allows
    assert 'Effect: Deny' in template and '- sqs:ReceiveMessage' in template
    assert "stack/ssv2-*/*'" in template
    assert 'MinLength: 16' in template
    assert 'aws:PrincipalArn: !Ref SourceRoleArn' in template
    # f-03dde2e0: the source-role narrowing is mandatory, never dropped by a default.
    parameter = template.split('  SourceRoleArn:', 1)[1].split('\nConditions:', 1)[0].split('\nResources:', 1)[0]
    assert 'Default:' not in parameter and '^$|' not in parameter
    assert 'AWS::NoValue' not in template and 'HasSourceRoleArn' not in template


def _allowed_pattern():
    match = re.search(r"SourceRoleArnPattern:(?:\n .*)*?\n\s+AllowedPattern: '([^']+)'", ORG_TEMPLATE.read_text(encoding='utf-8'))
    return re.compile(match.group(1))


@pytest.mark.parametrize('value, allowed', [
    ('arn:aws-cn:iam::111122223333:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_Op_*', True),
    ('arn:aws-cn:iam::111122223333:role/ScannerSource', True),
    ('arn:aws-cn:iam::111122223333:role/*', False),
    ('arn:aws-cn:iam::111122223333:role/aws-reserved/*', False),
    ('arn:aws-cn:iam::111122223333:role/Sc*anner', False),
    # A comma would split the CommaDelimitedList value into two patterns.
    ('arn:aws-cn:iam::111122223333:role/Scan,ner', False),
])
def test_source_role_pattern_must_name_a_role(value, allowed):
    assert bool(_allowed_pattern().fullmatch(value)) is allowed


def test_stackset_deployer_rejects_a_wildcard_source_role(tmp_path):
    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    fake_aws = fake_bin / 'aws'
    fake_aws.write_text(
        """#!/usr/bin/env bash
case "$*" in
  *"sts get-caller-identity --query Account"*) printf '111122223333\\n' ;;
  *"sts get-caller-identity --query Arn"*) printf 'arn:aws-cn:sts::111122223333:assumed-role/Op/session\\n' ;;
  *) printf 'unexpected fake AWS call: %s\\n' "$*" >&2; exit 90 ;;
esac
""",
        encoding='utf-8',
    )
    fake_aws.chmod(0o755)
    environment = os.environ.copy()
    environment['PATH'] = '{}:{}'.format(fake_bin, environment['PATH'])
    completed = subprocess.run(
        [str(DEPLOY), '--profile', 'org-a-screener', '--region', 'cn-north-1',
         '--organization-id', 'o-example1234',
         '--source-role-arn-pattern', 'arn:aws-cn:iam::111122223333:role/*',
         '--ou-id', 'ou-abcd-12345678'],
        cwd=str(ROOT), env=environment, capture_output=True, text=True,
    )
    assert completed.returncode != 0
    assert 'role/* is not allowed' in completed.stderr + completed.stdout


# --- D3: ExternalId from Secrets Manager ---

class _Secrets:
    def __init__(self, values):
        self.values = values
        self.calls = []

    def get_secret_value(self, SecretId):
        self.calls.append(SecretId)
        if SecretId not in self.values:
            raise botocore.exceptions.ClientError({'Error': {'Code': 'AccessDeniedException', 'Message': 'no'}},
                                                  'GetSecretValue')
        return {'SecretString': self.values[SecretId]}


def _secret_validator(sts, accounts, general, secrets):
    validator = _validator(sts, accounts, general)

    class Session:
        region_name = 'cn-north-1'

        def client(self, service, **kwargs):
            return secrets if service == 'secretsmanager' else sts

    validator.session = Session()
    return validator


def test_external_id_secret_is_read_once_and_overrides_plain_values():
    sts = _Sts()
    secrets = _Secrets({'service-screener/org': '{"ExternalId": "from-secret-value-1234", "Accounts": ["111122223333"]}',
                        'service-screener/222233334444': 'plain-secret-value-5678'})
    general = {'ExternalIdSecret': 'service-screener/org', 'ExternalId': 'ignored-general', 'RoleName': 'R'}
    accounts = {'111122223333': {}, '222233334444': {'ExternalIdSecret': 'service-screener/222233334444'},
                '333344445555': {'ExternalId': 'account-plain-value-90'}}
    assert _secret_validator(sts, accounts, general, secrets).validateRoles()
    assert [c['ExternalId'] for c in sts.calls] == [
        'from-secret-value-1234', 'plain-secret-value-5678', 'account-plain-value-90']
    assert all('ExternalIdSecret' not in c for c in sts.calls)
    assert secrets.calls == ['service-screener/org', 'service-screener/222233334444']


def test_unreadable_external_id_secret_stops_the_run_without_assuming(capsys):
    sts = _Sts()
    general = {'ExternalIdSecret': 'service-screener/missing', 'RoleName': 'R'}
    assert not _secret_validator(sts, {'111122223333': {}}, general, _Secrets({})).validateRoles()
    assert sts.calls == []
    assert 'AccessDeniedException' in capsys.readouterr().out


def test_expected_account_option_pins_single_account_scans():
    main = (ROOT / 'main.py').read_text(encoding='utf-8')
    assert "os.environ.get('SERVICE_SCREENER_EXPECTED_ACCOUNT') or expectedAccountOption or None" in main
    assert 'cannot be combined with --crossAccounts 1' in main
    parser = (ROOT / 'utils' / 'ArguParser.py').read_text(encoding='utf-8')
    assert "'expectedAccount'" in parser


# --- scan-6962d4fb: config validation and secret binding ---

def test_external_id_secret_is_not_sent_to_an_account_it_does_not_name(capsys):
    # f-3b3d8ee1: a config could deliver account A's ExternalId to account B.
    sts = _Sts()
    secrets = _Secrets({'service-screener/111122223333': 'secret-of-account-a-123'})
    accounts = {'999988887777': {'ExternalIdSecret': 'service-screener/111122223333'}}
    assert not _secret_validator(sts, accounts, {'RoleName': 'R'}, secrets).validateRoles()
    assert sts.calls == []
    assert 'not bound to account 999988887777' in capsys.readouterr().out


def test_shared_secret_needs_an_accounts_list():
    sts = _Sts()
    secrets = _Secrets({'service-screener/org': '{"ExternalId": "shared-value-12345678"}'})
    general = {'ExternalIdSecret': 'service-screener/org', 'RoleName': 'R'}
    assert not _secret_validator(sts, {'111122223333': {}}, general, secrets).validateRoles()
    assert sts.calls == []


def test_secret_arn_with_suffix_binds_by_name():
    sts = _Sts()
    arn = 'arn:aws-cn:secretsmanager:cn-north-1:999988887777:secret:service-screener/111122223333-AbCdEf'
    secrets = _Secrets({arn: 'value-for-account-a-123'})
    assert _secret_validator(sts, {'111122223333': {'ExternalIdSecret': arn}}, {'RoleName': 'R'}, secrets).validateRoles()
    assert sts.calls[0]['ExternalId'] == 'value-for-account-a-123'


def test_assume_role_gets_only_its_own_parameters():
    # f-7ac81a76: config keys were splatted into sts.assume_role.
    sts = _Sts()
    general = {'ExternalId': 'general-secret-value-123', 'RoleName': 'R', 'Policy': '{}', 'SerialNumber': 'x'}
    assert _validator(sts, {'111122223333': {'TokenCode': '1'}}, general).validateRoles()
    assert set(sts.calls[0]) == {'RoleArn', 'RoleSessionName', 'DurationSeconds', 'ExternalId'}


def test_parameter_errors_fail_the_account_instead_of_the_process():
    class BadSts(_Sts):
        def assume_role(self, **kwargs):
            raise botocore.exceptions.ParamValidationError(report='bad parameter')

    assert _validator(BadSts(), {'111122223333': {}}, {'ExternalId': 'general-secret-value-123'}).validateRoles() is False


def _loaded(data):
    validator = CrossAccountsValidator.__new__(CrossAccountsValidator)
    ok = validator.loadConfig(data)
    return ok, validator


@pytest.mark.parametrize('value, expected', [
    (True, True), ('true', True), ('Yes', True), (1, True),
    (False, False), ('false', False), ('no', False), (0, False),
])
def test_include_this_account_accepts_documented_forms(value, expected):
    # f-95fb227d: the documented string "true" used to drop the account.
    ok, validator = _loaded({'general': {'IncludeThisAccount': value}, 'accountLists': {}})
    assert ok and validator.checkIfIncludeThisAccount() is expected


@pytest.mark.parametrize('data', [
    {'general': {'IncludeThisAccount': 'maybe'}, 'accountLists': {}},
    {'general': {'Policy': '{}'}, 'accountLists': {}},
    {'general': {}, 'accountLists': {'111122223333': {'DurationSeconds': 43200}}},
    {'general': {}, 'accountLists': {'123456': {}}},
    {'general': {}, 'accountLists': {'111122223333': 'R'}},
    {'accountLists': {}},
])
def test_invalid_config_stops_the_run(data):
    assert _loaded(data)[0] is False


def test_account_level_include_flag_is_ignored():
    ok, validator = _loaded({'general': {}, 'accountLists': {'111122223333': {'IncludeThisAccount': False}}})
    assert ok and validator.crossAccountsDict['accountLists'] == {'111122223333': {}}


def test_sample_config_is_valid():
    data = json.loads((ROOT / 'crossAccounts.sample.json').read_text(encoding='utf-8'))
    assert _loaded(data)[0] is True


def test_main_uses_a_plain_truth_test_for_include_this_account():
    main = (ROOT / 'main.py').read_text(encoding='utf-8')
    assert 'checkIfIncludeThisAccount() == True' not in main
    assert 'if cav.checkIfIncludeThisAccount():' in main
