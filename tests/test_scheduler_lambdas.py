"""
Scheduler satellite hardening (Security Agent findings f-7c7cfeff, f-09cc8369, f-e14cbcf7):

- the config Lambda validates every DynamoDB config field before it reaches the
  schedule, the scanner argv, the crossAccounts file or SNS, and skips bad items;
- both Lambdas resolve the per-config SNS topic by exact name, not substring;
- the result Lambda never carries results over from another config or account;
- the CDK stack no longer grants wildcard sts:AssumeRole, CloudFormation, scheduler:* or sns:*.
"""
import ast
import importlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCHEDULER = ROOT / 'usecases' / 'scheduler'
LAMBDA = SCHEDULER / 'src' / 'lambda'
STACK = SCHEDULER / 'src' / 'infra' / 'service_screener_automation' / 'service_screener_automation_stack.py'

ENV = {
    'SSV2_REGION': 'cn-north-1', 'SSV2_PARTITION': 'aws-cn', 'SSV2_S3_BUCKET': 'bucket',
    'SSV2_SNSARN_PREFIX': 'Screener', 'SSV2_EVENTBRIDGE_ROLES_ARN': 'arn:aws-cn:iam::111122223333:role/eb',
    'SSV2_JOB_DEF': 'jobdef', 'SSV2_JOB_QUEUE': 'queue', 'SSV2_SCHEDULER_NAME': 'ScreenerScheduleGroup',
}


def _load(monkeypatch, directory, module, **extra_env):
    for key, value in {**ENV, **extra_env}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.syspath_prepend(str(LAMBDA / directory))
    sys.modules.pop(module, None)
    return importlib.import_module(module)


@pytest.fixture
def updater(monkeypatch):
    return _load(monkeypatch, 'ssv2_configUpdater', 'configUpdater')


@pytest.fixture
def processor(monkeypatch):
    return _load(monkeypatch, 'ssv2_resultProcesser', 'resultProcesser')


def _item(**overrides):
    item = {
        'regions': {'cn-north-1', ' cn-northwest-1'},
        'services': {'ec2', 'rds'},
        'frequency': 'cron(30 0 ? * SUN *)',
        'emails': {'secops@example.com'},
        'crossAccounts': json.dumps({
            'general': {'IncludeThisAccount': True, 'RoleName': 'ServiceScreenerAssumeRole', 'ExternalId': 'x' * 32},
            'accountLists': {'222233334444': {}},
        }),
    }
    item.update(overrides)
    return item


def test_valid_config_builds_fixed_scanner_arguments(updater):
    config = updater.validateConfigItem('prod-weekly', _item())
    assert config['ssparams'] == '--regions cn-north-1,cn-northwest-1 --services ec2,rds'
    assert config['emails'] == ['secops@example.com']
    empty = updater.validateConfigItem('all', _item(regions={''}, services={''}, crossAccounts=''))
    assert empty['ssparams'] == '--regions ALL'
    assert empty['crossAccounts'] == ''


@pytest.mark.parametrize('config_id, overrides', [
    ('../other', {}),
    ('a' * 47, {}),
    ('ok', {'regions': {'cn-north-1 --crossAccounts 1'}}),
    ('ok', {'services': {'ec2,iam --beta 1'}}),
    ('ok', {'frequency': 'cron(* * * * ? *) --x'}),
    ('ok', {'frequency': 'at(2026-01-01T00:00:00)'}),
    ('ok', {'emails': {'not-an-address'}}),
    ('ok', {'emails': set()}),
    ('ok', {'crossAccounts': '{not json'}),
    ('ok', {'crossAccounts': json.dumps({'general': {'RoleName': 'OrganizationAccountAccessRole'},
                                         'accountLists': {'222233334444': {}}})}),
    ('ok', {'crossAccounts': json.dumps({'general': {}, 'accountLists': {'123456': {}}})}),
    ('ok', {'crossAccounts': json.dumps({'general': {}, 'accountLists': {'222233334444': {'Policy': 'x'}}})}),
])
def test_invalid_config_is_rejected(updater, config_id, overrides):
    with pytest.raises(updater.InvalidConfig):
        updater.validateConfigItem(config_id, _item(**overrides))


def test_email_domain_allowlist(monkeypatch):
    module = _load(monkeypatch, 'ssv2_configUpdater', 'configUpdater', SSV2_ALLOWED_EMAIL_DOMAINS='example.com')
    module.validateConfigItem('ok', _item())
    with pytest.raises(module.InvalidConfig, match='not in SSV2_ALLOWED_EMAIL_DOMAINS'):
        module.validateConfigItem('ok', _item(emails={'attacker@evil.test'}))


def test_invalid_stream_record_is_skipped_not_raised(updater, monkeypatch):
    calls = []
    monkeypatch.setattr(updater, 'updateSnsRecipient', lambda *a: calls.append('sns'))
    monkeypatch.setattr(updater, 'updateEventBridge', lambda *a: calls.append('schedule'))
    event = {'Records': [{
        'eventName': 'INSERT',
        'dynamodb': {
            'Keys': {'name': {'S': 'bad'}},
            'NewImage': {
                'name': {'S': 'bad'}, 'regions': {'SS': ['cn-north-1 $(id)']}, 'services': {'SS': ['ec2']},
                'frequency': {'S': 'cron(0 1 * * ? *)'}, 'emails': {'SS': ['a@example.com']},
                'crossAccounts': {'S': ''},
            },
        },
    }]}
    assert updater.lambda_handler(event, None)['statusCode'] == 200
    assert calls == []


class _Sns:
    def __init__(self, names):
        self.pages = [
            {'Topics': [{'TopicArn': 'arn:aws-cn:sns:cn-north-1:111122223333:' + n} for n in names[:1]],
             'NextToken': 't'},
            {'Topics': [{'TopicArn': 'arn:aws-cn:sns:cn-north-1:111122223333:' + n} for n in names[1:]]},
        ]
        self.deleted = []
        self.published = []

    def list_topics(self, NextToken=None):
        return self.pages[1 if NextToken else 0]

    def delete_topic(self, TopicArn):
        self.deleted.append(TopicArn)

    def publish(self, **kwargs):
        self.published.append(kwargs['TopicArn'])


def test_topic_lookup_is_exact_in_both_lambdas(updater, processor, monkeypatch):
    sns = _Sns(['Screener-dev2', 'Screener-dev'])
    monkeypatch.setattr(updater, 'sns', sns)
    assert updater.deleteSnsRecipient('dev') is True
    assert sns.deleted == ['arn:aws-cn:sns:cn-north-1:111122223333:Screener-dev']

    sns = _Sns(['Screener-dev2', 'Screener-other'])
    assert processor.sendSnsEmail(sns, 'dev', ['body']) == [False, 'No SNS topic found']
    assert sns.published == []


def test_result_state_is_reset_between_invocations(processor, monkeypatch):
    processor.currentResults['LeftoverFromOtherConfig'] = {'obj': ['secret'], 'High': 1, 'Total': 1}
    processor.accounts['999999999999'] = {'currentRun': '20260101'}
    result = processor.lambda_handler({
        'region': 'cn-north-1',
        'detail': {'bucket': {'name': 'b'}, 'object': {'key': '../x/20260101/output.zip'}},
    }, None)
    assert result['statusCode'] == 400
    assert processor.currentResults == {} and processor.accounts == {}


def _policy_statements():
    """(actions, resources) for every PolicyStatement in the CDK stack source."""
    tree = ast.parse(STACK.read_text(encoding='utf-8'))
    statements = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, 'attr', '') == 'PolicyStatement':
            kwargs = {kw.arg: kw.value for kw in node.keywords}
            actions = [elt.value for elt in kwargs['actions'].elts]
            statements.append((actions, ast.unparse(kwargs['resources'])))
    return statements


def test_stack_grants_are_least_privilege():
    statements = _policy_statements()
    actions = [action for acts, _ in statements for action in acts]
    assert 'scheduler:*' not in actions and 'sns:*' not in actions
    for acts, resources in statements:
        if resources == "['*']":
            assert set(acts) <= {'iam:SetSecurityTokenServicePreferences', 'sns:ListTopics'}, acts
        if 'sts:AssumeRole' in acts:
            assert 'iam::*:role/' in resources
        if 'cloudformation:CreateStack' in acts:
            assert 'ssv2-*/*' in resources


# --- MEDIUM findings f-91fc2c7b, f-c42914f9, f-8b377f4c, f-a7af0682, f-35b8297f, f-4f09e57f ---

@pytest.mark.parametrize('frequency', ['cron(* * * * ? *)', 'cron(0 * * * ? *)', 'cron(0/5 9 * * ? *)',
                                       'cron(0 1,2,3,4,5 * * ? *)', 'rate(5 minutes)', 'rate(2 hours)'])
def test_schedules_that_launch_scans_too_often_are_rejected(updater, frequency):
    with pytest.raises(updater.InvalidConfig, match='frequency'):
        updater.validateConfigItem('ok', _item(frequency=frequency))


@pytest.mark.parametrize('frequency', ['cron(1 9 * * ? *)', 'cron(0 5 28 * ? *)', 'cron(0 1,13 * * ? *)', 'rate(7 days)'])
def test_bounded_schedules_are_accepted(updater, frequency):
    assert updater.validateConfigItem('ok', _item(frequency=frequency))['frequency'] == frequency


def test_schedule_update_reports_success_and_never_logs_cross_account_secrets(updater, monkeypatch, capsys):
    import botocore.exceptions

    class Scheduler:
        def __init__(self, error_code):
            self.error_code = error_code
            self.updated = False

        def create_schedule(self, **kwargs):
            raise botocore.exceptions.ClientError({'Error': {'Code': self.error_code, 'Message': 'x'}}, 'CreateSchedule')

        def update_schedule(self, **kwargs):
            self.updated = True

    secret = '{"general": {"ExternalId": "do-not-log-this-value"}}'
    monkeypatch.setattr(updater, 'scheduler', Scheduler('ConflictException'))
    assert updater.updateEventBridge('ok', '--regions ALL', 'cron(1 9 * * ? *)', secret) is True
    assert updater.scheduler.updated
    assert 'do-not-log-this-value' not in capsys.readouterr().out
    # Any other error propagates so the stream retries and then parks the record in the DLQ.
    monkeypatch.setattr(updater, 'scheduler', Scheduler('AccessDeniedException'))
    with pytest.raises(botocore.exceptions.ClientError):
        updater.updateEventBridge('ok', '--regions ALL', 'cron(1 9 * * ? *)', secret)


def test_container_entrypoint_refuses_unexpected_scanner_arguments():
    script = (SCHEDULER / 'docker' / 'docker-entrypoint.sh').read_text(encoding='utf-8')
    assert "grep -Eq '^--regions [A-Za-z0-9,-]+( --services [A-Za-z0-9,]+)?$'" in script
    assert '(umask 077 && printf' in script
    assert 'echo $CROSSACCOUNTS > crossAccounts.json' not in script


def test_stack_requires_an_explicit_image_and_adds_guardrails():
    source = STACK.read_text(encoding='utf-8')
    assert 'yingtingaws/screener-scheduler' not in source
    assert 'SCREENER_IMAGE is required' in source
    for snippet in ('maxv_cpus=max_vcpus', 'on_failure=eventsources.SqsDlq(config_dlq)', 'enforce_ssl=True',
                    'server_access_logs_bucket=access_log_bucket', 'point_in_time_recovery=True',
                    'retention=logs.RetentionDays.ONE_YEAR'):
        assert snippet in source, snippet


# --- Deployment decisions D1-D4 (scheduler image, network, ExternalId secrets, table key) ---

def test_external_id_secret_must_use_the_allowed_prefix(updater):
    def cross(**entry):
        return json.dumps({'general': {'RoleName': 'ServiceScreenerAssumeRole', **entry},
                           'accountLists': {'222233334444': {}}})
    updater.validateCrossAccounts(cross(ExternalIdSecret='service-screener/org-a'))
    updater.validateCrossAccounts(cross(
        ExternalIdSecret='arn:aws-cn:secretsmanager:cn-north-1:111122223333:secret:service-screener/org-a-AbCdEf'))
    for bad in ('other/secret', 'arn:aws-cn:secretsmanager:cn-north-1:111122223333:secret:prod/db-AbCdEf', 42):
        with pytest.raises(updater.InvalidConfig, match='ExternalIdSecret'):
            updater.validateCrossAccounts(cross(ExternalIdSecret=bad))


def test_scheduler_image_is_built_from_this_repository_as_non_root():
    docker = SCHEDULER / 'docker'
    dockerfile = (docker / 'Dockerfile').read_text(encoding='utf-8')
    assert 'COPY . /app' in dockerfile and 'USER 10001' in dockerfile
    assert 'git clone' not in dockerfile and 'yingtingaws' not in dockerfile
    assert not (docker / 'docker-base-image').exists()
    entrypoint = (docker / 'docker-entrypoint.sh').read_text(encoding='utf-8')
    assert 'aws s3' not in entrypoint and 'jq' not in entrypoint and 'upload_file' in entrypoint
    ignored = (ROOT / '.dockerignore').read_text(encoding='utf-8').split()
    for entry in ('.git', 'crossAccounts.json', 'adminlte/aws/*', '!adminlte/aws/res', '.venv*', 'reports'):
        assert entry in ignored, entry


def test_stack_restricts_task_egress_and_encrypts_the_table():
    source = STACK.read_text(encoding='utf-8')
    assert 'allow_all_outbound=False' in source and 'ec2.Port.tcp(443)' in source
    assert 'security_groups=[scanner_sg]' in source
    assert 'TableEncryptionV2.aws_managed_key()' in source and 'TableEncryptionV2.customer_managed_key(' in source
    assert 'secretsmanager:GetSecretValue' in source and 'EXTERNAL_ID_SECRET_PREFIX' in source
