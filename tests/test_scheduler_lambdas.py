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
