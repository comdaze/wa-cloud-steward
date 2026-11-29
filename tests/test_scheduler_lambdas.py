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
    'SSV2_ALLOWED_EMAIL_DOMAINS': 'example.com',
    'SSV2_PUBLISHER_ROLE_ARN': 'arn:aws-cn:iam::111122223333:role/results',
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
            'general': {'IncludeThisAccount': True, 'RoleName': 'ServiceScreenerAssumeRole'},
            'accountLists': {'222233334444': {'ExternalIdSecret': 'service-screener/222233334444'}},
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


def test_empty_email_allowlist_rejects_every_address(monkeypatch):
    # f-d0ad208d, f-03bc9f8c: an empty allowlist used to allow any recipient.
    module = _load(monkeypatch, 'ssv2_configUpdater', 'configUpdater', SSV2_ALLOWED_EMAIL_DOMAINS='')
    with pytest.raises(module.InvalidConfig, match='not in SSV2_ALLOWED_EMAIL_DOMAINS'):
        module.validateConfigItem('ok', _item())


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
    """(actions, resources, effect) for every PolicyStatement in the CDK stack source."""
    tree = ast.parse(STACK.read_text(encoding='utf-8'))
    constants = {target.id: [elt.value for elt in node.value.elts]
                 for node in tree.body if isinstance(node, ast.Assign) and isinstance(node.value, ast.List)
                 for target in node.targets if isinstance(target, ast.Name)}
    statements = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, 'attr', '') == 'PolicyStatement':
            kwargs = {kw.arg: kw.value for kw in node.keywords}
            value = kwargs['actions']
            actions = constants[value.id] if isinstance(value, ast.Name) else [elt.value for elt in value.elts]
            effect = ast.unparse(kwargs['effect']) if 'effect' in kwargs else 'iam.Effect.ALLOW'
            statements.append((actions, ast.unparse(kwargs['resources']), effect))
    return statements


def test_stack_grants_are_least_privilege():
    statements = _policy_statements()
    actions = [action for acts, _, effect in statements if effect == 'iam.Effect.ALLOW' for action in acts]
    assert 'scheduler:*' not in actions and 'sns:*' not in actions
    for acts, resources, effect in statements:
        if resources == "['*']" and effect == 'iam.Effect.ALLOW':
            assert set(acts) <= {'iam:SetSecurityTokenServicePreferences', 'sns:ListTopics',
                                 'cur:DescribeReportDefinitions'}, acts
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


# --- scan-6962d4fb: scheduler hardening ---

def _cross(general=None, **accounts):
    return json.dumps({'general': {'RoleName': 'ServiceScreenerAssumeRole', **(general or {})},
                       'accountLists': accounts or {'222233334444': {'ExternalIdSecret': 'service-screener/222233334444'}}})


@pytest.mark.parametrize('cross', [
    # f-d15aa8b4: plain ExternalIds sat in the table, the schedule input and the Batch env.
    _cross({'ExternalId': 'x' * 32}, **{'222233334444': {}}),
    _cross(**{'222233334444': {'ExternalId': 'x' * 32}}),
    # f-03bc9f8c: an account without any ExternalId was accepted.
    _cross(**{'222233334444': {}}),
    # f-3b3d8ee1: a secret named for one account used under another.
    _cross(**{'222233334444': {'ExternalIdSecret': 'service-screener/999988887777'}}),
    _cross(**{'222233334444': {'ExternalIdSecret':
        'arn:aws-cn:secretsmanager:cn-north-1:111122223333:secret:service-screener/999988887777-AbCdEf'}}),
])
def test_scheduler_rejects_unsafe_external_id_settings(updater, cross):
    with pytest.raises(updater.InvalidConfig):
        updater.validateCrossAccounts(cross)


def test_scheduler_accepts_bound_or_shared_secrets(updater):
    updater.validateCrossAccounts(_cross())
    updater.validateCrossAccounts(_cross({'ExternalIdSecret': 'service-screener/org'}, **{'222233334444': {}}))


class _TopicSns:
    def __init__(self):
        self.attributes = {}
        self.subscribed = []

    def create_topic(self, Name):
        return {'TopicArn': 'arn:aws-cn:sns:cn-north-1:111122223333:' + Name}

    def set_topic_attributes(self, TopicArn, AttributeName, AttributeValue):
        self.attributes[AttributeName] = AttributeValue

    def list_subscriptions_by_topic(self, **kwargs):
        return {'Subscriptions': []}

    def subscribe(self, **kwargs):
        self.subscribed.append(kwargs['Endpoint'])


def test_findings_topic_is_encrypted_and_only_the_result_processor_publishes(updater, monkeypatch):
    # f-e03be4d4: the topic had no SSE and no topic policy.
    sns = _TopicSns()
    monkeypatch.setattr(updater, 'sns', sns)
    assert updater.updateSnsRecipient('ok', ['secops@example.com']) is True
    assert sns.attributes['KmsMasterKeyId'] == 'alias/aws/sns'
    policy = json.loads(sns.attributes['Policy'])
    conditions = [st['Condition'] for st in policy['Statement'] if st['Effect'] == 'Deny']
    assert {'Bool': {'aws:SecureTransport': 'false'}} in conditions
    assert {'ArnNotEquals': {'aws:PrincipalArn': 'arn:aws-cn:iam::111122223333:role/results'}} in conditions


def test_config_changes_log_the_stream_event_for_cloudtrail_correlation(updater, monkeypatch, capsys):
    # f-e548cc2c: changes were logged without anything that leads to the actor.
    monkeypatch.setattr(updater, 'updateSnsRecipient', lambda *a: True)
    monkeypatch.setattr(updater, 'updateEventBridge', lambda *a: True)
    event = {'Records': [{
        'eventID': 'ev-123', 'eventName': 'INSERT',
        'dynamodb': {
            'ApproximateCreationDateTime': 1767225600,
            'Keys': {'name': {'S': 'ok'}},
            'NewImage': {
                'name': {'S': 'ok'}, 'regions': {'SS': ['cn-north-1']}, 'services': {'SS': ['ec2']},
                'frequency': {'S': 'cron(0 1 * * ? *)'}, 'emails': {'SS': ['a@example.com']},
                'crossAccounts': {'S': ''},
            },
        },
    }]}
    assert updater.lambda_handler(event, None)['statusCode'] == 200
    out = capsys.readouterr().out
    assert 'stream event ev-123, 2026-01-01T00:00:00Z' in out


class _Paginator:
    def __init__(self, keys):
        self.keys = keys

    def paginate(self, Bucket, Prefix):
        matching = [k for k in self.keys if k.startswith(Prefix)]
        yield {'Contents': [{'Key': k} for k in matching[:2]]}
        yield {'Contents': [{'Key': k} for k in matching[2:]]}


class _S3:
    def __init__(self, keys):
        self.keys = keys
        self.downloaded = []

    def get_paginator(self, name):
        return _Paginator(self.keys)

    def download_file(self, bucket, key, path):
        self.downloaded.append(key)


def test_result_processor_skips_malformed_keys_and_pages(processor, monkeypatch):
    # f-2b51f7d5: info[2] on a short key raised and the digest was lost.
    keys = [
        'cfg/20260108/stray.xlsx',
        'cfg/20260108/not-an-account/workItem.xlsx',
        'cfg/20260108/111122223333/workItem.xlsx',
        'cfg/20260108/20260108.output.zip',
        'cfg/20260101/111122223333/workItem.xlsx',
    ]
    s3 = _S3(keys)
    sent = []
    monkeypatch.setattr(processor.boto3, 'client', lambda service, **k: s3 if service == 's3' else None)
    monkeypatch.setattr(processor, 'processXlsx', lambda s3, b, c, acct, info: sent.append((acct, dict(info))) or '')
    monkeypatch.setattr(processor, 'sendSnsEmail', lambda *a: [True, 'Sent'])
    result = processor.lambda_handler({'region': 'cn-north-1', 'detail': {
        'bucket': {'name': 'b'}, 'object': {'key': 'cfg/20260108/20260108.output.zip'}}}, None)
    assert result['statusCode'] == 200
    assert sent == [('111122223333', {'currentRun': '20260108', 'previousRun': '20260101'})]


def test_result_processor_treats_a_new_service_sheet_as_all_new(processor):
    processor.currentResults.clear()
    processor.previousResults.clear()
    processor.currentResults['lambda'] = {'obj': ['r::lambda::fn::x::High'], 'High': 1, 'Total': 1}
    compared = processor.compareXlsx(hasPreviousObj=True)
    assert compared[0][7] == 1 and compared[0][3] == 1


def test_result_processor_logs_counts_not_finding_rows(processor, caplog):
    # f-0ea78eba: finding rows (resource names) were logged to CloudWatch.
    import logging
    processor.currentResults.clear()
    processor.previousResults.clear()
    processor.currentResults['s3'] = {'obj': ['cn-north-1::s3::secret-bucket-name::Public::High'], 'High': 1, 'Total': 1}
    processor.previousResults['s3'] = {'obj': [], 'High': 0, 'Total': 0}
    with caplog.at_level(logging.INFO):
        processor.compareXlsx(hasPreviousObj=True)
    assert 'secret-bucket-name' not in caplog.text
    assert 's3: 1 new, 0 resolved' in caplog.text


def test_stack_hardening_is_in_place():
    source = STACK.read_text(encoding='utf-8')
    # f-d0ad208d / f-03bc9f8c: recipient allowlist and config writers are mandatory.
    assert 'ALLOWED_EMAIL_DOMAINS is required' in source
    assert 'CONFIG_WRITER_ARNS is required' in source
    # f-35e6da9d: only named principals may write config items.
    assert 'resource_policy=iam.PolicyDocument' in source and '"ArnNotLike": {"aws:PrincipalArn": config_writer_arns}' in source
    # f-e548cc2c: CloudTrail data events of config table writes.
    assert 'cloudtrail.Trail(self, "ConfigAuditTrail"' in source and '"AWS::DynamoDB::Table"' in source
    # f-a0133f3a: the account-wide STS preference write is opt-in; data reads are denied.
    assert 'if manage_sts_token_version:' in source and 'actions=SCANNER_DENIED_DATA_READS' in source
    # f-fc860f47: upload only for the scan, read only for the result processor, nothing for execution.
    statements = _policy_statements()
    bucket = [(acts, res) for acts, res, effect in statements if 'bucket.bucket_arn' in res]
    assert (['s3:PutObject'], "[bucket.bucket_arn + '/*']") in bucket
    assert not any('s3:DeleteObject' in acts for acts, _ in bucket)
    assert 'execution_role.add_to_policy' not in source
    # f-30874562: SubmitJob on this queue and job definition only; PassRole only to Batch.
    assert 'job_queue.job_queue_arn' in source and '"iam:PassedToService": "batch.amazonaws.com"' in source
    assert 'self.format_arn(service="batch", resource="*")' not in source
    # f-2b51f7d5 / f-0ea78eba: a DLQ and alarm for the digest, retention for scan logs.
    assert 'dead_letter_queue=results_dlq' in source and 'ScreenerResultsErrors' in source
    assert '"ScreenerJobLogs", retention=logs.RetentionDays.ONE_YEAR' in source
    # f-e03be4d4: the config Lambda can apply topic encryption and policy.
    assert '"sns:SetTopicAttributes"' in source and 'SSV2_PUBLISHER_ROLE_ARN' in source


def test_deploy_script_and_env_inserter_refuse_plain_external_ids():
    deploy = (SCHEDULER / 'src' / 'infra' / 'deploy.sh').read_text(encoding='utf-8')
    assert 'CROSSACCOUNTS must not contain a plain ExternalId' in deploy
    inserter = (LAMBDA / 'ssv2_envInserter' / 'envInsert.py').read_text(encoding='utf-8')
    assert 'Use ExternalIdSecret, not a plain ExternalId' in inserter


def test_member_role_guard_rules_pass_when_cfn_guard_is_installed():
    import shutil
    import subprocess
    guard = shutil.which('cfn-guard')
    if not guard:
        pytest.skip('cfn-guard is not installed')
    usecase = ROOT / 'usecases' / 'organization-scan'
    completed = subprocess.run([guard, 'validate', '--rules', str(usecase / 'service-screener-role.guard'),
                                '--data', str(usecase / 'service-screener-role.yml'), '--type', 'CFNTemplate',
                                '--show-summary', 'fail'], capture_output=True, text=True)
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_config_write_deny_uses_actions_that_authorize_every_item_write():
    # f-ec4e87ad: TransactWriteItems/ExecuteTransaction are authorized by these actions.
    source = STACK.read_text(encoding='utf-8')
    tree = ast.parse(source)
    actions = next(node.value for node in tree.body if isinstance(node, ast.Assign)
                   and getattr(node.targets[0], 'id', '') == 'CONFIG_WRITE_ACTIONS')
    names = {elt.value for elt in actions.elts}
    assert {'dynamodb:PutItem', 'dynamodb:UpdateItem', 'dynamodb:DeleteItem', 'dynamodb:BatchWriteItem',
            'dynamodb:PartiQLInsert', 'dynamodb:PartiQLUpdate', 'dynamodb:PartiQLDelete'} <= names
    assert 'dynamodb:TransactWriteItems' not in names  # not an IAM action


# Security Agent scan-18f6d321 (MEDIUM): an Allow added to any policy other than
# the marker-stack policy passed the cfn-guard rules.
def test_member_role_guard_rejects_an_allow_hidden_in_another_policy(tmp_path):
    import shutil
    import subprocess
    guard = shutil.which('cfn-guard')
    if not guard:
        pytest.skip('cfn-guard is not installed')
    usecase = ROOT / 'usecases' / 'organization-scan'
    template = (usecase / 'service-screener-role.yml').read_text(encoding='utf-8')
    marker = "                  - glacier:GetJobOutput\n                Resource: '*'\n"
    assert template.count(marker) == 1
    sneaky = template.replace(marker, marker + (
        "              - Sid: Sneaky\n                Effect: Allow\n                Action:\n"
        "                  - iam:*\n                Resource: '*'\n"))
    data = tmp_path / 'role.yml'
    data.write_text(sneaky, encoding='utf-8')
    completed = subprocess.run([guard, 'validate', '--rules', str(usecase / 'service-screener-role.guard'),
                                '--data', str(data), '--type', 'CFNTemplate', '--show-summary', 'fail'],
                               capture_output=True, text=True)
    assert completed.returncode != 0
    assert 'every_allow_in_every_policy_is_listed' in completed.stdout
    assert 'deny_policy_only_denies' in completed.stdout

    # Security Agent scan-e35c1f84: an Allow with NotAction listed no actions.
    notaction = template.replace(marker, marker + (
        "              - Sid: Sneaky\n                Effect: Allow\n                NotAction:\n"
        "                  - iam:DeleteRole\n                Resource: '*'\n"))
    data.write_text(notaction, encoding='utf-8')
    completed = subprocess.run([guard, 'validate', '--rules', str(usecase / 'service-screener-role.guard'),
                                '--data', str(data), '--type', 'CFNTemplate', '--show-summary', 'fail'],
                               capture_output=True, text=True)
    assert completed.returncode != 0 and 'allow_statements_name_their_actions' in completed.stdout


def test_scanner_registers_a_stack_dump_signal():
    main = (ROOT / 'main.py').read_text(encoding='utf-8')
    assert 'faulthandler.register(signal.SIGUSR1, all_threads=True)' in main
