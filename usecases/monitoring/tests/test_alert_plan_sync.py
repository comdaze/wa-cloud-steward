"""Alert delivery (one send per channel, allowlist) and PlanSync (schedule, topic, DLQ)."""

import json

import boto3
import pytest

from conftest import ACCOUNT, REGION, load_handler

alert = load_handler('alert')
plan_sync = load_handler('plan_sync')

PLAN = {
    'plan_id': 'org', 'revision': 1, 'enabled': True,
    'target': {'type': 'accounts', 'accounts': ['111111111111']},
    'regions': [REGION], 'services': 'DEFAULT', 'frameworks': 'DEFAULT',
    'schedule': {'expression': 'rate(7 days)', 'timezone': 'Asia/Shanghai'},
    'notifications': {'emails': ['ops@example.com'], 'webhooks': ['wecom-ops']},
}


def resolver_for(*addresses):
    return lambda host, port: [(2, 1, 6, '', (address, port)) for address in addresses]


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    """No real DNS in tests: every allow-listed host resolves to a public address."""
    from monitor import alerts
    monkeypatch.setattr(alerts, '_getaddrinfo', resolver_for('8.8.8.8'))


class FakeResponse:
    status = 200

    def __init__(self, body=b'{"errcode": 0}'):
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, fail=0):
        self.requests = []
        self.fail = fail

    def open(self, request, timeout):
        self.requests.append(request)
        if self.fail:
            self.fail -= 1
            raise OSError('connection reset')
        return FakeResponse()


@pytest.fixture
def channels(aws, monkeypatch):
    monkeypatch.setenv('TOPIC_PREFIX', 'ServiceScreenerMonitor-')
    aws.plans.put_item(Item=PLAN)
    sns = boto3.client('sns', region_name=REGION)
    sns.create_topic(Name='ServiceScreenerMonitor-org')
    secrets = boto3.client('secretsmanager', region_name=REGION)
    secrets.create_secret(Name='service-screener-monitor/webhook/wecom-ops', SecretString=json.dumps(
        {'type': 'wecom', 'url': 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k'}))
    return aws, sns, secrets


def summary_event():
    return {'type': 'summary', 'plan_id': 'org', 'run_id': '20261207T000000000000Z-abcdef12', 'status': 'SUCCEEDED',
            'totals': {'open': 1, 'new_high': 1}, 'accounts': [], 'new_high_checks': []}


def test_summary_sent_once_per_channel(channels):
    store, sns, secrets = channels
    opener = FakeOpener()
    first = alert.handler(summary_event(), None, store=store, sns=sns, secrets=secrets, opener=opener,
                          sleep=lambda s: None)
    assert sorted(first['sent']) == ['sns:org', 'webhook:wecom-ops']
    second = alert.handler(summary_event(), None, store=store, sns=sns, secrets=secrets, opener=opener,
                           sleep=lambda s: None)
    assert second['sent'] == [] and len(opener.requests) == 1
    body = json.loads(opener.requests[0].data)
    assert body['msgtype'] == 'text' and '新增高风险 1' in body['text']['content']


def test_webhook_retries_then_reports_failure(channels):
    store, sns, secrets = channels
    opener = FakeOpener(fail=5)
    with pytest.raises(Exception) as raised:  # the Lambda's async retry delivers the event again (design 6.2)
        alert.handler(summary_event(), None, store=store, sns=sns, secrets=secrets, opener=opener,
                      sleep=lambda s: None)
    result = raised.value.result
    assert result['failed'] == ['webhook:wecom-ops'] and len(opener.requests) == 3
    assert result['sent'] == ['sns:org']


def deliver(event, channels, **kwargs):
    """One async delivery of an alert event; returns the handler's result, also when it raised for a Lambda retry."""
    store, sns, secrets = channels
    try:
        return alert.handler(event, None, store=store, sns=sns, secrets=secrets, sleep=lambda s: None, **kwargs)
    except Exception as error:
        if not hasattr(error, 'result'):
            raise
        return error.result


def dns_down(host, port):
    raise OSError('Temporary failure in name resolution')  # socket.gaierror is an OSError


def test_dns_failure_at_send_time_does_not_consume_the_dedupe_key(channels, capsys):
    opener = FakeOpener()
    first = deliver(summary_event(), channels, opener=opener, resolver=dns_down)
    assert first == {'sent': ['sns:org'], 'failed': ['webhook:wecom-ops']}
    metrics = capsys.readouterr().out
    assert '"AlertDeliveryFailed": 1' in metrics and 'AlertRejected' not in metrics  # transient, not a rejection
    second = deliver(summary_event(), channels, opener=opener, resolver=resolver_for('8.8.8.8'))
    assert second == {'sent': ['webhook:wecom-ops'], 'failed': []} and len(opener.requests) == 1


def test_dns_failure_is_retried_within_the_invocation(channels):
    calls = []

    def flaky(host, port):
        calls.append(host)
        if len(calls) == 1:
            raise OSError('Temporary failure in name resolution')
        return [(2, 1, 6, '', ('8.8.8.8', port))]
    opener = FakeOpener()
    result = deliver(summary_event(), channels, opener=opener, resolver=flaky)
    assert result == {'sent': ['sns:org', 'webhook:wecom-ops'], 'failed': []}
    assert len(calls) == 2 and len(opener.requests) == 1


def test_failed_send_raises_so_lambda_retries_only_the_failed_channel(channels):
    store, sns, secrets = channels
    opener = FakeOpener(fail=3)
    with pytest.raises(Exception) as raised:
        alert.handler(summary_event(), None, store=store, sns=sns, secrets=secrets, opener=opener,
                      sleep=lambda s: None)
    assert type(raised.value).__name__ == 'AlertDeliveryError'
    assert raised.value.result == {'sent': ['sns:org'], 'failed': ['webhook:wecom-ops']}
    retry = alert.handler(summary_event(), None, store=store, sns=sns, secrets=secrets, opener=opener,
                          sleep=lambda s: None)
    assert retry == {'sent': ['webhook:wecom-ops'], 'failed': []} and len(opener.requests) == 4


def test_rejected_send_does_not_consume_the_dedupe_key_either(channels):
    store, sns, secrets = channels
    name = 'service-screener-monitor/webhook/wecom-ops'
    secrets.put_secret_value(SecretId=name, SecretString=json.dumps(
        {'type': 'wecom', 'url': 'https://attacker.example.com/hook'}))
    opener = FakeOpener()
    first = deliver(summary_event(), channels, opener=opener)
    assert first == {'sent': ['sns:org'], 'failed': ['webhook:wecom-ops']} and opener.requests == []
    secrets.put_secret_value(SecretId=name, SecretString=json.dumps(
        {'type': 'wecom', 'url': 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k'}))
    second = deliver(summary_event(), channels, opener=opener)  # a re-drive after the channel was corrected
    assert second == {'sent': ['webhook:wecom-ops'], 'failed': []} and len(opener.requests) == 1


def test_non_allowlisted_host_is_rejected(channels):
    store, sns, secrets = channels
    secrets.put_secret_value(SecretId='service-screener-monitor/webhook/wecom-ops', SecretString=json.dumps(
        {'type': 'wecom', 'url': 'https://attacker.example.com/hook'}))
    opener = FakeOpener()
    result = alert.handler(summary_event(), None, store=store, sns=sns, secrets=secrets, opener=opener,
                           sleep=lambda s: None)
    assert result['failed'] == ['webhook:wecom-ops'] and opener.requests == []


def test_sns_subject_is_ascii():
    assert alert.ascii_subject('summary', 'org') == '[Service Screener] org summary'


@pytest.fixture
def sync_env(aws, monkeypatch):
    sqs = boto3.client('sqs', region_name=REGION)
    dlq = sqs.create_queue(QueueName='plansync-dlq')['QueueUrl']
    iam = boto3.client('iam', region_name=REGION)
    role = iam.create_role(RoleName='sched', AssumeRolePolicyDocument='{}')['Role']['Arn']
    monkeypatch.setenv('PLAN_SYNC_DLQ_URL', dlq)
    monkeypatch.setenv('SCHEDULE_GROUP', 'monitor')
    monkeypatch.setenv('DISPATCHER_ARN', 'arn:aws-cn:lambda:{}:{}:function:dispatcher'.format(REGION, ACCOUNT))
    monkeypatch.setenv('SCHEDULER_ROLE_ARN', role)
    monkeypatch.setenv('SCHEDULER_DLQ_ARN', 'arn:aws-cn:sqs:{}:{}:sched-dlq'.format(REGION, ACCOUNT))
    monkeypatch.setenv('ALERT_ROLE_ARN', 'arn:aws-cn:iam::{}:role/alert'.format(ACCOUNT))
    scheduler = boto3.client('scheduler', region_name=REGION)
    scheduler.create_schedule_group(Name='monitor')
    secrets = boto3.client('secretsmanager', region_name=REGION)
    secrets.create_secret(Name='service-screener-monitor/webhook/wecom-ops', SecretString='{}')
    return scheduler, boto3.client('sns', region_name=REGION), secrets, sqs, dlq


def stream_record(name, plan):
    from boto3.dynamodb.types import TypeSerializer
    serializer = TypeSerializer()
    image = {k: serializer.serialize(v) for k, v in plan.items()}
    record = {'eventName': name, 'dynamodb': {'Keys': {'plan_id': {'S': plan['plan_id']}}, 'SequenceNumber': '1'}}
    if name != 'REMOVE':
        record['dynamodb']['NewImage'] = image
    return record


def test_plan_sync_creates_schedule_and_rejects_bad_records(sync_env, recorder):
    scheduler, sns, secrets, sqs, dlq = sync_env
    bad = dict(PLAN, plan_id='bad', regions=['us-east-1'])
    result = plan_sync.handler({'Records': [stream_record('INSERT', bad), stream_record('INSERT', PLAN)]}, None,
                               scheduler=scheduler, sns=sns, secrets=secrets, sqs=sqs, alert=recorder)
    assert result == {'applied': ['org'], 'rejected': ['bad']}
    schedule = scheduler.get_schedule(Name='plan-org', GroupName='monitor')
    assert schedule['ScheduleExpression'] == 'rate(7 days)'
    assert json.loads(schedule['Target']['Input']) == {'plan_id': 'org', 'trigger': 'schedule'}
    messages = sqs.receive_message(QueueUrl=dlq).get('Messages', [])
    assert json.loads(messages[0]['Body'])['plan_id'] == 'bad'
    assert recorder.of_type('plan_invalid')[0]['plan_id'] == 'bad'
    topics = [t['TopicArn'] for t in sns.list_topics()['Topics']]
    assert any(t.endswith(':ServiceScreenerMonitor-org') for t in topics)

    updated = dict(PLAN, revision=2, enabled=False)
    plan_sync.handler({'Records': [stream_record('MODIFY', updated)]}, None, scheduler=scheduler, sns=sns,
                      secrets=secrets, sqs=sqs, alert=recorder)
    assert scheduler.get_schedule(Name='plan-org', GroupName='monitor')['State'] == 'DISABLED'
    plan_sync.handler({'Records': [stream_record('REMOVE', PLAN)]}, None, scheduler=scheduler, sns=sns,
                      secrets=secrets, sqs=sqs, alert=recorder)
    with pytest.raises(scheduler.exceptions.ResourceNotFoundException):
        scheduler.get_schedule(Name='plan-org', GroupName='monitor')


def test_missing_webhook_secret_rejects_plan(sync_env, recorder):
    scheduler, sns, secrets, sqs, dlq = sync_env
    plan = dict(PLAN, notifications={'emails': [], 'webhooks': ['nope']})
    result = plan_sync.handler({'Records': [stream_record('INSERT', plan)]}, None, scheduler=scheduler, sns=sns,
                               secrets=secrets, sqs=sqs, alert=recorder)
    assert result['rejected'] == ['org']


@pytest.mark.parametrize('address', ['10.0.0.5', '127.0.0.1', '169.254.' + '169.254', '100.64.0.1', '192.168.1.1',
                                     '::1', 'fe80::1', '::ffff:10.0.0.1', '0.0.0.0'])
def test_dns_rebinding_to_non_public_address_is_rejected(channels, address):
    store, sns, secrets = channels
    opener = FakeOpener()
    result = alert.handler(summary_event(), None, store=store, sns=sns, secrets=secrets, opener=opener,
                           sleep=lambda s: None, resolver=resolver_for(address))
    assert result['failed'] == ['webhook:wecom-ops'] and opener.requests == []


def test_any_non_public_answer_rejects_the_host(channels):
    from monitor import alerts
    with pytest.raises(alerts.WebhookRejected):
        alerts.resolve_public('qyapi.weixin.qq.com', resolver=resolver_for('8.8.8.8', '10.1.1.1'))
    assert alerts.resolve_public('x', resolver=resolver_for('2606:4700::1111', '8.8.4.4')) == '8.8.4.4'


def test_test_mode_sends_to_one_channel(channels):
    _, _, secrets = channels
    opener = FakeOpener()
    result = alert.handler({'type': 'test', 'channel': 'wecom-ops'}, None, secrets=secrets, opener=opener,
                           sleep=lambda s: None)
    assert result == {'sent': ['webhook:wecom-ops'], 'failed': []} and len(opener.requests) == 1
    with pytest.raises(ValueError):
        alert.handler({'type': 'test', 'channel': '../x'}, None, secrets=secrets, opener=opener)
