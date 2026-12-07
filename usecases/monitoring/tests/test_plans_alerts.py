"""Design 11.1: plan validation, schedules, alerts, exceptions, trend."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from monitor import alerts, plans, schedule, trend
from monitor import exceptions as exc

REGION = 'cn-north-1'


def base_plan(**overrides):
    plan = {
        'plan_id': 'org-china-default', 'revision': 3, 'enabled': True,
        'target': {'type': 'organization', 'organizational_units': [], 'include_accounts': [],
                   'exclude_accounts': [], 'role_name': 'ServiceScreenerRole', 'include_management_account': True},
        'regions': ['cn-north-1', 'cn-northwest-1'], 'services': 'DEFAULT', 'frameworks': 'DEFAULT',
        'schedule': {'expression': 'rate(14 days)', 'timezone': 'Asia/Shanghai'},
        'account_timeout_hours': 3, 'notifications': {'emails': ['ops@example.com'], 'webhooks': ['wecom-ops']},
    }
    plan.update(overrides)
    return plan


def test_design_example_plan_is_valid():
    plan = plans.validate_plan(base_plan(), REGION, ['example.com'], lambda name: True)
    assert plan['services'] == 'DEFAULT' and plan['regions'] == ['cn-north-1', 'cn-northwest-1']


@pytest.mark.parametrize('overrides, message', [
    ({'schedule': {'expression': 'rate(30 minutes)'}}, '1 hour to 30 days'),
    ({'schedule': {'expression': 'rate(31 days)'}}, '1 hour to 30 days'),
    ({'schedule': {'expression': 'cron(* * * * ? *)'}}, 'one fixed minute'),
    ({'regions': ['us-east-1']}, 'not in partition'),
    ({'extra': 1}, 'unknown field'),
    ({'notifications': {'emails': ['a@evil.com']}}, 'AllowedEmailDomains'),
    ({'account_timeout_hours': 13}, 'account_timeout_hours'),
    ({'target': {'type': 'accounts', 'accounts': ['123']}}, 'invalid value'),
])
def test_invalid_plans(overrides, message):
    with pytest.raises(plans.InvalidPlan, match=message):
        plans.validate_plan(base_plan(**overrides), REGION, ['example.com'])


def test_missing_webhook_channel():
    with pytest.raises(plans.InvalidPlan, match='webhook channel'):
        plans.validate_plan(base_plan(), REGION, ['example.com'], lambda name: False)


def discovery():
    return {'organization': {'id': 'o-exampleorg1', 'management_account_id': '000000000000'},
            'accounts': [
                {'id': '000000000000', 'active': True, 'ancestors': ['r-abcd']},
                {'id': '111111111111', 'active': True, 'ancestors': ['ou-abcd-11111111', 'r-abcd']},
                {'id': '222222222222', 'active': False, 'ancestors': ['r-abcd']},
                {'id': '333333333333', 'active': True, 'ancestors': ['ou-abcd-22222222', 'r-abcd']},
            ]}


def test_select_accounts_and_org_check():
    plan = plans.validate_plan(base_plan(), REGION, ['example.com'])
    selected, errors = plans.select_accounts(plan, discovery(), 'o-exampleorg1')
    assert [a['account_id'] for a in selected] == ['000000000000', '111111111111', '333333333333']
    ou_plan = plans.validate_plan(base_plan(target={'type': 'organization', 'organizational_units': [
        'ou-abcd-11111111'], 'exclude_accounts': []}), REGION, ['example.com'])
    selected, _ = plans.select_accounts(ou_plan, discovery(), 'o-exampleorg1')
    assert [a['account_id'] for a in selected] == ['111111111111']
    accounts = plans.validate_plan(base_plan(target={'type': 'accounts', 'accounts': [
        '111111111111', '444444444444']}), REGION, ['example.com'])
    selected, errors = plans.select_accounts(accounts, discovery(), 'o-exampleorg1')
    assert [a['account_id'] for a in selected] == ['111111111111'] and 'not in organization' in errors[0]
    with pytest.raises(plans.InvalidPlan, match='does not match'):
        plans.select_accounts(plan, discovery(), 'o-otherorg11')


def test_coverage_default_services_is_all():
    plan = plans.validate_plan(base_plan(), REGION, ['example.com'])
    narrow = plans.validate_plan(base_plan(plan_id='b', services=['ec2'], regions=['cn-north-1'],
                                           target={'type': 'accounts', 'accounts': ['111111111111']}),
                                 REGION, ['example.com'])
    assert plans.coverage([narrow], '111111111111', []) == ({'cn-north-1'}, {'ec2'})
    assert plans.coverage([plan, narrow], '111111111111', [])[1] == 'ALL'
    assert plans.coverage([narrow], '333333333333', []) == (set(), set())


def test_schedule_next_run():
    after = datetime(2026, 12, 7, 0, 0, tzinfo=timezone.utc)
    assert schedule.next_run('rate(14 days)', 'Asia/Shanghai', after) == after + timedelta(days=14)
    # 02:00 Shanghai = 18:00 UTC the day before
    assert schedule.next_run('cron(0 2 * * ? *)', 'Asia/Shanghai', after) == datetime(
        2026, 12, 7, 18, 0, tzinfo=timezone.utc)
    monday = schedule.next_run('cron(30 3 ? * MON *)', 'UTC', after)
    assert monday.weekday() == 0 and (monday.hour, monday.minute) == (3, 30)
    schedule.validate('cron(0 2 1 * ? *)', 'Asia/Shanghai')
    with pytest.raises(schedule.InvalidSchedule):
        schedule.validate('cron(0 2 L * ? *)', 'UTC')
    with pytest.raises(schedule.InvalidSchedule):
        schedule.validate('cron(0 2 1 1 ? *)', 'UTC')  # yearly


def test_webhook_allowlist_and_signing():
    for platform, host in (('wecom', 'qyapi.weixin.qq.com'), ('dingtalk', 'oapi.dingtalk.com'),
                           ('feishu', 'open.feishu.cn'), ('slack', 'hooks.slack.com')):
        url, body = alerts.webhook_request({'type': platform, 'url': 'https://{}/x?key=1'.format(host),
                                            'secret': 's'}, 'T', 'B', now=1700000000)
        assert url.startswith('https://' + host)
        json.loads(body)
    url, _ = alerts.webhook_request({'type': 'dingtalk', 'url': 'https://oapi.dingtalk.com/robot/send?access_token=a',
                                     'secret': 'SEC'}, 'T', 'B', now=1700000000)
    assert '&timestamp=1700000000000&sign=' in url
    _, body = alerts.webhook_request({'type': 'feishu', 'url': 'https://open.feishu.cn/open-apis/bot/v2/hook/x',
                                      'secret': 'SEC'}, 'T', 'B', now=1700000000)
    assert json.loads(body)['timestamp'] == '1700000000' and json.loads(body)['sign']
    for bad in ('https://evil.example.com/x', 'http://qyapi.weixin.qq.com/x', 'https://qyapi.weixin.qq.com.evil.com/',
                'https://user:pw@qyapi.weixin.qq.com/x', 'https://qyapi.weixin.qq.com:8443/x'):
        with pytest.raises(alerts.WebhookRejected):
            alerts.validate_webhook({'type': 'wecom', 'url': bad})
    with pytest.raises(alerts.WebhookRejected):
        alerts.validate_webhook({'type': 'teams', 'url': 'https://hooks.slack.com/x'})


def test_truncation_keeps_limit():
    text = alerts.truncate('长' * 5000, 4000)
    assert len(text.encode('utf-8')) <= 4000 and text.endswith('详见链接）')


def test_summary_has_no_resource_names_or_presigned_urls():
    context = {'plan_id': 'p', 'run_id': 'r', 'status': 'PARTIAL', 'totals': {
        'open': 3, 'new': 1, 'new_high': 1, 'resolved': 2, 'by_severity': {'H': 1}, 'by_service': {'s3': 3}},
        'accounts': [{'account_id': '111111111111', 'status': 'SUCCEEDED', 'counts': {'open': 3}},
                     {'account_id': '222222222222', 'status': 'FAILED', 'error': 'no result.json'}],
        'new_high_checks': [{'service': 's3', 'check_id': 'PublicAccess', 'account_id': '111111111111',
                             'resources': 1}],
        'marker_stack_accounts': ['222222222222'],
        'links': {'run': 'https://console.amazonaws.cn/s3/object/b?region=cn-north-1&prefix=runs%2Fr%2F'}}
    body = alerts.summary_body(context)
    alerts.assert_no_resource_names(body, ['Bucket::secret-bucket', 'Log::app'])
    assert 'PublicAccess' in body and '222222222222' in body and 'console.amazonaws.cn' in body
    title = alerts.summary_title('p', context['totals'], 1)
    assert title == '[Service Screener] p：新增高风险 1、已修复 2、失败账号 1'
    assert alerts.summary_title('p', {}, 0).endswith('无变化')
    assert '重试 r0' in alerts.summary_title('p', {}, 0, retry_of='r0')


def test_exceptions_lifecycle():
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)
    item = exc.new_exception('111111111111', 'cloudwatch', 'SetRetentionDays', 'accepted',
                             now + timedelta(days=30), 'arn:aws-cn:iam::1:role/a', now=now,
                             requested_by_idc_user='user-a')
    with pytest.raises(exc.InvalidException, match='different'):
        exc.decide(item, 'arn:aws-cn:iam::1:role/a', now=now, approver_idc_user='user-b')
    active = exc.decide(item, 'arn:aws-cn:iam::1:role/b', now=now, approver_idc_user='user-b')
    assert active['approved_by_idc_user'] == 'user-b' and active['requested_by_idc_user'] == 'user-a'
    assert active['status'] == 'active'
    exported = exc.suppressions_for_account([active], '111111111111', now)
    assert exported == {'suppressions': [{'service': 'cloudwatch', 'rule': 'SetRetentionDays',
                                          'reason': 'accepted', 'description': active['exception_id']}]}
    assert exc.suppressions_for_account([active], '222222222222', now) == {'suppressions': []}
    _, warn_7d, _ = exc.expiry_events([active], now + timedelta(days=25))
    assert warn_7d == [active]
    expired, _, _ = exc.expiry_events([active], now + timedelta(days=31))
    assert expired == [active]
    with pytest.raises(exc.InvalidException, match='one year'):
        exc.new_exception('111111111111', 's3', 'X', 'r', now + timedelta(days=400), 'a', now=now)


def test_two_person_rule_uses_the_canonical_identity():
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)
    sso = 'arn:aws-cn:sts::123456789012:assumed-role/AWSReservedSSO_Ops_0123456789abcdef/alice'
    assert exc.idc_user_name(sso) == 'alice'
    assert exc.idc_user_name('arn:aws-cn:sts::123456789012:assumed-role/Admin/alice') is None
    # Submitted in the portal, approved through the CLI by the same person: refused.
    item = exc.new_exception('111111111111', 's3', 'X', 'r', now + timedelta(days=3), 'portal:user-a', now=now,
                             requested_by_idc_user='user-a')
    with pytest.raises(exc.InvalidException, match='different person'):
        exc.decide(item, 'arn:aws-cn:iam::1:role/AWSReservedSSO_Ops_0123456789abcdef', now=now,
                   approver_idc_user='user-a')
    # A missing canonical identity on either side refuses an approval (fail closed) but not a rejection.
    with pytest.raises(exc.InvalidException, match='canonical'):
        exc.decide(item, 'arn:aws-cn:iam::1:role/b', now=now)
    legacy = exc.new_exception('111111111111', 's3', 'X', 'r', now + timedelta(days=3), 'a', now=now)
    with pytest.raises(exc.InvalidException, match='canonical'):
        exc.decide(legacy, 'b', now=now, approver_idc_user='user-b')
    assert exc.decide(legacy, 'b', approve=False, now=now)['status'] == 'rejected'


def test_suppressions_file_is_accepted_by_scanner_manager(tmp_path):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
    from utils.SuppressionsManager import SuppressionsManager
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)
    item = exc.decide(exc.new_exception('111111111111', 's3', 'BucketVersioning', 'r', now + timedelta(days=3),
                                        'a', resource_id='Bucket::x', now=now, requested_by_idc_user='u1'),
                      'b', now=now, approver_idc_user='u2')
    path = tmp_path / 's.json'
    path.write_text(json.dumps(exc.suppressions_for_account([item], '111111111111', now)), encoding='utf-8')
    manager = SuppressionsManager()
    assert manager.load_suppressions(str(path))
    assert manager.is_suppressed('s3', 'BucketVersioning', 'Bucket::x')
    assert not manager.is_suppressed('s3', 'BucketVersioning', 'Bucket::y')


def test_trend_carry_forward_and_ou_rollup():
    accounts = [
        {'account_id': '1', 'ancestors': ['ou-a-11111111', 'ou-b-22222222', 'r-root'], 'status': 'SUCCEEDED',
         'counts': {'open': 5, 'new': 2, 'by_severity': {'H': 1}}},
        {'account_id': '2', 'ancestors': ['ou-b-22222222', 'r-root'], 'status': 'FAILED', 'counts': None},
    ]
    points = trend.build_points(accounts, {'2': {'open': 7, 'new': 3, 'by_severity': {'H': 2}}})
    assert points['ORG']['counts']['open'] == 12 and points['ORG']['counts']['new'] == 2
    assert points['ORG']['partial'] and points['ORG']['carried_forward'] == ['2']
    assert points['OU#ou-b-22222222']['accounts'] == 2 and points['OU#ou-a-11111111']['accounts'] == 1
    assert 'OU#r-root' not in points
    assert points['ACCT#1']['partial'] is False
    assert trend.annotations({'scanner_git_ref': 'b'}, {'scanner_git_ref': 'a'}) == ['scanner_git_ref']


def test_example_plans_are_valid():
    from pathlib import Path
    examples = Path(__file__).resolve().parents[1] / 'scripts' / 'examples'
    for path in sorted(examples.glob('*.json')):
        plans.validate_plan(json.loads(path.read_text(encoding='utf-8')), REGION, ['example.com'])


def test_cli_principal_arn_maps_assumed_role():
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / 'scripts' / 'monitor.py'
    spec = importlib.util.spec_from_file_location('monitor_cli', path)
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)

    class Sts:
        def get_caller_identity(self):
            return {'Arn': 'arn:aws-cn:sts::111122223333:assumed-role/AWSReservedSSO_Ops_abc/alice'}

    class Session:
        def client(self, name):
            return Sts()
    assert cli.principal_arn(Session()) == 'arn:aws-cn:iam::111122223333:role/AWSReservedSSO_Ops_abc'
