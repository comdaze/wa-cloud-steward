"""Reports, webhook channels, audit (design 6.2, 6.4, 7)."""

import base64
import gzip
import io
import json
import zipfile
from datetime import timedelta

import pytest
from conftest import sign_in

RUN = '20261207T000000000000Z-abcdef12'
ACCOUNT = '111111111111'
OTHER_ACCOUNT = '2' * 12
G = {'viewer': 'g-viewer', 'operator': 'g-operator', 'approver': 'g-approver', 'admin': 'g-admin'}


def login(world, role, name=None):
    name = name or 'user-' + role
    return sign_in(world, name=name, user_id='u-' + name, groups=(G[role],))[0]


def seed_run(world, started=None):
    started = started or world.clock().strftime('%Y-%m-%dT%H:%M:%S.%fZ')
    world.store.put_run({'run_id': RUN, 'plan_id': 'org', 'status': 'SUCCEEDED', 'started_at': started})
    world.store.put_account_result(RUN, ACCOUNT, {'status': 'SUCCEEDED', 'counts': {}})
    prefix = 'runs/{}/accounts/{}/'.format(RUN, ACCOUNT)
    for name, body in (('summary-report.md', b'# hi'), ('scan.log', b'log line'), ('api-full.json', b'{}')):
        world.s3.put_object(Bucket='monitor-bucket', Key=prefix + name, Body=body)
    world.s3.put_object(Bucket='monitor-bucket', Key='runs/{}/trend-summary.json'.format(RUN), Body=b'{"t":1}')


def put_zip(world, entries, raw=None):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for entry, data in entries:
            archive.writestr(entry, data)
    world.s3.put_object(Bucket='monitor-bucket', Key='runs/{}/accounts/{}/report.zip'.format(RUN, ACCOUNT),
                        Body=raw or buffer.getvalue())


def url(name):
    return '/api/v1/reports/{}/{}/{}'.format(RUN, ACCOUNT, name)


def test_whitelist_and_scan_log_is_operator_only(world):
    seed_run(world)
    viewer, operator = login(world, 'viewer'), login(world, 'operator')
    assert viewer.get(url('summary-report.md')).text == '# hi'
    assert viewer.get(url('scan.log')).status_code == 403 and operator.get(url('scan.log')).text == 'log line'
    for bad in ('secret.txt', '..%2Fplan.json', 'index.html', 'report.zip.bak'):
        assert viewer.get(url(bad)).status_code in (404, 400)
    assert viewer.get('/api/v1/reports/{}/trend-summary.json'.format(RUN)).json() == {'t': 1}
    assert viewer.get('/api/v1/reports/{}/{}/summary-report.md'.format(RUN, OTHER_ACCOUNT)).status_code == 404
    assert viewer.get('/api/v1/reports/nope/{}/summary-report.md'.format(ACCOUNT)).status_code == 404
    downloads = [i for i in world.dynamodb.Table('audit').scan()['Items'] if i['event'] == 'report_download']
    assert downloads and all(d['phase'] == 'intent' for d in downloads)


def test_expired_report(world):
    seed_run(world, started=(world.clock() - timedelta(days=40)).strftime('%Y-%m-%dT%H:%M:%S.%fZ'))
    response = login(world, 'viewer').get(url('summary-report.md'))
    assert response.status_code == 404 and response.json()['error'] == 'report_expired'


def test_html_report_is_sandboxed_single_file(world):
    seed_run(world)
    put_zip(world, [('index.html', '<html><script>1</script></html>'), ('assets/big.js', 'x' * 1000)])
    response = login(world, 'viewer').get(url('html'))
    assert response.status_code == 200 and response.text.startswith('<html>')
    csp = response.headers['content-security-policy']
    assert csp.startswith('sandbox allow-scripts;') and 'allow-same-origin' not in csp
    assert "frame-ancestors 'self'" in csp and "connect-src 'none'" in csp
    assert response.headers['x-content-type-options'] == 'nosniff' and 'no-store' in response.headers['cache-control']
    other = login(world, 'viewer', 'v2').get('/api/v1/me')
    assert "frame-ancestors 'none'" in other.headers['content-security-policy']


@pytest.mark.parametrize('entries,message', [
    ([('../evil', 'x'), ('index.html', 'ok')], 'unsafe'),
    ([('/abs', 'x'), ('index.html', 'ok')], 'unsafe'),
    ([('a\\b', 'x'), ('index.html', 'ok')], 'unsafe'),
    ([('index.html', 'ok'), ('index.html', 'again')], 'duplicate'),
    ([('index.html', 'a' * 5_000_000)], 'ratio'),
    ([('other.html', 'ok')], 'index.html'),
])
def test_zip_rejections(world, entries, message):
    seed_run(world)
    put_zip(world, entries)
    response = login(world, 'viewer').get(url('html'))
    assert response.status_code in (404, 422) and message in response.json()['message']


def test_zip_symlink_and_entry_count_are_rejected(world):
    seed_run(world)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        link = zipfile.ZipInfo('link')
        link.external_attr = 0o120777 << 16
        archive.writestr(link, 'index.html')
        archive.writestr('index.html', 'ok')
    put_zip(world, [], raw=buffer.getvalue())
    assert login(world, 'viewer').get(url('html')).json()['message'] == 'symbolic link'
    put_zip(world, [('f%d' % i, 'x') for i in range(2001)] + [('index.html', 'ok')])
    assert 'too many' in login(world, 'viewer').get(url('html')).json()['message']


def test_zip_entry_size_limit(world, monkeypatch):
    from portal import reports
    seed_run(world)
    put_zip(world, [('index.html', 'x' * 200_000)])
    monkeypatch.setattr(reports, 'ENTRY_MAX_BYTES', 100_000)
    assert login(world, 'viewer').get(url('html')).status_code == 422


def test_zip_stream_larger_than_declared_is_aborted_and_released(world, monkeypatch, tmp_path):
    from portal import reports
    seed_run(world)
    put_zip(world, [('index.html', 'ok')])  # declares 2 bytes
    real_open = zipfile.ZipFile.open
    monkeypatch.setattr(zipfile.ZipFile, 'open', lambda self, info, *a, **k: io.BytesIO(b'x' * 5000))
    monkeypatch.setattr(reports, 'CHUNK', 1000)
    key = 'runs/{}/accounts/{}/report.zip'.format(RUN, ACCOUNT)
    stream, size = reports.open_html(world.s3, 'monitor-bucket', key, tmp_dir=str(tmp_path))
    assert size == 2
    with pytest.raises(reports.ReportError) as raised:
        list(stream)
    assert raised.value.status == 422 and 'larger than declared' in raised.value.message
    assert list(tmp_path.iterdir()) == []  # temp archive removed
    monkeypatch.setattr(zipfile.ZipFile, 'open', real_open)
    # semaphore was released: every slot can still be taken
    held = [reports._SEMAPHORE.acquire(timeout=0.1) for _ in range(reports.CONCURRENT_ZIPS)]
    for _ in held:
        reports._SEMAPHORE.release()
    assert all(held)


def test_zip_concurrency_limit_gives_503(world, monkeypatch):
    from portal import reports
    seed_run(world)
    put_zip(world, [('index.html', 'ok')])
    monkeypatch.setattr(reports, 'QUEUE_WAIT_SECONDS', 0.05)
    held = [reports._SEMAPHORE.acquire() for _ in range(reports.CONCURRENT_ZIPS)]
    try:
        assert login(world, 'viewer').get(url('html')).status_code == 503
    finally:
        for _ in held:
            reports._SEMAPHORE.release()
    assert login(world, 'viewer', 'v3').get(url('html')).status_code == 200


def test_temp_files_are_removed(world, tmp_path, monkeypatch):
    seed_run(world)
    put_zip(world, [('index.html', 'ok')])
    monkeypatch.setattr('tempfile.tempdir', str(tmp_path))
    login(world, 'viewer').get(url('html'))
    assert list(tmp_path.iterdir()) == []


# ---- channels (6.4) ----

def test_channel_lifecycle_and_never_reads_back(world):
    admin = login(world, 'admin')
    body = {'name': 'wecom-ops', 'type': 'wecom', 'url': 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k'}
    assert admin.post('/api/v1/settings/channels', json=body).json()['configured'] is True
    assert admin.post('/api/v1/settings/channels', json=body).status_code == 409
    listed = admin.get('/api/v1/settings/channels').json()['items']
    assert listed == [{'name': 'wecom-ops', 'configured': True}]
    assert admin.post('/api/v1/settings/channels/wecom-ops/test').json()['sent'] == ['webhook:x']
    assert world.lambda_client.calls[-1] == ('alert', {'type': 'test', 'channel': 'wecom-ops'})
    assert admin.delete('/api/v1/settings/channels/wecom-ops').status_code == 200
    assert admin.get('/api/v1/settings/channels').json()['items'] == []
    # same name while the secret waits for deletion: restored, then updated
    assert admin.post('/api/v1/settings/channels', json=dict(body, url=body['url'] + '2')).status_code == 200
    secret = world.secrets.get_secret_value(SecretId='service-screener-monitor/webhook/wecom-ops')['SecretString']
    assert json.loads(secret)['url'].endswith('key=k2')
    rows = world.dynamodb.Table('audit').scan()['Items']
    assert {('channel_create', 'result'), ('channel_delete', 'intent')} <= {(i['event'], i['phase']) for i in rows}
    assert 'qyapi' not in json.dumps(rows, default=str)


@pytest.mark.parametrize('name', ['A', 'a', '../x', 'a/b', 'a.b', '-ab', 'x' * 64])
def test_channel_name_rules(world, name):
    body = {'name': name, 'type': 'wecom', 'url': 'https://qyapi.weixin.qq.com/x'}
    assert login(world, 'admin').post('/api/v1/settings/channels', json=body).status_code == 400


def test_channel_host_allowlist_and_private_resolution(world):
    from portal.channels import Channels
    admin = login(world, 'admin')
    bad = {'name': 'evil', 'type': 'wecom', 'url': 'https://attacker.example.com/hook'}
    assert admin.post('/api/v1/settings/channels', json=bad).json()['error'] == 'webhook_rejected'
    world.deps.channels = Channels(world.secrets, world.settings.webhook_prefix,
                                   resolver=lambda host, port: [(2, 1, 6, '', ('10.0.0.8', port))])
    good = {'name': 'internal', 'type': 'wecom', 'url': 'https://qyapi.weixin.qq.com/x'}
    assert admin.post('/api/v1/settings/channels', json=good).json()['error'] == 'webhook_rejected'


def test_channel_host_that_does_not_resolve_is_rejected_at_save_time(world):
    from portal.channels import Channels
    admin = login(world, 'admin')

    def dns_down(host, port):
        raise OSError('Temporary failure in name resolution')
    world.deps.channels = Channels(world.secrets, world.settings.webhook_prefix, resolver=dns_down)
    body = {'name': 'later', 'type': 'wecom', 'url': 'https://qyapi.weixin.qq.com/x'}
    response = admin.post('/api/v1/settings/channels', json=body)
    assert response.status_code == 400 and response.json()['error'] == 'webhook_rejected'


# ---- audit (7) ----

def test_audit_page_and_filters(world):
    op, approver = login(world, 'operator', 'olga'), login(world, 'approver', 'adam')
    op.post('/api/v1/plans/x/runs')
    page = approver.get('/api/v1/audit').json()
    assert ('login', 'result') in {(i['event'], i['phase']) for i in page['items']} and page['incomplete'] is False
    assert all('pk' not in i and 'sk' not in i for i in page['items'])
    mine = approver.get('/api/v1/audit', params={'actor': 'u-olga'}).json()['items']
    assert mine and {i['actor'] for i in mine} == {'u-olga'}
    assert approver.get('/api/v1/audit', params={'limit': 1}).json()['next_cursor']


def test_audit_records_are_never_overwritten(world):
    from portal import audit_core
    record = audit_core.build_record('login', 'result', 'e1', actor='u', now=world.clock())
    table = world.dynamodb.Table('audit')
    assert audit_core.put_record(table, record) is True
    assert audit_core.put_record(table, dict(record, result='tampered')) is False
    assert table.get_item(Key={'pk': record['pk'], 'sk': record['sk']})['Item'].get('result') is None


def test_reconcile_marks_missing_results(world):
    from portal import audit_core as core
    table = world.dynamodb.Table('audit')
    old = world.clock() - timedelta(minutes=30)
    core.put_record(table, core.build_record('run_trigger', 'intent', 'lost', actor='u1', now=old))
    core.put_record(table, core.build_record('run_trigger', 'intent', 'fresh', actor='u1', now=world.clock()))
    core.put_record(table, core.build_record('export', 'intent', 'read', actor='u1', now=old))
    core.put_record(table, core.build_record('run_trigger', 'intent', 'done', actor='u1', now=old))
    core.put_record(table, core.build_record('run_trigger', 'result', 'done', actor='u1', result='ok', now=old))
    assert core.reconcile(table, now=world.clock()) == 1
    assert core.reconcile(table, now=world.clock()) == 0
    rows = [i for i in table.scan()['Items'] if i['phase'] == 'reconcile']
    assert len(rows) == 1 and rows[0]['event_id'] == 'lost' and rows[0]['result'] == 'unknown'
    assert any(i.get('unknown_result') for i in login(world, 'approver').get('/api/v1/audit').json()['items'])


def cloudtrail_file(calls):
    records = [{'eventID': eid, 'eventTime': '2026-12-07T01:00:00Z', 'eventSource': 'bedrock-agentcore.amazonaws.com',
                'userIdentity': {'arn': arn}, 'sourceIPAddress': '10.0.0.1', 'additionalEventData': {'mcpSessionId': sid}}
               for eid, arn, sid in calls]
    return gzip.compress(json.dumps({'Records': records}).encode())


def runtime_log_event(messages, base_ms):
    data = {'logEvents': [{'id': str(i), 'timestamp': base_ms + i, 'message': json.dumps(m)}
                          for i, m in enumerate(messages)]}
    return {'awslogs': {'data': base64.b64encode(gzip.compress(json.dumps(data).encode())).decode()}}


def load_ingest():
    import importlib.util
    import sys
    from pathlib import Path
    from portal import audit_core
    sys.modules['audit_core'] = audit_core
    path = Path(__file__).resolve().parent.parent / 'lambda' / 'audit_ingest' / 'handler.py'
    spec = importlib.util.spec_from_file_location('audit_ingest_handler', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ingest_who_and_what_by_session_and_conflict(world):
    ingest = load_ingest()
    key = 'AWSLogs/x/CloudTrail/cn-north-1/2026/12/07/a.json.gz'
    sso = 'arn:aws-cn:sts::1:assumed-role/AWSReservedSSO_A_0123456789abcdef/'
    world.s3.put_object(Bucket='monitor-bucket', Key=key, Body=cloudtrail_file(
        [('e1', sso + 'alice', 'sess-1'), ('e2', sso + 'bob', 'sess-1')]))
    s3_event = {'Records': [{'s3': {'bucket': {'name': 'monitor-bucket'}, 'object': {'key': key}}}]}
    table = world.dynamodb.Table('audit')
    assert ingest.handler(s3_event, None, table=table, s3=world.s3)['written'] == 2
    assert ingest.handler(s3_event, None, table=table, s3=world.s3)['written'] == 0  # replays are idempotent
    base_ms = int(world.clock().timestamp() * 1000)
    ingest.handler(runtime_log_event([{'mcp-session-id': 'sess-1', 'method': 'tools/call', 'tool': 'query_findings',
                                       'arguments': {'account_id': ACCOUNT}},
                                      {'mcp-session-id': 'sess-1', 'method': 'tools/call', 'tool': 'get_posture'}],
                                     base_ms), None, table=table)
    result = login(world, 'approver').get('/api/v1/audit', params={
        'session_id': 'sess-1', 'since': '2026-12-06T00:00:00Z', 'until': '2099-12-07T00:00:00Z'}).json()
    tools = {i.get('tool') for i in result['items']} - {None}
    actors = {i.get('actor') for i in result['items'] if i.get('event') == 'mcp_call'} - {None}
    assert tools == {'query_findings', 'get_posture'} and len(actors) == 2
    assert result['session_users_conflict'] is True and result['incomplete'] is False


def test_audit_incomplete_when_ingest_fails_or_trail_is_off(world):
    ingest = load_ingest()
    table = world.dynamodb.Table('audit')
    bad = {'Records': [{'s3': {'bucket': {'name': 'monitor-bucket'}, 'object': {'key': 'missing.json.gz'}}}]}
    with pytest.raises(Exception):
        ingest.handler(bad, None, table=table, s3=world.s3)
    approver = login(world, 'approver')
    page = approver.get('/api/v1/audit').json()
    assert page['incomplete'] is True and isinstance(page['items'], list)
    assert all(i.get('event') != 'ingest_status' for i in page['items'])
    world.settings.mcp_audit_enabled = False
    assert approver.get('/api/v1/audit').json()['incomplete'] is True
