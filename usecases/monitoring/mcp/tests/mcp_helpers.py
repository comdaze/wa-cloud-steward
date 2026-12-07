import asyncio
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

MCP_DIR = Path(__file__).resolve().parent.parent
MONITORING = MCP_DIR.parent
REPOSITORY = MONITORING.parent.parent
sys.path.insert(0, str(MCP_DIR))
sys.path.insert(0, str(MONITORING / 'src' / 'shared'))
sys.path.insert(0, str(REPOSITORY / 'skills' / 'aws-service-screener' / 'scripts'))

REGION = 'cn-north-1'
ACCOUNT = '123456789012'
OTHER_ACCOUNT = '210987654321'
PLAN = 'weekly'
RUN_ID = '20261201T000000000000Z-0123abcd'
OLD_RUN_ID = '20260101T000000000000Z-0123abcd'
TABLE_ENV = {'PLANS_TABLE': 'plans', 'RUNS_TABLE': 'runs', 'FINDINGS_TABLE': 'findings', 'TREND_TABLE': 'trend',
             'EXCEPTIONS_TABLE': 'exceptions', 'BUCKET': 'monitor-bucket'}
NOW = '2026-12-07T00:00:00.000000Z'


def create_tables(dynamodb):
    def table(name, key, sort=None, gsis=()):
        attributes = {key: 'S'}
        schema = [{'AttributeName': key, 'KeyType': 'HASH'}]
        if sort:
            attributes[sort] = 'S'
            schema.append({'AttributeName': sort, 'KeyType': 'RANGE'})
        indexes = []
        for index_name, hash_key, range_key, projection in gsis:
            attributes[hash_key] = 'S'
            attributes[range_key] = 'S'
            indexes.append({'IndexName': index_name, 'KeySchema': [
                {'AttributeName': hash_key, 'KeyType': 'HASH'}, {'AttributeName': range_key, 'KeyType': 'RANGE'}],
                'Projection': projection})
        kwargs = {'TableName': name, 'KeySchema': schema, 'BillingMode': 'PAY_PER_REQUEST',
                  'AttributeDefinitions': [{'AttributeName': k, 'AttributeType': v} for k, v in attributes.items()]}
        if indexes:
            kwargs['GlobalSecondaryIndexes'] = indexes
        dynamodb.create_table(**kwargs)

    all_ = {'ProjectionType': 'ALL'}
    table('plans', 'plan_id')
    table('runs', 'pk', 'sk', [('ByPlan', 'plan_id', 'started_at', all_)])
    table('findings', 'pk', 'sk', [
        ('ByAccount', 'account_id', 'finding_id', {'ProjectionType': 'KEYS_ONLY'}),
        ('ByAccountV2', 'account_id', 'finding_id', {'ProjectionType': 'INCLUDE', 'NonKeyAttributes': [
            'status', 'severity', 'service', 'region', 'check_id', 'resource', 'first_seen_at', 'last_seen_at',
            'resolved_at']}),
        ('ByCheck', 'check_key', 'finding_id', {'ProjectionType': 'INCLUDE', 'NonKeyAttributes': [
            'account_id', 'region', 'status', 'severity', 'first_seen_at', 'last_seen_at', 'resolved_at',
            'resource']})])
    table('trend', 'pk', 'sk')
    table('exceptions', 'exception_id')


@pytest.fixture
def aws(monkeypatch):
    moto = pytest.importorskip('moto')
    for key, value in TABLE_ENV.items():
        monkeypatch.setenv(key, value)
    for key in ('AWS_REGION', 'AWS_DEFAULT_REGION'):
        monkeypatch.setenv(key, REGION)
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'testing')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'testing')
    monkeypatch.delenv('KMS_KEY_ARN', raising=False)
    monkeypatch.delenv('MAX_RESULT_BYTES', raising=False)
    with moto.mock_aws():
        import boto3
        dynamodb = boto3.resource('dynamodb', region_name=REGION)
        create_tables(dynamodb)
        s3 = boto3.client('s3', region_name=REGION)
        s3.create_bucket(Bucket=TABLE_ENV['BUCKET'], CreateBucketConfiguration={'LocationConstraint': REGION})
        from monitor.store import Store
        yield Store(dynamodb=dynamodb, s3=s3, env=dict(os.environ))


class Clock:
    def __init__(self, value):
        self.value = value

    def __call__(self):
        return self.value


@pytest.fixture
def codec():
    from cursor import CursorCodec, StaticKeys
    return CursorCodec(StaticKeys(b'k' * 32))


@pytest.fixture
def now():
    from monitor.common import parse_iso
    return parse_iso(NOW)


def run_item(run_id=RUN_ID, started='2026-12-01T00:00:00.000000Z', accounts=(ACCOUNT,), **extra):
    item = {'run_id': run_id, 'plan_id': PLAN, 'status': 'SUCCEEDED', 'trigger': 'schedule', 'started_at': started,
            'completed_at': started, 'account_ids': list(accounts), 'accounts_total': len(accounts),
            'accounts_ingested': len(accounts), 'accounts_failed': 0, 'scanner_git_ref': 'abc1234',
            'regions': ['cn-north-1'], 'services': 'DEFAULT', 'plan': {'plan_id': PLAN, 'secret': 'x'},
            'totals': {'open': 3}}
    item.update(extra)
    return item


def state(finding_id, account=ACCOUNT, service='ec2', check='EC2NewGen', region='cn-north-1', severity='L',
          status='open', resource='i-1'):
    return {'finding_id': finding_id, 'account_id': account, 'region': region, 'service': service,
            'check_id': check, 'resource': resource, 'severity': severity, 'category': 'CP', 'bp_ids': [],
            'status': status, 'first_seen_at': '2026-11-01T00:00:00.000000Z',
            'last_seen_at': '2026-12-01T00:00:00.000000Z', 'last_observed_started_at': '2026-12-01T00:00:00.000000Z'}


def fid(n):
    return '{:064x}'.format(n)


@pytest.fixture
def seeded(aws):
    """Phase 1 data written through the phase 1 write paths of the store."""
    store = aws
    store.put_run(run_item())
    store.put_run(run_item(OLD_RUN_ID, '2026-01-01T00:00:00.000000Z'))
    store.put_run(run_item('20261202T000000000000Z-0123abcd', '2026-12-02T00:00:00.000000Z',
                           accounts=(ACCOUNT, OTHER_ACCOUNT)))
    store.put_account_result(RUN_ID, ACCOUNT, {'status': 'SUCCEEDED', 'counts': {'open': 3}, 'error': None})
    store.put_registry(ACCOUNT, {'ancestors': ['ou-aaaa-11111111', 'ou-aaaa-22222222', 'r-aaaa'],
                                 'last_run_id': RUN_ID, 'last_seen_at': NOW})
    store.put_registry(OTHER_ACCOUNT, {'ancestors': ['ou-aaaa-22222222', 'r-aaaa'], 'left_org': True})
    states = [state(fid(1)), state(fid(2), severity='H', status='resolved'),
              state(fid(3), service='s3', check='S3Public', severity='H'),
              state(fid(4), account=OTHER_ACCOUNT, region='cn-northwest-1')]
    for item in states:
        assert store.write_state(item)
    store.write_observations([{'finding_id': fid(1), 'outcome': 'failing', 'run_id': RUN_ID, 'applied': True},
                              {'finding_id': fid(1), 'outcome': 'failing', 'run_id': OLD_RUN_ID, 'applied': True}],
                             '2026-12-01T00:00:00.000000Z')
    store.put_trend_point(PLAN, 'ORG', '2026-12-01T00:00:00.000000Z', RUN_ID,
                          {'counts': {'open': 3, 'hri': 1, 'by_severity': {'H': 1, 'L': 2}}, 'partial': False,
                           'accounts': 1, 'carried_forward': [], 'status': 'SUCCEEDED', 'annotations': []})
    store.put_trend_point(PLAN, 'ORG', '2026-01-01T00:00:00.000000Z', OLD_RUN_ID,
                          {'counts': {'open': 9}, 'partial': True, 'accounts': 1, 'carried_forward': [],
                           'status': 'PARTIAL', 'annotations': ['scanner_git_ref']})
    from monitor.exceptions import new_exception
    from monitor.common import parse_iso
    item = new_exception(ACCOUNT, 'ec2', 'EC2NewGen', 'accepted', '2027-01-01T00:00:00Z', 'requester-arn',
                         now=parse_iso(NOW))
    item.update({'status': 'active', 'approved_by': 'approver-arn'})
    store.put_exception(item)
    return store


def put_reports(store, run_id=RUN_ID, account=ACCOUNT, entries=3, resources=5):
    prefix = 'runs/{}/accounts/{}/'.format(run_id, account)
    summary = {'schema_version': 'service-screener.summary.v1', 'scan': {'account_id': account},
               'finding_profile': {'H': 1}, 'top_findings': [{'check': 'x'}],
               'well_architected': {'catalog': {'sha256': 'abc'}, 'human_review_ledger': [
                   {'bp_id': 'SEC01-BP01', 'automated_evidence': 'PASS'},
                   {'bp_id': 'SEC02-BP01', 'automated_evidence': 'FAIL'},
                   {'bp_id': 'COST01-BP01', 'automated_evidence': 'NO_AUTOMATED_EVIDENCE'}]}}
    plan = [{'bp_id': 'SEC01-BP01', 'bp_title': 't', 'bp_url': 'u', 'risk_level': 'High', 'question_id': 'SEC01',
             'area_id': 'sec', 'entry_ids': ['R-001', 'R-002'], 'affected_count': 10},
            {'bp_id': 'COST01-BP01', 'area_id': 'cost', 'risk_level': 'Low', 'entry_ids': ['R-003']}]
    report_entries = [{'id': 'R-{:03d}'.format(i + 1), 'service': 'ec2', 'check_id': 'EC2Check{}'.format(i),
                       'title': 'title', 'severity': 'H', 'category': 'S', 'affected_count': resources,
                       'primary_bp': 'SEC01-BP01', 'bp_ids': ['SEC01-BP01'],
                       'affected_resources': [{'region': 'cn-north-1', 'resource': 'r-{}'.format(n)}
                                              for n in range(resources)]} for i in range(entries)]
    remediation = {'schema_version': 'x', 'scan': {'account_id': account}, 'totals': {'hri': 1},
                   'catalog': {'sha256': 'abc'}, 'risk_summary': [{'area_id': 'sec', 'hri': 1}],
                   'improvement_plan': plan, 'entries': report_entries}
    store.put_json(prefix + 'summary-report.json', summary)
    store.put_json(prefix + 'remediation-report.json', remediation)
    store.put_text(prefix + 'summary-report.md', '# Summary\n' + 'line\n' * 10)
    store.put_text(prefix + 'summary-report.zh-CN.md', '# 摘要\n')
    return summary, remediation


class Mcp:
    """In-memory FastMCP client for tool tests."""

    def __init__(self, server):
        self.server = server

    def call(self, name, **arguments):
        from fastmcp import Client

        async def run():
            async with Client(self.server) as client:
                return await client.call_tool(name, arguments, raise_on_error=False)
        return asyncio.run(run())

    def data(self, name, **arguments):
        result = self.call(name, **arguments)
        assert not result.is_error, result.content
        return result.structured_content

    def list_tools(self):
        from fastmcp import Client

        async def run():
            async with Client(self.server) as client:
                return await client.list_tools()
        return asyncio.run(run())


@pytest.fixture
def make_server(seeded, codec, now, tmp_path):
    def build(index=None, **kwargs):
        from server import create_server
        path = tmp_path / 'check-index.json'
        path.write_text(json.dumps(index or {'checks': {}, 'best_practices': {}}), encoding='utf-8')
        return create_server(seeded, codec, check_index_path=path, clock=Clock(now), **kwargs)
    return build


@pytest.fixture
def mcp(make_server):
    return Mcp(make_server())


class LocalServer:
    """The ASGI app on a loopback port (uvicorn in a thread) for raw HTTP protocol tests."""

    def __init__(self, app):
        import uvicorn
        self.config = uvicorn.Config(app, host='127.0.0.1', port=0, log_level='warning', lifespan='on')
        self.server = uvicorn.Server(self.config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        for _ in range(100):
            if self.server.started and self.server.servers:
                break
            time.sleep(0.05)
        port = self.server.servers[0].sockets[0].getsockname()[1]
        self.base = 'http://127.0.0.1:{}'.format(port)
        return self

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(timeout=10)
