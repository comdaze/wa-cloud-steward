"""End-to-end with moto: dispatcher -> scan artifacts -> ingest -> finalizer -> alert payloads."""

import hashlib
import json

import pytest

from conftest import load_handler
from monitor.common import key_result
from monitor.keys import finding_id

dispatcher = load_handler('dispatcher')
ingest = load_handler('ingest')
finalizer = load_handler('finalizer')
watchdog = load_handler('watchdog')

A1, A2 = '111111111111', '333333333333'
REGION = 'cn-north-1'


class FakeBatch:
    def __init__(self):
        self.submitted = []
        self.reasons = {}

    def submit_job(self, **kwargs):
        self.submitted.append(kwargs)
        return {'jobId': 'job-{}'.format(len(self.submitted))}

    def describe_jobs(self, jobs):
        return {'jobs': [{'jobId': job, 'status': 'FAILED', 'statusReason': self.reasons.get(job, 'Host EC2 terminated')}
                         for job in jobs]}


def discovery():
    return {'organization': {'id': 'o-exampleorg1', 'management_account_id': '000000000000'},
            'accounts': [{'id': A1, 'active': True, 'ancestors': ['ou-abcd-11111111', 'r-abcd']},
                         {'id': A2, 'active': True, 'ancestors': ['r-abcd']}]}


PLAN = {
    'plan_id': 'org', 'revision': 1, 'enabled': True,
    'target': {'type': 'accounts', 'accounts': [A1, A2], 'role_name': 'ServiceScreenerRole'},
    'regions': [REGION], 'services': ['cloudwatch'], 'frameworks': 'DEFAULT',
    'schedule': {'expression': 'rate(1 day)', 'timezone': 'Asia/Shanghai'},
    'notifications': {'emails': ['ops@example.com'], 'webhooks': []},
}


def put(store, key, value):
    data = json.dumps(value).encode('utf-8')
    store.s3.put_object(Bucket=store.bucket, Key=key, Body=data)
    return {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}


def write_scan(store, run_id, account_id, resources, status='SUCCEEDED', evaluated=('SetRetentionDays',)):
    prefix = 'runs/{}/accounts/{}/'.format(run_id, account_id)
    report = {'scan': {'account_id': account_id}, 'totals': {'hri': 0, 'mri': len(resources)}, 'coverage_gaps': [],
              'entries': [{'service': 'cloudwatch', 'check_id': 'SetRetentionDays', 'severity': 'H', 'category': 'O',
                           'bp_ids': [], 'affected_resources': [{'region': REGION, 'resource': r} for r in resources]}]
              if resources else []}
    evaluation = {'schema_version': 1, 'account_id': account_id, 'services': {'cloudwatch': {REGION: {
        'inventory_complete': True,
        'resources': {'Log::app': {'evaluated': list(evaluated), 'not_evaluated': [], 'unknown': False}}}}}}
    files = {'remediation-report.json': put(store, prefix + 'remediation-report.json', report),
             'api-evaluation.json': put(store, prefix + 'api-evaluation.json', evaluation)}
    put(store, key_result(run_id, account_id), {'run_id': run_id, 'account_id': account_id, 'status': status,
                                                'files': files, 'scanner_version': 'abc'})


def batch_done(store, batch, run_id, recorder, status='SUCCEEDED'):
    return finalizer.handler({'source': 'aws.batch', 'detail': {
        'jobName': 'scan-' + run_id, 'status': status, 'arrayProperties': {'size': 2}}}, None,
        store=store, batch=batch, alert=recorder)


def dispatch(store, batch, recorder, trigger='manual', **extra):
    result = dispatcher.handler(dict({'plan_id': 'org', 'trigger': trigger}, **extra), None, store=store,
                                batch=batch, discover=lambda region: discovery(), alert=recorder)
    assert result['status'] == 'RUNNING', result
    return result['run_id']


def ingest_all(store, run_id, accounts, recorder):
    for account_id in accounts:
        ingest.process_account(store, run_id, account_id,
                               finalize=lambda payload: finalizer.finalize(store, payload['run_id'], recorder))


@pytest.fixture
def stack(aws, recorder):
    aws.plans.put_item(Item=PLAN)
    return aws, FakeBatch(), recorder


def test_full_cycle_new_then_fixed(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    prepare, scan = batch.submitted[0], batch.submitted[1]
    assert prepare['containerOverrides']['command'] == ['prepare']
    assert scan['arrayProperties'] == {'size': 2} and scan['dependsOn'] == [{'jobId': 'job-1'}]
    manifest = store.get_json('runs/{}/accounts.json'.format(run1))
    assert manifest['accounts'][0]['role_arn'] == 'arn:aws-cn:iam::{}:role/ServiceScreenerRole'.format(A1)
    assert store.get_json('runs/{}/accounts/{}/suppressions.json'.format(run1, A1)) == {'suppressions': []}

    write_scan(store, run1, A1, ['Log::app'])
    write_scan(store, run1, A2, [])
    ingest_all(store, run1, [A1, A2], recorder)
    assert not recorder.of_type('summary')  # Batch has not ended yet
    batch_done(store, batch, run1, recorder)
    run = store.get_run(run1)
    assert run['status'] == 'SUCCEEDED' and store.get_lock('org') is None
    summary = recorder.of_type('summary')[0]
    assert summary['totals']['new_high'] == 1 and summary['totals']['open'] == 1
    assert store.latest_trend_point('org', 'ACCT#' + A1)['counts']['open'] == 1
    fid = finding_id(A1, REGION, 'cloudwatch', 'SetRetentionDays', 'Log::app')
    assert store.account_states(A1)[fid]['status'] == 'open'

    run2 = dispatch(store, batch, recorder)
    write_scan(store, run2, A1, [])
    write_scan(store, run2, A2, [])
    batch_done(store, batch, run2, recorder)  # Batch end arrives first this time
    assert store.get_run(run2)['status'] == 'RUNNING'
    ingest_all(store, run2, [A1, A2], recorder)
    assert store.get_run(run2)['status'] == 'SUCCEEDED'
    assert store.account_states(A1)[fid]['status_reason'] == 'fixed'
    summaries = recorder.of_type('summary')
    assert len(summaries) == 2 and summaries[1]['totals']['resolved'] == 1
    assert summaries[1]['previous_totals']['open'] == 1
    # A late duplicate never finalizes twice.
    finalizer.finalize(store, run2, recorder)
    assert len(recorder.of_type('summary')) == 2


def test_failed_account_partial_and_carried_forward(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    write_scan(store, run1, A1, ['Log::app'])
    write_scan(store, run1, A2, [])
    ingest_all(store, run1, [A1, A2], recorder)
    batch_done(store, batch, run1, recorder)

    run2 = dispatch(store, batch, recorder)
    write_scan(store, run2, A2, [])  # A1 container was killed: no result.json
    ingest_all(store, run2, [A2], recorder)
    batch_done(store, batch, run2, recorder, status='FAILED')
    run = store.get_run(run2)
    assert run['status'] == 'PARTIAL'
    item = store.account_results(run2)[A1]
    assert item['status'] == 'FAILED' and 'Host EC2 terminated' in item['error']
    point = store.latest_trend_point('org', 'ORG')
    assert point['partial'] and point['counts']['open'] == 1 and point['carried_forward'] == [A1]
    summary = recorder.of_type('summary')[-1]
    assert summary['marker_stack_accounts'] == [A1]
    fid = finding_id(A1, REGION, 'cloudwatch', 'SetRetentionDays', 'Log::app')
    assert store.account_states(A1)[fid]['status'] == 'open'


def test_scanner_failure_result_keeps_state(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    write_scan(store, run1, A1, ['Log::app'])
    write_scan(store, run1, A2, [])
    ingest_all(store, run1, [A1, A2], recorder)
    batch_done(store, batch, run1, recorder)
    run2 = dispatch(store, batch, recorder)
    write_scan(store, run2, A1, [], status='FAILED')
    write_scan(store, run2, A2, [])
    ingest_all(store, run2, [A1, A2], recorder)
    batch_done(store, batch, run2, recorder)
    fid = finding_id(A1, REGION, 'cloudwatch', 'SetRetentionDays', 'Log::app')
    assert store.account_states(A1)[fid]['status'] == 'open'
    assert store.get_run(run2)['status'] == 'PARTIAL'


def test_tampered_artifact_is_a_failed_account(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    write_scan(store, run1, A1, ['Log::app'])
    store.s3.put_object(Bucket=store.bucket, Key='runs/{}/accounts/{}/remediation-report.json'.format(run1, A1),
                        Body=b'{}')
    assert ingest.process_account(store, run1, A1, finalize=lambda p: None) == 'FAILED'
    assert 'SHA-256' in store.account_results(run1)[A1]['error']
    assert ingest.process_account(store, run1, A1, finalize=lambda p: None) == 'duplicate'


def test_lock_blocks_second_run_and_retry_only_failed(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    blocked = dispatcher.handler({'plan_id': 'org', 'trigger': 'schedule'}, None, store=store, batch=batch,
                                 discover=lambda region: discovery(), alert=recorder)
    assert blocked['status'] == 'LOCKED' and recorder.of_type('previous_running')
    write_scan(store, run1, A2, [])
    ingest_all(store, run1, [A2], recorder)
    batch_done(store, batch, run1, recorder, status='FAILED')
    retry = dispatch(store, batch, recorder, trigger='retry', retry_of=run1)
    assert store.get_run(retry)['account_ids'] == [A1]
    assert 'arrayProperties' not in batch.submitted[-1]  # one account is a single job


def test_ingest_handler_reads_sqs_s3_events(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    write_scan(store, run1, A1, ['Log::app'])
    body = json.dumps({'Records': [{'s3': {'object': {'key': key_result(run1, A1)}}}]})
    result = ingest.handler({'Records': [{'messageId': 'm1', 'body': body}]}, None, store=store,
                            finalize=lambda p: None)
    assert result == {'batchItemFailures': []}
    assert store.account_results(run1)[A1]['status'] == 'SUCCEEDED'


def test_account_left_org_goes_out_of_scope(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    write_scan(store, run1, A1, ['Log::app'])
    write_scan(store, run1, A2, [])
    ingest_all(store, run1, [A1, A2], recorder)
    batch_done(store, batch, run1, recorder)
    gone = discovery()
    gone['accounts'] = [a for a in gone['accounts'] if a['id'] != A1]
    result = dispatcher.handler({'plan_id': 'org', 'trigger': 'manual'}, None, store=store, batch=batch,
                                discover=lambda region: gone, alert=recorder)
    run2 = result['run_id']
    write_scan(store, run2, A2, [])
    ingest_all(store, run2, [A2], recorder)
    batch_done(store, batch, run2, recorder)
    fid = finding_id(A1, REGION, 'cloudwatch', 'SetRetentionDays', 'Log::app')
    state = store.account_states(A1)[fid]
    assert state['status'] == 'out_of_scope' and state['status_reason'] == 'account_left_org'


def test_watchdog_timeout_and_missed(stack, monkeypatch):
    from datetime import timedelta
    from monitor.common import utc_now
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder, trigger='schedule')
    later = utc_now() + timedelta(days=2)
    summary = watchdog.handler({}, None, store=store, alert=recorder, now=later)
    assert summary['timed_out'] == [run1] and store.get_run(run1)['status'] == 'TIMED_OUT'
    assert store.get_lock('org') is None
    assert summary['missed'] == ['org']
    again = watchdog.handler({}, None, store=store, alert=recorder, now=later)
    assert again['missed'] == [] and len(recorder.of_type('missed_run')) == 1


def test_region_dropped_from_every_plan_goes_out_of_scope(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    write_scan(store, run1, A1, ['Log::app'])
    write_scan(store, run1, A2, [])
    ingest_all(store, run1, [A1, A2], recorder)
    batch_done(store, batch, run1, recorder)
    store.plans.put_item(Item=dict(PLAN, revision=2, regions=['cn-northwest-1']))
    run2 = dispatch(store, batch, recorder)
    for account_id in (A1, A2):
        write_scan(store, run2, account_id, [])
    ingest_all(store, run2, [A1, A2], recorder)
    batch_done(store, batch, run2, recorder)
    fid = finding_id(A1, REGION, 'cloudwatch', 'SetRetentionDays', 'Log::app')
    state = store.account_states(A1)[fid]
    assert state['status'] == 'out_of_scope' and state['status_reason'] == 'no_plan_covers'
    assert store.get_run(run2)['scope_changes'] == 1
