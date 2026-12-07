"""Phase 2 design 3.2 / 11.1 "index write path": check_key on STATE items only, backfill, index switch."""

import importlib.util
from pathlib import Path

import pytest
from boto3.dynamodb.conditions import Key

import test_pipeline as pipeline
from monitor.keys import finding_id
from monitor.store import ACCOUNT_INDEX_V2, CHECK_INDEX, Store, check_key

A1, A2, REGION = pipeline.A1, pipeline.A2, pipeline.REGION


@pytest.fixture
def stack(aws, recorder):
    """The phase 1 tables plus the phase 2 indexes (added like the CDK migration would)."""
    attributes = [{'AttributeName': name, 'AttributeType': 'S'} for name in ('check_key', 'account_id', 'finding_id')]
    aws.dynamodb.meta.client.update_table(TableName='findings', AttributeDefinitions=attributes,
                                          GlobalSecondaryIndexUpdates=[{'Create': {
                                              'IndexName': CHECK_INDEX, 'Projection': {'ProjectionType': 'ALL'},
                                              'KeySchema': [{'AttributeName': 'check_key', 'KeyType': 'HASH'},
                                                            {'AttributeName': 'finding_id', 'KeyType': 'RANGE'}]}}])
    aws.dynamodb.meta.client.update_table(TableName='findings', AttributeDefinitions=attributes,
                                          GlobalSecondaryIndexUpdates=[{'Create': {
                                              'IndexName': ACCOUNT_INDEX_V2, 'Projection': {'ProjectionType': 'ALL'},
                                              'KeySchema': [{'AttributeName': 'account_id', 'KeyType': 'HASH'},
                                                            {'AttributeName': 'finding_id', 'KeyType': 'RANGE'}]}}])
    aws.plans.put_item(Item=pipeline.PLAN)
    return aws, pipeline.FakeBatch(), recorder


def by_check(store, service='cloudwatch', check_id='SetRetentionDays'):
    return store.findings.query(IndexName=CHECK_INDEX,
                                KeyConditionExpression=Key('check_key').eq(check_key(service, check_id)))['Items']


def test_check_key_format():
    assert check_key('ec2', 'EC2NewGen') == 'ec2#EC2NewGen'


def test_observations_carry_neither_account_id_nor_check_key(aws):
    aws.write_observations([{'finding_id': 'f' * 64, 'outcome': 'failing', 'run_id': 'r', 'applied': True}], 'now')
    item = aws.findings.get_item(Key={'pk': 'F#' + 'f' * 64, 'sk': 'RUN#r'})['Item']
    assert 'account_id' not in item and 'check_key' not in item


def test_ingest_and_finalizer_write_check_key(stack):
    store, batch, recorder = stack
    run1 = pipeline.dispatch(store, batch, recorder)
    pipeline.write_scan(store, run1, A1, ['Log::app'])
    pipeline.write_scan(store, run1, A2, [])
    pipeline.ingest_all(store, run1, [A1, A2], recorder)  # ingest: write_state
    pipeline.batch_done(store, batch, run1, recorder)
    fid = finding_id(A1, REGION, 'cloudwatch', 'SetRetentionDays', 'Log::app')
    rows = by_check(store)
    assert [row['finding_id'] for row in rows] == [fid]
    assert store.findings_by_check('cloudwatch', 'SetRetentionDays')['items'][0]['finding_id'] == fid
    assert store.findings_by_account(A1)['items'][0]['finding_id'] == fid

    # Finalizer write path (write_scope_change) keeps the attribute: the account leaves the organization.
    run2 = pipeline.dispatch(store, batch, recorder, trigger='manual')
    pipeline.write_scan(store, run2, A1, ['Log::app'])
    pipeline.write_scan(store, run2, A2, [])
    store.update_run(run2, {'organization_accounts': [A2]})
    pipeline.ingest_all(store, run2, [A1, A2], recorder)
    pipeline.batch_done(store, batch, run2, recorder)
    state = store.account_states(A1)[fid]
    assert state['status'] == 'out_of_scope' and state['check_key'] == 'cloudwatch#SetRetentionDays'
    assert [row['status'] for row in by_check(store)] == ['out_of_scope']


def load_backfill():
    path = Path(__file__).resolve().parents[1] / 'scripts' / 'backfill_check_key.py'
    spec = importlib.util.spec_from_file_location('backfill_check_key', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_backfill_fills_only_missing_and_is_repeatable(stack):
    store, _, _ = stack
    old = {'pk': 'F#' + '1' * 64, 'sk': 'STATE', 'finding_id': '1' * 64, 'account_id': A1, 'service': 'ec2',
           'check_id': 'EC2NewGen', 'status': 'open'}
    done = dict(old, pk='F#' + '2' * 64, finding_id='2' * 64, check_key='ec2#EC2NewGen')
    broken = {'pk': 'F#' + '3' * 64, 'sk': 'STATE', 'finding_id': '3' * 64, 'account_id': A1}
    observation = {'pk': 'F#' + '1' * 64, 'sk': 'RUN#r1', 'finding_id': '1' * 64, 'outcome': 'failing'}
    for item in (old, done, broken, observation):
        store.findings.put_item(Item=item)
    backfill = load_backfill()
    assert backfill.backfill(store.findings, dry_run=True)['updated'] == 1
    assert 'check_key' not in store.findings.get_item(Key={'pk': old['pk'], 'sk': 'STATE'})['Item']
    assert backfill.backfill(store.findings) == {'scanned': 2, 'updated': 1, 'skipped': 1}
    assert store.findings.get_item(Key={'pk': old['pk'], 'sk': 'STATE'})['Item']['check_key'] == 'ec2#EC2NewGen'
    assert 'check_key' not in store.findings.get_item(Key={'pk': old['pk'], 'sk': 'RUN#r1'})['Item']
    assert backfill.backfill(store.findings)['updated'] == 0  # second run: nothing left to do
    assert {row['finding_id'] for row in by_check(store, 'ec2', 'EC2NewGen')} == {'1' * 64, '2' * 64}


def test_account_states_follows_the_configured_index(stack, monkeypatch):
    store, _, _ = stack
    store.write_state({'finding_id': 'a' * 64, 'account_id': A1, 'service': 's', 'check_id': 'c',
                       'last_observed_started_at': 'x'})
    assert store.account_index == 'ByAccount'
    import os
    v2 = Store(dynamodb=store.dynamodb, s3=store.s3, env=dict(os.environ, ACCOUNT_STATES_INDEX=ACCOUNT_INDEX_V2))
    assert v2.account_index == ACCOUNT_INDEX_V2
    assert set(v2.account_states(A1)) == {'a' * 64} == set(store.account_states(A1))


def test_findings_paging_with_filters(stack):
    store, _, _ = stack
    for n in range(7):
        store.write_state({'finding_id': '{:064x}'.format(n), 'account_id': A1, 'service': 's', 'check_id': 'c',
                           'status': 'open' if n % 2 == 0 else 'resolved', 'severity': 'H', 'region': REGION,
                           'last_observed_started_at': 'x'})
    seen, cursor = [], None
    while True:
        page = store.findings_by_account(A1, {'status': 'open'}, cursor, 2)
        seen.extend(row['finding_id'] for row in page['items'])
        cursor = page['cursor']
        if not cursor:
            break
    assert seen == ['{:064x}'.format(n) for n in (0, 2, 4, 6)]
