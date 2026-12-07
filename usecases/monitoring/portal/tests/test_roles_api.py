"""Roles, the permission matrix, plans, exceptions, findings, export, settings (design 4.2, 4.4, 5, 6)."""

import json
from datetime import timedelta

import pytest
from conftest import sign_in

PLAN = {'plan_id': 'org', 'revision': 1, 'enabled': True, 'target': {'type': 'accounts', 'accounts': ['111111111111']},
        'regions': ['cn-north-1'], 'services': 'DEFAULT', 'frameworks': 'DEFAULT',
        'schedule': {'expression': 'rate(7 days)', 'timezone': 'Asia/Shanghai'}}
G = {'viewer': 'g-viewer', 'operator': 'g-operator', 'approver': 'g-approver', 'admin': 'g-admin'}


def login(world, role, name=None):
    name = name or 'user-' + role
    return sign_in(world, name=name, user_id='u-' + name, groups=(G[role],))[0]


# ---- permission matrix (design 4.4) ----

MATRIX = [  # (method, path, body, allowed roles)
    ('get', '/api/v1/plans', None, {'viewer', 'operator', 'approver', 'admin'}),
    ('post', '/api/v1/plans', PLAN, {'operator'}),
    ('delete', '/api/v1/plans/nope', None, {'operator'}),
    ('post', '/api/v1/plans/org/runs', None, {'operator'}),
    ('post', '/api/v1/exceptions/exc-000000000000/decision', {'approve': True}, {'approver'}),
    ('get', '/api/v1/settings/roles', None, {'admin'}),
    ('get', '/api/v1/settings/channels', None, {'admin'}),
    ('get', '/api/v1/audit', None, {'approver', 'admin'}),
    ('post', '/api/v1/exceptions', {'account_id': 'x'}, {'operator'}),
]


@pytest.mark.parametrize('method,path,body,allowed', MATRIX)
def test_permission_matrix(world, method, path, body, allowed):
    for role in ('viewer', 'operator', 'approver', 'admin'):
        client = login(world, role)
        response = getattr(client, method)(path, **({'json': body} if body is not None else {}))
        if role in allowed:
            assert response.status_code != 403, (role, response.text)
        else:
            assert response.status_code == 403, (role, response.status_code)


def test_agent_routes_are_reserved(world):
    client = login(world, 'viewer')
    assert client.get('/api/v1/agent/ask').status_code == 501
    assert client.post('/api/v1/agent/ask', json={}).json()['error'] == 'not_implemented'


# ---- role refresh, fail closed (4.2) ----

def test_group_change_takes_effect_after_refresh_interval(world):
    client = login(world, 'operator', 'bob')
    world.directory.members['u-bob'] = ['g-viewer']
    assert 'operator' in client.get('/api/v1/me').json()['roles']  # inside the 15 minutes
    world.clock.advance(minutes=16)
    me = client.get('/api/v1/me').json()
    assert me['roles'] == ['viewer'] and client.post('/api/v1/plans/org/runs').status_code == 403


def test_removed_from_all_groups_loses_access(world):
    client = login(world, 'viewer', 'carol')
    world.directory.members['u-carol'] = []
    world.clock.advance(minutes=16)
    assert client.get('/api/v1/me').status_code == 403


def test_refresh_failure_is_503_then_no_permission(world):
    world.deps.sessions.idle = timedelta(hours=2)  # isolate the role-refresh grace from the idle timeout
    client = login(world, 'operator', 'dave')
    world.clock.advance(minutes=16)
    world.directory.fail = RuntimeError('throttled')
    assert client.get('/api/v1/me').status_code == 503
    world.clock.advance(minutes=15)
    assert client.get('/api/v1/me').status_code == 403
    world.directory.fail = None
    assert client.get('/api/v1/me').status_code == 200  # a successful refresh restores access


def test_deleted_user_loses_access(world):
    client = login(world, 'viewer', 'erin')
    del world.directory.users['erin']
    world.clock.advance(minutes=16)
    assert client.get('/api/v1/me').status_code == 403
    assert client.get('/api/v1/me').status_code == 401  # the session is gone


def test_role_mapping_cannot_lock_out_the_caller(world):
    client = login(world, 'admin', 'root')
    ok = {'viewer': ['g-viewer'], 'operator': [], 'approver': [], 'admin': ['g-admin', 'g-other']}
    assert client.put('/api/v1/settings/roles', json=ok).status_code == 200
    out = client.get('/api/v1/settings/roles').json()
    assert out['names']['g-admin'] == 'name-of-g-admin'
    for bad_admin in ([], ['g-other']):
        bad = dict(ok, admin=bad_admin)
        assert client.put('/api/v1/settings/roles', json=bad).json()['error'] == 'lockout'
    events = [i for i in world.dynamodb.Table('audit').scan()['Items'] if i['event'] == 'settings_update']
    assert {e['phase'] for e in events} == {'intent', 'result'}
    result = next(e for e in events if e['phase'] == 'result')
    assert result['details']['old']['viewer'] == ['g-viewer'] and 'new' in result['details']


def test_role_mapping_override(world):
    from portal.roles import MappingStore
    world.deps.mapping = MappingStore(world.dynamodb.Table('settings'), {'viewer': ['x'], 'operator': [],
                                                                         'approver': [], 'admin': ['g-admin']}, True)
    world.deps.settings.role_mapping_override = True
    client = login(world, 'admin', 'root2')
    assert client.put('/api/v1/settings/roles', json={'admin': ['g-admin']}).json()['error'] == 'mapping_overridden'


# ---- plans ----

def test_plan_lifecycle_with_audit_and_revision_conflict(world):
    op = login(world, 'operator')
    created = op.post('/api/v1/plans', json=PLAN)
    assert created.status_code == 200, created.text
    assert op.post('/api/v1/plans', json=PLAN).status_code == 409
    plan = op.get('/api/v1/plans/org').json()['plan']
    plan['regions'] = ['cn-northwest-1']
    assert op.put('/api/v1/plans/org', json=plan).json()['plan']['revision'] == 2
    assert op.put('/api/v1/plans/org', json=plan).json()['error'] == 'revision_conflict'  # stale revision 1
    invalid = dict(PLAN, plan_id='bad', services=['no such!'])
    response = op.post('/api/v1/plans', json=invalid)
    assert response.status_code == 400 and response.json()['error'] == 'invalid_plan' and response.json()['fields']
    assert op.delete('/api/v1/plans/org').status_code == 200 and op.get('/api/v1/plans/org').status_code == 404
    rows = [i for i in world.dynamodb.Table('audit').scan()['Items'] if i['event'].startswith('plan_')]
    for event in ('plan_create', 'plan_update', 'plan_delete'):
        assert {r['phase'] for r in rows if r['event'] == event} == {'intent', 'result'}
    update = next(r for r in rows if r['event'] == 'plan_update' and r['phase'] == 'result')
    assert update['details']['changed'] == ['regions'] and update['actor'] == 'u-user-operator'


def test_intent_failure_blocks_the_change(world, monkeypatch):
    op = login(world, 'operator')

    def broken(table, record):
        raise RuntimeError('audit table down')
    monkeypatch.setattr('portal.audit.core.put_record', broken)
    assert op.post('/api/v1/plans', json=PLAN).status_code == 503
    assert world.store.get_plan('org') is None


def test_config_write_and_result_are_one_transaction(world):
    op = login(world, 'operator')
    assert op.post('/api/v1/plans', json=PLAN).status_code == 200
    # a conflicting write must leave a 'failed' result and no changed plan
    assert op.post('/api/v1/plans', json=dict(PLAN, regions=['cn-northwest-1'])).status_code == 409
    results = [i for i in world.dynamodb.Table('audit').scan()['Items']
               if i['event'] == 'plan_create' and i['phase'] == 'result']
    assert sorted(r['result'] for r in results) == ['failed', 'ok']
    assert world.store.get_plan('org')['regions'] == ['cn-north-1']


def test_trigger_and_retry_call_dispatcher(world):
    op = login(world, 'operator')
    assert op.post('/api/v1/plans', json=PLAN).status_code == 200
    assert op.post('/api/v1/plans/org/runs').json()['run']['status'] == 'STARTED'
    world.store.put_run({'run_id': '20261207T000000000000Z-abcdef12', 'plan_id': 'org', 'status': 'FAILED',
                         'started_at': '2026-12-07T00:00:00.000000Z'})
    assert op.post('/api/v1/runs/20261207T000000000000Z-abcdef12/retry').status_code == 200
    assert world.lambda_client.calls[0][1] == {'plan_id': 'org', 'trigger': 'manual'}
    assert world.lambda_client.calls[1][1]['trigger'] == 'retry' and world.lambda_client.calls[1][1]['retry_of']
    events = [i for i in world.dynamodb.Table('audit').scan()['Items'] if i['event'] in ('run_trigger', 'run_retry')]
    assert len(events) == 4


# ---- exceptions: two-person rule across portal and CLI (6.3) ----

EXC = {'account_id': '111111111111', 'service': 's3', 'check_id': 'BucketVersioning', 'reason': 'accepted',
       'expires_at': '2027-01-30T00:00:00Z'}


def future(world):
    return (world.clock() + timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%SZ')


def test_exception_submit_and_decide(world):
    op = login(world, 'operator', 'olga')
    approver = login(world, 'approver', 'adam')
    item = op.post('/api/v1/exceptions', json=dict(EXC, expires_at=future(world))).json()['exception']
    assert item['requested_by'] == 'portal:u-olga' and item['requested_by_idc_user'] == 'u-olga'
    decided = approver.post('/api/v1/exceptions/{}/decision'.format(item['exception_id']), json={'approve': True})
    assert decided.status_code == 200 and decided.json()['exception']['approved_by_idc_user'] == 'u-adam'
    assert approver.post('/api/v1/exceptions/{}/decision'.format(item['exception_id']),
                         json={'approve': True}).status_code == 409


def test_self_approval_refused_even_with_both_roles(world):
    both = sign_in(world, name='zed', user_id='u-zed', groups=('g-operator', 'g-approver'))[0]
    item = both.post('/api/v1/exceptions', json=dict(EXC, expires_at=future(world))).json()['exception']
    response = both.post('/api/v1/exceptions/{}/decision'.format(item['exception_id']), json={'approve': True})
    assert response.status_code == 403 and response.json()['error'] == 'self_approval'


def test_cli_submitted_without_canonical_identity_cannot_be_approved(world):
    from monitor import exceptions as exc
    item = exc.new_exception('111111111111', 's3', 'X', 'r', world.clock() + timedelta(days=5),
                             'arn:aws-cn:iam::1:role/cli')
    world.store.put_exception(item)
    approver = login(world, 'approver', 'adam')
    path = '/api/v1/exceptions/{}/decision'.format(item['exception_id'])
    assert approver.post(path, json={'approve': True}).status_code == 403
    assert approver.post(path, json={'approve': False}).status_code == 200  # rejecting is allowed


def test_cli_requester_same_person_as_portal_approver_is_refused(world):
    from monitor import exceptions as exc
    item = exc.new_exception('111111111111', 's3', 'X', 'r', world.clock() + timedelta(days=5),
                             'arn:aws-cn:iam::1:role/AWSReservedSSO_Ops_0123456789abcdef',
                             requested_by_idc_user='u-sam')
    world.store.put_exception(item)
    approver = sign_in(world, name='sam', user_id='u-sam', groups=('g-approver',))[0]
    response = approver.post('/api/v1/exceptions/{}/decision'.format(item['exception_id']), json={'approve': True})
    assert response.status_code == 403


def test_concurrent_decisions_only_one_wins(world):
    op = login(world, 'operator', 'olga')
    a1, a2 = login(world, 'approver', 'adam'), login(world, 'approver', 'ann')
    item = op.post('/api/v1/exceptions', json=dict(EXC, expires_at=future(world))).json()['exception']
    # both approvers read 'pending'; the conditional write lets only one through
    from monitor import exceptions as exc
    stale = world.store.get_exception(item['exception_id'])
    path = '/api/v1/exceptions/{}/decision'.format(item['exception_id'])
    assert a1.post(path, json={'approve': True}).status_code == 200
    world.store.get_exception = lambda _id: stale
    assert a2.post(path, json={'approve': False}).status_code == 409
    assert exc.is_effective(world.store.exceptions.get_item(Key={'exception_id': item['exception_id']})['Item'],
                            world.clock())


# ---- findings, consistency, export ----

def seed_findings(world, count=3):
    for index in range(count):
        world.store.write_state({
            'finding_id': '%064x' % index, 'account_id': '111111111111', 'region': 'cn-north-1', 'service': 's3',
            'check_id': 'BucketVersioning', 'resource': 'bucket-%d' % index, 'severity': 'H' if index else 'L',
            'status': 'open', 'first_seen_at': '2026-12-01T00:00:00Z', 'last_seen_at': '2026-12-07T00:00:00Z',
            'last_observed_started_at': '2026-12-07T00:00:00Z'})


def test_findings_filters_pagination_and_cursor_binding(world):
    seed_findings(world, 5)
    client = login(world, 'viewer')
    first = client.get('/api/v1/findings', params={'account_id': '111111111111', 'limit': 2}).json()
    assert len(first['items']) == 2 and first['next_cursor']
    second = client.get('/api/v1/findings', params={'account_id': '111111111111', 'limit': 2,
                                                    'cursor': first['next_cursor']}).json()
    assert {i['finding_id'] for i in first['items']}.isdisjoint(i['finding_id'] for i in second['items'])
    # a cursor cannot be replayed against another query
    other = client.get('/api/v1/findings', params={'service': 's3', 'check_id': 'X', 'cursor': first['next_cursor']})
    assert other.status_code == 400 and other.json()['error'] == 'bad_cursor'
    assert client.get('/api/v1/findings', params={'account_id': '111111111111', 'cursor': 'x.y'}).status_code == 400
    high = client.get('/api/v1/findings', params={'account_id': '111111111111', 'severity': 'H'}).json()['items']
    assert len(high) == 4 and all(i['severity'] == 'H' for i in high)
    assert client.get('/api/v1/findings').status_code == 400
    assert client.get('/api/v1/findings', params={'account_id': '1'}).status_code == 400


def test_portal_and_store_return_the_same_findings(world):
    """The portal adds nothing to the numbers: same Store read, same rows (design 10.1 data consistency)."""
    seed_findings(world, 4)
    client = login(world, 'viewer')
    api = client.get('/api/v1/findings', params={'service': 's3', 'check_id': 'BucketVersioning'}).json()['items']
    direct = world.store.findings_by_check('s3', 'BucketVersioning', {}, None, 200)['items']
    assert api == direct


def test_finding_detail_has_history(world):
    seed_findings(world, 1)
    world.store.write_observations([{'finding_id': '%064x' % 0, 'run_id': 'r1', 'outcome': 'open'}], '2026-12-07T00:00:00Z')
    detail = login(world, 'viewer').get('/api/v1/findings/%064x' % 0).json()
    assert detail['finding']['check_id'] == 'BucketVersioning' and detail['observations'][0]['run_id'] == 'r1'
    assert login(world, 'viewer').get('/api/v1/findings/' + 'f' * 64).status_code == 404


def test_export_is_csv_per_user_audited_and_formula_safe(world):
    seed_findings(world, 3)
    world.store.write_state({'finding_id': 'a' * 64, 'account_id': '111111111111', 'region': 'cn-north-1',
                             'service': 's3', 'check_id': 'BucketVersioning', 'resource': '=HYPERLINK("x")',
                             'severity': 'H', 'status': 'open', 'last_observed_started_at': '2026-12-07T00:00:00Z'})
    client = login(world, 'viewer', 'vic')
    exported = client.post('/api/v1/findings/export', json={'account_id': '111111111111'}).json()
    assert exported['rows'] == 4
    csv_body = client.get(exported['download_path'])
    assert csv_body.headers['content-type'].startswith('text/csv') and "'=HYPERLINK" in csv_body.text
    assert world.s3.list_objects_v2(Bucket='portal-exports', Prefix='exports/u-vic/')['KeyCount'] == 1
    other = login(world, 'viewer', 'wes')
    assert other.get(exported['download_path']).status_code == 404  # exports are per user
    events = {(i['event'], i['phase']) for i in world.dynamodb.Table('audit').scan()['Items']}
    assert ('export', 'intent') in events and ('export', 'result') not in events


def test_export_row_limit(world):
    seed_findings(world, 5)
    world.deps.settings.export_max_rows = 3
    client = login(world, 'viewer')
    assert client.post('/api/v1/findings/export', json={'account_id': '111111111111'}).json()['rows'] == 3
