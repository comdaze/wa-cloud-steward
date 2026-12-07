"""Design 11.1 "tools": every tool against phase 1 data in moto."""

import pytest
from mcp_helpers import ACCOUNT, OLD_RUN_ID, OTHER_ACCOUNT, PLAN, RUN_ID, fid, put_reports
from mcp_helpers import aws, codec, make_server, mcp, now, seeded  # noqa: F401  (fixtures)

EXPECTED_TOOLS = {
    'list_accounts', 'list_organizational_units', 'get_posture', 'query_findings', 'get_finding_history',
    'get_trend', 'list_runs', 'get_run', 'read_summary_report', 'read_remediation_report', 'read_wa_status',
    'explain_check', 'list_exceptions'}


def test_thirteen_tools_all_read_only(mcp):
    tools = mcp.list_tools()
    assert {t.name for t in tools} == EXPECTED_TOOLS
    for tool in tools:
        annotations = tool.annotations
        assert annotations.read_only_hint is True and annotations.destructive_hint is False
        assert annotations.idempotent_hint is True and annotations.open_world_hint is False


def test_list_accounts_and_ous(mcp):
    data = mcp.data('list_accounts')
    rows = {row['account_id']: row for row in data['accounts']}
    assert set(rows) == {ACCOUNT, OTHER_ACCOUNT}
    assert rows[ACCOUNT]['ancestor_ous'] == ['ou-aaaa-11111111', 'ou-aaaa-22222222']
    assert rows[ACCOUNT]['source'] == {'run_id': RUN_ID}
    assert rows[OTHER_ACCOUNT]['left_org'] is True
    nodes = {n['id']: n for n in mcp.data('list_organizational_units')['nodes']}
    assert nodes['ou-aaaa-22222222']['parent_id'] == 'r-aaaa'
    assert nodes['ou-aaaa-22222222']['accounts_total'] == 2 and nodes['ou-aaaa-11111111']['accounts_total'] == 1
    assert nodes['ou-aaaa-11111111']['accounts_direct'] == 1


def test_posture_and_trend(mcp):
    posture = mcp.data('get_posture', plan_id=PLAN)
    assert posture['run_id'] == RUN_ID and posture['counts']['open'] == 3 and posture['detail_available'] is True
    assert posture['source'] == {'run_id': RUN_ID}
    assert mcp.data('get_posture', plan_id='nope')['status'] == 'no_data'
    trend = mcp.data('get_trend', plan_id=PLAN, since='2025-12-01')
    points = trend['points']
    assert [p['run_id'] for p in points] == [OLD_RUN_ID, RUN_ID]  # oldest first
    assert [p['detail_available'] for p in points] == [False, True]
    assert points[0]['partial'] is True and points[0]['annotations'] == ['scanner_git_ref']
    only_new = mcp.data('get_trend', plan_id=PLAN, since='2026-06-01', until='2026-12-31')
    assert [p['run_id'] for p in only_new['points']] == [RUN_ID]


def test_query_findings_by_account_and_check(mcp):
    data = mcp.data('query_findings', account_id=ACCOUNT)
    assert data['index'] == 'ByAccountV2'
    assert {row['finding_id'] for row in data['findings']} == {fid(1), fid(2), fid(3)}
    assert all(row['source'] == {'finding_id': row['finding_id']} for row in data['findings'])
    high = mcp.data('query_findings', account_id=ACCOUNT, severity='H', status='open')
    assert [row['finding_id'] for row in high['findings']] == [fid(3)]
    by_check = mcp.data('query_findings', service='ec2', check_id='EC2NewGen')
    assert by_check['index'] == 'ByCheck'
    assert {row['finding_id'] for row in by_check['findings']} == {fid(1), fid(2), fid(4)}
    narrowed = mcp.data('query_findings', service='ec2', check_id='EC2NewGen', account_id=OTHER_ACCOUNT,
                        region='cn-northwest-1')
    assert [row['finding_id'] for row in narrowed['findings']] == [fid(4)]


@pytest.mark.parametrize('arguments', [{}, {'service': 'ec2'}, {'check_id': 'X'}, {'account_id': '123'},
                                       {'account_id': ACCOUNT, 'severity': 'Z'},
                                       {'account_id': ACCOUNT, 'status': 'bogus'},
                                       {'account_id': ACCOUNT, 'region': 'not a region'},
                                       {'account_id': ACCOUNT, 'limit': 1000}])
def test_query_findings_rejects_bad_input(mcp, arguments):
    assert mcp.call('query_findings', **arguments).is_error


def test_finding_history(mcp):
    data = mcp.data('get_finding_history', finding_id=fid(1))
    assert data['state']['status'] == 'open' and 'pk' not in data['state']
    assert [o['run_id'] for o in data['observations']] == [RUN_ID, OLD_RUN_ID] or len(data['observations']) == 2
    assert data['observations'][0]['source'] == {'run_id': data['observations'][0]['run_id']}
    assert mcp.data('get_finding_history', finding_id=fid(99))['status'] == 'not_found'
    assert mcp.call('get_finding_history', finding_id='abc').is_error


def test_runs(mcp):
    data = mcp.data('list_runs', plan_id=PLAN)
    assert [r['run_id'] for r in data['runs']][0] == '20261202T000000000000Z-0123abcd'  # newest first
    assert 'plan' not in data['runs'][0] and data['runs'][0]['source']
    run = mcp.data('get_run', run_id=RUN_ID)
    assert run['run']['run_id'] == RUN_ID and run['accounts'][0]['status'] == 'SUCCEEDED'
    pending = mcp.data('get_run', run_id='20261202T000000000000Z-0123abcd')
    assert {a['account_id']: a['status'] for a in pending['accounts']}[OTHER_ACCOUNT] == 'PENDING'
    assert mcp.data('get_run', run_id='20260101T000000000001Z-0123abcd')['status'] == 'not_found'


def test_exceptions_have_a_fixed_field_set(mcp):
    rows = mcp.data('list_exceptions')['exceptions']
    assert len(rows) == 1
    assert set(rows[0]) == {'exception_id', 'account_id', 'service', 'check_id', 'resource', 'status', 'reason',
                            'approved_by', 'created_at', 'expires_at'}
    assert rows[0]['approved_by'] == 'approver-arn' and 'requester-arn' not in str(rows)
    assert mcp.data('list_exceptions', status='rejected')['exceptions'] == []
    assert mcp.data('list_exceptions', account_id=OTHER_ACCOUNT)['exceptions'] == []


def test_exception_fields_match_phase_1_attributes(seeded):
    """Design 12: the tool's field names are the attributes put_exception stores."""
    stored = seeded.list_exceptions()[0]
    from tools.exceptions import exception_row
    row = exception_row(stored)
    assert row['created_at'] == stored['requested_at'] and row['approved_by'] == stored['approved_by']
    assert row['resource'] is None and 'resource_id' not in stored


def test_summary_report_sections(mcp, seeded):
    put_reports(seeded)
    toc = mcp.data('read_summary_report', run_id=RUN_ID, account_id=ACCOUNT)
    names = {s['section'] for s in toc['sections']}
    assert {'scan', 'well_architected', 'markdown'} <= names
    part = mcp.data('read_summary_report', run_id=RUN_ID, account_id=ACCOUNT, section='finding_profile')
    assert part['content'] == {'H': 1} and part['source']['run_id'] == RUN_ID
    assert mcp.call('read_summary_report', run_id=RUN_ID, account_id=ACCOUNT, section='nope').is_error
    md = mcp.data('read_summary_report', run_id=RUN_ID, account_id=ACCOUNT, section='markdown', language='zh-CN')
    assert md['content'].startswith('# 摘要')


def test_remediation_report_selectors(mcp, seeded):
    put_reports(seeded, resources=450)
    directory = mcp.data('read_remediation_report', run_id=RUN_ID, account_id=ACCOUNT)
    assert len(directory['entries']) == 3 and 'valid only' in directory['r_id_note']
    assert directory['entries'][0]['service'] == 'ec2' and directory['entries'][0]['check_id']
    first = mcp.data('read_remediation_report', run_id=RUN_ID, account_id=ACCOUNT, entry_id='R-001')
    assert 'affected_resources' not in first['entry'] and first['affected_total'] == 450
    assert first['next_cursor'] and len(first['affected_resources']) == 200
    second = mcp.data('read_remediation_report', run_id=RUN_ID, account_id=ACCOUNT, entry_id='R-001',
                      cursor=first['next_cursor'])
    assert second['affected_resources'][0] == {'region': 'cn-north-1', 'resource': 'r-200'}
    pillar = mcp.data('read_remediation_report', run_id=RUN_ID, account_id=ACCOUNT, pillar='sec')
    assert [e['id'] for e in pillar['entries']] == ['R-001', 'R-002']
    bp = mcp.data('read_remediation_report', run_id=RUN_ID, account_id=ACCOUNT, bp_id='COST01-BP01')
    assert [e['id'] for e in bp['entries']] == ['R-003']
    assert mcp.data('read_remediation_report', run_id=RUN_ID, account_id=ACCOUNT,
                    entry_id='R-099')['status'] == 'entry_not_found'
    assert mcp.call('read_remediation_report', run_id=RUN_ID, account_id=ACCOUNT, entry_id='R-001',
                    pillar='sec').is_error
    assert mcp.call('read_remediation_report', run_id=RUN_ID, account_id=ACCOUNT, entry_id='../x').is_error


def test_wa_status(mcp, seeded):
    put_reports(seeded)
    data = mcp.data('read_wa_status', run_id=RUN_ID, account_id=ACCOUNT, pillar='sec')
    assert [r['bp_id'] for r in data['human_review_ledger']] == ['SEC01-BP01', 'SEC02-BP01']
    assert data['ledger_evidence_counts'] == {'PASS': 1, 'FAIL': 1}
    assert [i['bp_id'] for i in data['improvement_plan']] == ['SEC01-BP01']
    assert mcp.call('read_wa_status', run_id=RUN_ID, account_id=ACCOUNT, pillar='bogus').is_error


def test_read_tools_check_run_and_account(mcp, seeded):
    put_reports(seeded)
    assert mcp.data('read_summary_report', run_id=RUN_ID, account_id=OTHER_ACCOUNT)['status'] == 'account_not_in_run'
    assert mcp.data('read_summary_report', run_id='20261105T000000000000Z-0123abcd',
                    account_id=ACCOUNT)['status'] == 'run_not_found'


def test_report_expired_does_not_touch_s3(mcp, seeded, monkeypatch):
    calls = []
    monkeypatch.setattr(type(seeded), 'get_bytes', lambda self, key: calls.append(key))
    data = mcp.data('read_summary_report', run_id=OLD_RUN_ID, account_id=ACCOUNT)
    assert data['status'] == 'report_expired' and data['expired_at'].startswith('2026-02-01')
    assert mcp.data('read_remediation_report', run_id=OLD_RUN_ID, account_id=ACCOUNT)['status'] == 'report_expired'
    assert mcp.data('read_wa_status', run_id=OLD_RUN_ID, account_id=ACCOUNT, pillar='sec')['status'] == 'report_expired'
    assert calls == []


def test_unexpired_but_missing_report_is_unavailable(mcp, capsys):
    """No ListBucket: S3 answers 403 for a missing key; that must not look like an empty report."""
    data = mcp.data('read_remediation_report', run_id=RUN_ID, account_id=ACCOUNT)  # nothing uploaded
    assert data['status'] == 'report_unavailable'
    assert 'report_unavailable' in capsys.readouterr().out


def test_explain_check(make_server):
    index = {'catalog_sha256': 'abc', 'checks': {'ec2.EC2NewGen': {
        'title': 'New EC2 generation', 'description': 'd', 'severity': 'L', 'category': 'CP',
        'bp_ids': ['COST05-BP01'], 'remediation_template': None}},
        'best_practices': {'COST05-BP01': {'title': 'bp', 'risk_level': 'High', 'url': 'https://x'}}}
    from mcp_helpers import Mcp
    server = Mcp(make_server(index))
    data = server.data('explain_check', service='ec2', check_id='EC2NewGen')
    assert data['severity_name'] == 'Low' and data['best_practices'][0]['bp_id'] == 'COST05-BP01'
    assert data['source']['bp_ids'] == ['COST05-BP01']
    assert server.data('explain_check', service='ec2', check_id='Nope')['status'] == 'unknown_check'
