"""Design 11.1: lifecycle rules (5.4, 5.5), finding keys, multi-plan and out-of-order cases."""

from monitor import lifecycle
from monitor.keys import finding_id, iter_report_findings

ACCOUNT = '111122223333'
REGION = 'cn-north-1'
T1, T2, T3 = '2026-12-01T00:00:00.000000Z', '2026-12-02T00:00:00.000000Z', '2026-12-03T00:00:00.000000Z'


def report(*rows, title='Retention'):
    entries = {}
    for service, check_id, resource, severity in rows:
        entry = entries.setdefault((service, check_id), {
            'service': service, 'check_id': check_id, 'title': title, 'severity': severity, 'category': 'O',
            'bp_ids': ['OPS08-BP01'], 'affected_resources': []})
        entry['affected_resources'].append({'region': REGION, 'resource': resource})
    return {'entries': list(entries.values()), 'totals': {'hri': 1, 'mri': 0}, 'coverage_gaps': []}


def evaluation(resources, complete=True, service='cloudwatch'):
    return {'schema_version': 1, 'account_id': ACCOUNT, 'services': {service: {REGION: {
        'inventory_complete': complete,
        'resources': {name: {'evaluated': evaluated, 'not_evaluated': not_eval, 'unknown': unknown}
                      for name, (evaluated, not_eval, unknown) in resources.items()}}}}}


SCOPE = lifecycle.Scope([REGION], ['cloudwatch'])


def apply(states, rep, ev, suppressions=(), started=T1, run_id='r1', failed=False, scope=SCOPE):
    findings = list(iter_report_findings(rep, ACCOUNT)) if rep else []
    outcome = lifecycle.apply_account(states, findings, ev, list(suppressions),
                                      {'run_id': run_id, 'started_at': started}, scope, failed)
    return lifecycle.merged_states(states, outcome), outcome


FID = finding_id(ACCOUNT, REGION, 'cloudwatch', 'SetRetentionDays', 'Log::app')
PRESENT = report(('cloudwatch', 'SetRetentionDays', 'Log::app', 'M'))
EVALUATED = evaluation({'Log::app': (['SetRetentionDays'], [], False)})


def test_new_then_persisting():
    states, outcome = apply({}, PRESENT, EVALUATED)
    assert outcome.outcomes[FID] == 'new'
    assert states[FID]['status'] == 'open' and states[FID]['first_seen_at'] == T1
    states, outcome = apply(states, PRESENT, EVALUATED, started=T2, run_id='r2')
    assert outcome.outcomes[FID] == 'persisting'
    assert states[FID]['first_seen_at'] == T1 and states[FID]['last_seen_at'] == T2
    assert not [o for o in outcome.observations if o['finding_id'] == FID]


def test_fixed_when_check_ran():
    states, _ = apply({}, PRESENT, EVALUATED)
    states, outcome = apply(states, report(), EVALUATED, started=T2, run_id='r2')
    assert states[FID]['status'] == 'resolved'
    assert states[FID]['status_reason'] == 'fixed'
    assert outcome.outcomes[FID] == 'resolved'


def test_resource_gone_only_with_complete_inventory():
    states, _ = apply({}, PRESENT, EVALUATED)
    gone, _ = apply(states, report(), evaluation({}), started=T2)
    assert gone[FID]['status_reason'] == 'resource_gone'
    partial, outcome = apply(states, report(), evaluation({}, complete=False), started=T2)
    assert partial[FID]['status'] == 'open'
    assert outcome.outcomes[FID] == 'not_evaluated'


def test_check_error_and_unknown_do_not_fix():
    states, _ = apply({}, PRESENT, EVALUATED)
    errored, _ = apply(states, report(), evaluation({'Log::app': ([], ['SetRetentionDays'], False)}), started=T2)
    assert errored[FID]['status'] == 'open'
    unknown, _ = apply(states, report(), evaluation({'Log::app': (['SetRetentionDays'], [], True)}), started=T2)
    assert unknown[FID]['status'] == 'open'


def test_one_check_two_resources_fix_only_where_it_ran():
    rep = report(('cloudwatch', 'SetRetentionDays', 'Log::a', 'M'), ('cloudwatch', 'SetRetentionDays', 'Log::b', 'M'))
    states, _ = apply({}, rep, evaluation({'Log::a': (['SetRetentionDays'], [], False),
                                           'Log::b': (['SetRetentionDays'], [], False)}))
    ev = evaluation({'Log::a': (['SetRetentionDays'], [], False), 'Log::b': ([], ['SetRetentionDays'], False)})
    states, _ = apply(states, report(), ev, started=T2)
    a = finding_id(ACCOUNT, REGION, 'cloudwatch', 'SetRetentionDays', 'Log::a')
    b = finding_id(ACCOUNT, REGION, 'cloudwatch', 'SetRetentionDays', 'Log::b')
    assert states[a]['status'] == 'resolved' and states[b]['status'] == 'open'


def test_failed_account_changes_nothing():
    states, _ = apply({}, PRESENT, EVALUATED)
    after, outcome = apply(states, None, None, started=T2, failed=True)
    assert after == states and not outcome.writes


def test_reopened():
    states, _ = apply({}, PRESENT, EVALUATED)
    states, _ = apply(states, report(), EVALUATED, started=T2)
    states, outcome = apply(states, PRESENT, EVALUATED, started=T3, run_id='r3')
    assert outcome.outcomes[FID] == 'reopened'
    assert states[FID]['reopened_count'] == 1 and states[FID]['reopened_at'] == T3


def test_exception_whole_check_and_specific_resource():
    states, _ = apply({}, PRESENT, EVALUATED)
    whole = [{'service': 'cloudwatch', 'rule': 'SetRetentionDays', 'description': 'exc-1'}]
    after, _ = apply(states, report(), EVALUATED, whole, started=T2)
    assert after[FID]['status'] == 'suppressed' and after[FID]['status_reason'] == 'exception:exc-1'
    other = [{'service': 'cloudwatch', 'rule': 'SetRetentionDays', 'resource_id': ['Log::other'],
              'description': 'exc-2'}]
    after, _ = apply(states, report(), EVALUATED, other, started=T2)
    assert after[FID]['status'] == 'resolved'
    mine = [{'service': 'cloudwatch', 'rule': 'SetRetentionDays', 'resource_id': ['Log::app'],
             'description': 'exc-3'}]
    after, _ = apply(states, report(), EVALUATED, mine, started=T2)
    assert after[FID]['status_reason'] == 'exception:exc-3'


def test_exception_expiry_reopens_or_resolves():
    states, _ = apply({}, PRESENT, EVALUATED)
    whole = [{'service': 'cloudwatch', 'rule': 'SetRetentionDays', 'description': 'exc-1'}]
    states, _ = apply(states, report(), EVALUATED, whole, started=T2)
    still, outcome = apply(states, PRESENT, EVALUATED, started=T3)
    assert still[FID]['status'] == 'open'
    fixed, _ = apply(states, report(), EVALUATED, started=T3)
    assert fixed[FID]['status'] == 'resolved'


def test_out_of_order_ingest_never_rolls_back():
    states, _ = apply({}, PRESENT, EVALUATED, started=T2, run_id='newer')
    states, _ = apply(states, report(), EVALUATED, started=T3, run_id='newest')
    assert states[FID]['status'] == 'resolved'
    older, outcome = apply(states, PRESENT, EVALUATED, started=T1, run_id='older')
    assert older[FID]['status'] == 'resolved'
    assert outcome.stale == 1
    assert any(o['applied'] is False for o in outcome.observations)


def test_two_plans_with_exception_stay_suppressed():
    states, _ = apply({}, PRESENT, EVALUATED)
    exc = [{'service': 'cloudwatch', 'rule': 'SetRetentionDays', 'description': 'exc-1'}]
    for day, run in ((T2, 'planA'), (T3, 'planB')):
        states, outcome = apply(states, report(), EVALUATED, exc, started=day, run_id=run)
        assert states[FID]['status'] == 'suppressed'
    counts = lifecycle.account_counts(states, outcome, SCOPE, {}, T2, report())
    assert counts['new'] == 0 and counts['suppressed'] == 1


def test_out_of_run_scope_is_untouched():
    states, _ = apply({}, PRESENT, EVALUATED)
    narrow = lifecycle.Scope(['cn-northwest-1'], ['cloudwatch'])
    after, outcome = apply(states, report(), evaluation({}), started=T2, scope=narrow)
    assert after[FID]['status'] == 'open' and FID not in outcome.outcomes


def test_finding_key_ignores_title_and_report_ids():
    a = list(iter_report_findings(report(('cloudwatch', 'X', 'Log::a', 'M'), title='One'), ACCOUNT))
    b = list(iter_report_findings(report(('cloudwatch', 'X', 'Log::a', 'H'), title='Two'), ACCOUNT))
    a_report = report(('cloudwatch', 'X', 'Log::a', 'M'))
    a_report['entries'][0]['id'] = 'R-001'
    c = list(iter_report_findings(a_report, ACCOUNT))
    assert a[0]['finding_id'] == b[0]['finding_id'] == c[0]['finding_id']
    assert finding_id(ACCOUNT, REGION, 's', 'X', '') == finding_id(ACCOUNT, REGION, 's', 'X', 'X')


def test_scope_changes():
    states, _ = apply({}, PRESENT, EVALUATED)
    left = lifecycle.scope_changes(states, 'account_left_org')
    assert left[0]['status'] == 'out_of_scope' and left[0]['status_reason'] == 'account_left_org'
    kept = lifecycle.scope_changes(states, 'no_plan_covers', lambda state: True)
    assert kept == []
    merged = dict(states)
    merged[FID] = left[0]
    again, outcome = apply(merged, PRESENT, EVALUATED, started=T2)
    assert again[FID]['status'] == 'open' and outcome.outcomes[FID] == 'reopened'


def test_counts_new_per_plan():
    states, outcome = apply({}, report(('cloudwatch', 'A', 'Log::a', 'H')), evaluation({}))
    counts = lifecycle.account_counts({}, outcome, SCOPE, {}, None, report())
    assert counts['new'] == 1 and counts['new_high'] == 1
    assert counts['new_high_checks'] == [{'service': 'cloudwatch', 'check_id': 'A', 'resources': 1}]
    # Plan B ran after the first discovery: the same finding is not new for it.
    _, outcome = apply(states, report(('cloudwatch', 'A', 'Log::a', 'H')), evaluation({}), started=T3)
    counts_b = lifecycle.account_counts(states, outcome, SCOPE, {}, T2, report())
    assert counts_b['new'] == 0 and counts_b['open'] == 1
