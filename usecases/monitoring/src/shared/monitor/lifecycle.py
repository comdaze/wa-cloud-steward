"""Finding lifecycle for one account's scan result (design 5.4 and 5.5).

Pure functions: the caller loads the current states and the scan artifacts,
calls ``apply_account`` and writes the returned states and observations.

Rules, in order, for one account result:

1. A finding in the report: new -> open; open -> open (last_seen updated);
   resolved/out_of_scope -> open (reopened); suppressed -> open (the
   exception no longer applies).
2. Missing from the report and matched by an exception of this run:
   suppressed (status_reason exception:<id>). Must run before rule 3, because
   the scanner leaves suppressed failures out of the report.
3. Missing, not excepted, previously open or suppressed:
   - the check ran on that resource (``evaluated``): resolved, fixed;
   - the resource is gone from a complete inventory: resolved, resource_gone;
   - anything else: unchanged, observation not_evaluated.
4. A failed account scan changes nothing (only rule 1 needs a report).

A state whose last_observed_started_at is later than this run's start is
never changed (out-of-order ingest, or two plans scanning one account).
"""

from collections import Counter

from .keys import resource_segment

GLOBAL_REGION = 'GLOBAL'
HIGH = 'H'

OUTCOME_NEW = 'new'
OUTCOME_PERSISTING = 'persisting'
OUTCOME_RESOLVED = 'resolved'
OUTCOME_REOPENED = 'reopened'
OUTCOME_NOT_EVALUATED = 'not_evaluated'
OUTCOME_SUPPRESSED = 'suppressed'
OUTCOME_OUT_OF_SCOPE = 'out_of_scope'

STATE_FIELDS = ('account_id', 'region', 'service', 'check_id', 'resource', 'severity', 'category', 'bp_ids')


class Scope:
    """Regions and services one run covered for one account."""

    def __init__(self, regions, services):
        self.regions = set(regions or [])
        self.services = services if services == 'ALL' else set(services or [])

    def contains(self, region, service):
        region_ok = region == GLOBAL_REGION or region in self.regions
        service_ok = self.services == 'ALL' or service in self.services
        return region_ok and service_ok

    def to_dict(self):
        return {'regions': sorted(self.regions),
                'services': self.services if self.services == 'ALL' else sorted(self.services)}


def suppression_for(suppressions, service, check_id, resource):
    """exception_id of the first exception that matches, else None.

    Entries use the scanner's suppressions.json shape; the dispatcher stores
    the exception ID in ``description``.
    """
    for entry in suppressions or []:
        if entry.get('service') != service or entry.get('rule') != check_id:
            continue
        resources = entry.get('resource_id')
        if resources:
            if isinstance(resources, str):
                resources = [resources]
            if resource not in resources:
                continue
        return entry.get('description') or entry.get('exception_id') or 'unknown'
    return None


def evaluation_verdict(evaluation, service, region, resource, check_id):
    """'evaluated', 'gone' or 'not_evaluated' for a finding missing from a report."""
    regions = ((evaluation or {}).get('services') or {}).get(service)
    if not isinstance(regions, dict):
        return 'not_evaluated'
    region_data = regions.get(region)
    if not isinstance(region_data, dict):
        return 'not_evaluated'
    resources = region_data.get('resources') or {}
    record = resources.get(resource)
    if record is None:
        return 'gone' if region_data.get('inventory_complete') is True else 'not_evaluated'
    if record.get('unknown') or check_id in (record.get('not_evaluated') or []):
        return 'not_evaluated'
    if check_id in (record.get('evaluated') or []):
        return 'evaluated'
    return 'not_evaluated'


def _newer_than_run(state, started_at):
    last = state.get('last_observed_started_at')
    return bool(last) and last > started_at


def _observation(finding_id, outcome, run_id, applied=True, reason=None):
    item = {'finding_id': finding_id, 'outcome': outcome, 'run_id': run_id, 'applied': applied}
    if reason:
        item['reason'] = reason
    return item


class AccountOutcome:
    def __init__(self):
        self.writes = []         # full new STATE dicts
        self.observations = []   # dicts for RUN# observation items
        self.outcomes = {}       # finding_id -> outcome (applied ones)
        self.stale = 0           # skipped because a later run already applied


def apply_account(states, report_findings, evaluation, suppressions, run, scope, account_failed=False):
    """Apply one account result.

    states: finding_id -> current STATE dict (all states of the account).
    report_findings: iterable from keys.iter_report_findings (ignored if failed).
    run: {'run_id', 'started_at'} with started_at an ISO string.
    """
    run_id, started_at = run['run_id'], run['started_at']
    result = AccountOutcome()
    present = {}
    if not account_failed:
        for finding in report_findings:
            present[finding['finding_id']] = finding

    def record(finding_id, outcome, new_state=None, reason=None):
        if new_state is not None:
            result.writes.append(new_state)
        result.outcomes[finding_id] = outcome
        if outcome != OUTCOME_PERSISTING:
            result.observations.append(_observation(finding_id, outcome, run_id, reason=reason))

    # Rule 1
    for finding_id, finding in present.items():
        old = states.get(finding_id)
        if old is not None and _newer_than_run(old, started_at):
            result.stale += 1
            result.observations.append(_observation(finding_id, 'present', run_id, applied=False))
            continue
        state = dict(old or {})
        for field in STATE_FIELDS:
            state[field] = finding[field]
        state.update({'finding_id': finding_id, 'last_seen_at': started_at,
                      'last_observed_started_at': started_at, 'last_run_id': run_id})
        if old is None:
            state.update({'status': 'open', 'status_reason': None, 'first_seen_at': started_at,
                          'resolved_at': None, 'reopened_at': None, 'reopened_count': 0})
            record(finding_id, OUTCOME_NEW, state)
        elif old.get('status') in ('resolved', 'out_of_scope'):
            state.update({'status': 'open', 'status_reason': None, 'resolved_at': None,
                          'reopened_at': started_at,
                          'reopened_count': int(old.get('reopened_count') or 0) + 1})
            record(finding_id, OUTCOME_REOPENED, state)
        else:
            state.update({'status': 'open', 'status_reason': None})
            record(finding_id, OUTCOME_PERSISTING, state)

    if account_failed:
        return result

    # Rules 2 and 3
    for finding_id, old in states.items():
        if finding_id in present or old.get('status') not in ('open', 'suppressed'):
            continue
        service, region, check_id = old.get('service'), old.get('region'), old.get('check_id')
        resource = resource_segment(check_id, old.get('resource'))
        if not scope.contains(region, service):
            continue
        if _newer_than_run(old, started_at):
            result.stale += 1
            continue
        exception_id = suppression_for(suppressions, service, check_id, resource)
        if exception_id is not None:
            reason = 'exception:{}'.format(exception_id)
            if old.get('status') == 'suppressed' and old.get('status_reason') == reason:
                state = dict(old, last_observed_started_at=started_at, last_run_id=run_id)
                record(finding_id, OUTCOME_PERSISTING, state)
            else:
                state = dict(old, status='suppressed', status_reason=reason,
                             last_observed_started_at=started_at, last_run_id=run_id)
                record(finding_id, OUTCOME_SUPPRESSED, state, reason)
            continue
        verdict = evaluation_verdict(evaluation, service, region, resource, check_id)
        if verdict == 'not_evaluated':
            record(finding_id, OUTCOME_NOT_EVALUATED)
            continue
        reason = 'fixed' if verdict == 'evaluated' else 'resource_gone'
        state = dict(old, status='resolved', status_reason=reason, resolved_at=started_at,
                     last_observed_started_at=started_at, last_run_id=run_id)
        record(finding_id, OUTCOME_RESOLVED, state, reason)
    return result


def merged_states(states, outcome):
    merged = dict(states)
    for state in outcome.writes:
        merged[state['finding_id']] = state
    return merged


def is_new_for_plan(state, previous_started_at):
    """Design 6.1: new for this plan = first seen or reopened after the plan's previous run."""
    if state.get('status') != 'open':
        return False
    if not previous_started_at:
        return True
    return any((state.get(field) or '') > previous_started_at for field in ('first_seen_at', 'reopened_at'))


def account_counts(states, outcome, scope, run, previous_started_at, report=None):
    """Trend and alert counts for one account in this run's scope (no resource names)."""
    merged = merged_states(states, outcome)
    counts = {
        'open': 0, 'suppressed': 0, 'not_evaluated': 0, 'new': 0, 'new_high': 0, 'resolved': 0,
        'reopened': 0, 'by_severity': Counter(), 'by_service': Counter(), 'by_category': Counter(),
    }
    new_high = Counter()
    for finding_id, state in merged.items():
        if not scope.contains(state.get('region'), state.get('service')):
            continue
        status = state.get('status')
        result = outcome.outcomes.get(finding_id)
        if status == 'open':
            counts['open'] += 1
            counts['by_severity'][state.get('severity') or '?'] += 1
            counts['by_service'][state.get('service') or '?'] += 1
            counts['by_category'][state.get('category') or '?'] += 1
            if result is not None and is_new_for_plan(state, previous_started_at):
                counts['new'] += 1
                if state.get('severity') == HIGH:
                    counts['new_high'] += 1
                    new_high[(state.get('service'), state.get('check_id'))] += 1
        elif status == 'suppressed':
            counts['suppressed'] += 1
        if result == OUTCOME_NOT_EVALUATED:
            counts['not_evaluated'] += 1
        elif result == OUTCOME_RESOLVED:
            counts['resolved'] += 1
        elif result == OUTCOME_REOPENED:
            counts['reopened'] += 1
    totals = (report or {}).get('totals') or {}
    counts['hri'] = int(totals.get('hri') or 0)
    counts['mri'] = int(totals.get('mri') or 0)
    counts['coverage_gaps'] = len((report or {}).get('coverage_gaps') or [])
    for key in ('by_severity', 'by_service', 'by_category'):
        counts[key] = dict(sorted(counts[key].items()))
    counts['new_high_checks'] = [
        {'service': service, 'check_id': check_id, 'resources': number}
        for (service, check_id), number in sorted(new_high.items())
    ]
    return counts


def scope_changes(states, reason, in_scope=None, started_at=None):
    """5.5: open/suppressed states that leave the monitored scope.

    ``in_scope(state) -> bool``; None means the whole account left (every
    open or suppressed state becomes out_of_scope).
    """
    changed = []
    for state in states.values():
        if state.get('status') not in ('open', 'suppressed'):
            continue
        if in_scope is not None and in_scope(state):
            continue
        new_state = dict(state, status='out_of_scope', status_reason=reason)
        if started_at:
            new_state['out_of_scope_at'] = started_at
        changed.append(new_state)
    return changed
