"""Ingest (design 5.4, 5.7): one account's result.json -> finding states.

Triggered through SQS by S3 ObjectCreated on runs/<run_id>/accounts/<id>/result.json.
Failures raise so SQS retries (3 receives), then the message goes to the DLQ. A redelivered
message for an account that is already stored invokes the Finalizer again while the run is
unfinished, so a failed Finalizer invoke is recovered by the redelivery.
"""

import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(_HERE, '..', '..', 'shared'),):
    if os.path.isdir(_path) and _path not in sys.path:
        sys.path.insert(0, _path)

from monitor import lifecycle  # noqa: E402
from monitor.common import (  # noqa: E402
    REQUIRED_FOR_INGEST, account_prefix, key_result, key_suppressions, parse_result_key, sha256_bytes)
from monitor.keys import iter_report_findings  # noqa: E402
from monitor.runtime import invoke_finalizer, log  # noqa: E402


class ArtifactError(Exception):
    pass


def _s3_keys(event):
    for record in (event or {}).get('Records') or []:
        body = record.get('body')
        payload = json.loads(body) if isinstance(body, str) else record
        if payload.get('Event') == 's3:TestEvent':
            continue
        for inner in payload.get('Records') or []:
            key = ((inner.get('s3') or {}).get('object') or {}).get('key')
            if key:
                from urllib.parse import unquote_plus
                yield unquote_plus(key)


def load_artifacts(store, run_id, account_id, result):
    """Read and verify the files ingest needs; raise ArtifactError on any problem."""
    files = result.get('files') or {}
    prefix = account_prefix(run_id, account_id)
    loaded = {}
    for name in REQUIRED_FOR_INGEST:
        expected = (files.get(name) or {}).get('sha256')
        if not expected:
            raise ArtifactError('{} is missing from result.json'.format(name))
        try:
            data = store.get_bytes(prefix + name)
        except Exception as error:
            raise ArtifactError('{} could not be read: {}'.format(name, type(error).__name__))
        if sha256_bytes(data) != expected:
            raise ArtifactError('{} does not match its SHA-256 in result.json'.format(name))
        try:
            loaded[name] = json.loads(data.decode('utf-8'))
        except ValueError:
            raise ArtifactError('{} is not valid JSON'.format(name))
    evaluation = loaded['api-evaluation.json']
    report = loaded['remediation-report.json']
    if str(evaluation.get('account_id')) != account_id:
        raise ArtifactError('api-evaluation.json belongs to another account')
    scan_account = str(((report.get('scan') or {}).get('account_id')) or '')
    if scan_account and scan_account != account_id:
        raise ArtifactError('remediation-report.json belongs to another account')
    try:
        suppressions = store.get_json(key_suppressions(run_id, account_id)).get('suppressions') or []
    except Exception:
        suppressions = []
    return report, evaluation, suppressions


def run_scope(run, evaluation):
    services = run.get('services')
    if services in (None, 'DEFAULT'):
        services = sorted(((evaluation or {}).get('services') or {}).keys()) if evaluation else 'ALL'
    return lifecycle.Scope(run.get('regions') or [], services)


def process_account(store, run_id, account_id, finalize=None):
    finalize = finalize or invoke_finalizer
    run = store.get_run(run_id)
    if run is None or account_id not in (run.get('account_ids') or []):
        log('ingest_rejected', run_id=run_id, account_id=account_id, reason='unknown run or account')
        return 'rejected'
    if account_id in store.account_results(run_id):
        log('ingest_duplicate', run_id=run_id, account_id=account_id)
        if run.get('status') == 'RUNNING' or run.get('final_alert') == 'pending':
            # The first delivery may have stored the result and then failed to invoke the Finalizer; if
            # Batch already ended, nothing else would finish the run (design 5.8). The Finalizer re-checks.
            finalize({'run_id': run_id, 'source': 'ingest'})
        return 'duplicate'

    result = store.get_json(key_result(run_id, account_id))
    if result.get('run_id') != run_id or result.get('account_id') != account_id:
        raise ArtifactError('result.json does not match its key')
    status = result.get('status')
    error = (result.get('error') or '')[:500] or None
    report, evaluation, suppressions = {}, None, []
    if status == 'SUCCEEDED':
        try:
            report, evaluation, suppressions = load_artifacts(store, run_id, account_id, result)
        except ArtifactError as artifact_error:
            status, error = 'FAILED', str(artifact_error)
    else:
        status = 'FAILED'
    failed = status != 'SUCCEEDED'

    states = store.account_states(account_id)
    scope = run_scope(run, evaluation)
    run_info = {'run_id': run_id, 'started_at': run['started_at']}
    findings = [] if failed else list(iter_report_findings(report, account_id))
    outcome = lifecycle.apply_account(states, findings, evaluation, suppressions, run_info, scope,
                                      account_failed=failed)
    written = store.write_states(outcome.writes)
    for state, ok in zip(outcome.writes, written):
        if not ok:
            # A later run applied first: keep only the observation (design 5.4).
            outcome.outcomes.pop(state['finding_id'], None)
            outcome.observations = [o for o in outcome.observations if o['finding_id'] != state['finding_id']]
            outcome.observations.append({'finding_id': state['finding_id'], 'outcome': 'stale',
                                         'run_id': run_id, 'applied': False})
            outcome.stale += 1
    applied = {s['finding_id']: s for s, ok in zip(outcome.writes, written) if ok}
    outcome.writes = list(applied.values())
    store.write_observations(outcome.observations, run['started_at'])

    counts = None if failed else lifecycle.account_counts(states, outcome, scope, run_info,
                                                         run.get('previous_started_at'), report)
    item = {
        'status': status, 'error': error, 'scope': scope.to_dict(),
        'counts': counts, 'stale': outcome.stale,
        'scanner_version': result.get('scanner_version'), 'catalog_sha256': result.get('catalog_sha256'),
        'scan_started_at': result.get('started_at'), 'scan_completed_at': result.get('completed_at'),
        'attempts': result.get('attempts'), 'source': 'result.json',
    }
    if not store.put_account_result(run_id, account_id, item):
        return 'duplicate'
    store.increment_run(run_id, 'accounts_failed' if failed else 'accounts_ingested')
    log('ingested', run_id=run_id, account_id=account_id, status=status, writes=len(outcome.writes),
        observations=len(outcome.observations), stale=outcome.stale)
    finalize({'run_id': run_id, 'source': 'ingest'})
    return status


def handler(event, context, store=None, finalize=None):
    from monitor.store import Store
    store = store or Store()
    failures = []
    records = (event or {}).get('Records') or []
    for record in records:
        try:
            for key in _s3_keys({'Records': [record]}):
                parsed = parse_result_key(key)
                if parsed is None:
                    log('ingest_ignored_key', reason='not a result.json key')
                    continue
                process_account(store, parsed[0], parsed[1], finalize)
        except Exception as error:
            log('ingest_failed', error=type(error).__name__, detail=str(error)[:300])
            if record.get('messageId'):
                failures.append({'itemIdentifier': record['messageId']})
            else:
                raise
    return {'batchItemFailures': failures}
