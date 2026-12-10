"""Finalizer (design 5.5, 5.8, 5.9, 6.4).

Invoked by the Batch job state change of a run's scan job (parent or single
job), by Ingest after each account (and again when a message is redelivered)
and by the Watchdog for a run it has not finished. A run is finished once: the
Batch job has ended AND every account has a result item (ingested or failed).
The finish runs under the finalize lease (monitor.lease), so a failed or killed
attempt is completed by the next one; the final write records the summary
alert as owed, and the plan lock and the alert follow it.
"""

import os
import sys
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(_HERE, '..', '..', 'shared'),):
    if os.path.isdir(_path) and _path not in sys.path:
        sys.path.insert(0, _path)

from monitor import alerts, lease, lifecycle, plans, trend  # noqa: E402
from monitor.common import (  # noqa: E402
    iso, key_catalog_prefix, key_result, key_trend_summary, run_prefix, s3_object_console_url, stable_hash,
    utc_now)
from monitor.runtime import invoke_alert, log, partition  # noqa: E402

TERMINAL_BATCH = ('SUCCEEDED', 'FAILED')


def run_id_from_batch_event(event):
    detail = (event or {}).get('detail') or {}
    if detail.get('status') not in TERMINAL_BATCH:
        return None
    if 'index' in (detail.get('arrayProperties') or {}):
        return None  # a child of an array job
    name = detail.get('jobName') or ''
    return name[len('scan-'):] if name.startswith('scan-') else None


def _child_reason(batch, run, index):
    job_ids = run.get('batch_job_ids') or {}
    scan_id = job_ids.get('scan')
    if not scan_id or batch is None:
        return 'no result.json'
    job_id = '{}:{}'.format(scan_id, index) if run.get('scan_is_array') else scan_id
    try:
        jobs = batch.describe_jobs(jobs=[job_id]).get('jobs') or []
    except Exception as error:
        return 'no result.json (DescribeJobs failed: {})'.format(type(error).__name__)
    if not jobs:
        return 'no result.json'
    job = jobs[0]
    return 'no result.json; Batch {}: {}'.format(job.get('status'), (job.get('statusReason') or '')[:300])


def handle_batch_done(store, batch, run_id, detail):
    run = store.update_run(run_id, {'batch_done': True, 'batch_status': detail.get('status'),
                                    'batch_status_reason': (detail.get('statusReason') or '')[:300]},
                           condition='attribute_exists(pk)')
    if not run:
        log('finalizer_unknown_run', run_id=run_id)
        return None
    results = store.account_results(run_id)
    for index, account_id in enumerate(run.get('account_ids') or []):
        if account_id in results:
            continue
        if store.exists(key_result(run_id, account_id)):
            continue  # ingest will record it and call us again
        reason = _child_reason(batch, run, index)
        if store.put_account_result(run_id, account_id, {'status': 'FAILED', 'error': reason, 'source': 'batch'}):
            store.increment_run(run_id, 'accounts_failed')
    return run


def apply_scope_changes(store, run, now_iso):
    """5.5: accounts that left the organization; coverage of all enabled plans."""
    organization = set(run.get('organization_accounts') or [])
    registry = store.registry()
    enabled = []
    for raw in store.list_plans():
        try:
            plan = plans.validate_plan(raw, os.environ.get('AWS_REGION', 'us-east-1'),
                                       os.environ.get('ALLOWED_EMAIL_DOMAINS', '').split(','))
        except plans.InvalidPlan:
            continue  # an invalid plan is not applied, so it covers nothing new
        if plan['enabled']:
            enabled.append(plan)
    coverage_hash = stable_hash([[p['plan_id'], p['target'], p['regions'], p['services']]
                                 for p in sorted(enabled, key=lambda p: p['plan_id'])])
    changed = 0
    for account_id, entry in registry.items():
        if organization and account_id not in organization:
            if entry.get('left_org'):
                continue
            states = store.account_states(account_id)
            updates = lifecycle.scope_changes(states, 'account_left_org', None, now_iso)
            for state in updates:
                store.write_scope_change(state)
            changed += len(updates)
            store.put_registry(account_id, dict(entry, left_org=True, left_org_at=now_iso))
            continue
        if entry.get('coverage_hash') == coverage_hash and not entry.get('left_org'):
            continue
        regions, services = plans.coverage(enabled, account_id, entry.get('ancestors'),
                                           entry.get('management_account_id'))

        def in_scope(state, regions=regions, services=services):
            region_ok = state.get('region') == lifecycle.GLOBAL_REGION or state.get('region') in regions
            service_ok = services == 'ALL' or state.get('service') in services
            return bool(regions) and region_ok and service_ok

        states = store.account_states(account_id)
        updates = lifecycle.scope_changes(states, 'no_plan_covers', in_scope, now_iso)
        for state in updates:
            store.write_scope_change(state)
        changed += len(updates)
        store.put_registry(account_id, dict(entry, coverage_hash=coverage_hash, left_org=False))
    return changed


def _catalog_meta(store, run_id):
    try:
        return store.get_json(key_catalog_prefix(run_id) + 'catalog-meta.json')
    except Exception:
        return {'sha256': None, 'refresh_failed': None, 'missing': True}


def trend_summary_markdown(plan_id, run, totals, previous, accounts):
    lines = ['# 趋势摘要：{}'.format(plan_id), '',
             '- 运行：`{}`（{}）'.format(run['run_id'], run.get('status')),
             '- 开始：{}'.format(run['started_at']), '',
             '| 指标 | 本次 | 上次 |', '|---|---|---|']
    for key, label in (('open', '未修复'), ('new', '新增'), ('new_high', '新增高风险'), ('resolved', '已修复'),
                       ('suppressed', '抑制'), ('not_evaluated', '未评估'), ('hri', 'HRI'), ('mri', 'MRI'),
                       ('coverage_gaps', '覆盖缺口')):
        lines.append('| {} | {} | {} |'.format(label, totals.get(key, 0), (previous or {}).get(key, '-')))
    lines.extend(['', '## 变化最大的账号', '', '| 账号 | 未修复 | 新增 | 已修复 |', '|---|---|---|---|'])
    ranked = sorted((a for a in accounts if a.get('counts')),
                    key=lambda a: -(a['counts'].get('new', 0) + a['counts'].get('resolved', 0)))[:10]
    for account in ranked:
        counts = account['counts']
        lines.append('| {} | {} | {} | {} |'.format(account['account_id'], counts.get('open', 0),
                                                     counts.get('new', 0), counts.get('resolved', 0)))
    by_service = totals.get('by_service') or {}
    lines.extend(['', '## 未修复最多的服务', ''])
    for service, number in sorted(by_service.items(), key=lambda pair: (-pair[1], pair[0]))[:10]:
        lines.append('- {}：{}'.format(service, number))
    return '\n'.join(lines) + '\n'


def finalize(store, run_id, alert=None, now=None, owner=None):
    """Finish a run once both conditions of design 5.8 hold; returns its status, or None when nothing was done.

    The work runs under the finalize lease (monitor.lease). ``finalized`` is written with the final status and an
    owed summary alert; the plan lock is freed and the alert sent after that write, so neither depends on the
    other. A failure before the write releases the lease and raises, so the Lambda retry finishes the run; a
    failure after it is repeated by any later call for the run (retry, redelivery or the Watchdog)."""
    alert = alert or invoke_alert
    run = store.get_run(run_id)
    if run is None:
        return None
    if run.get('status') != 'RUNNING':
        if run.get('finalized'):
            # Finished: repeat what a killed or failed attempt may have left after its final write.
            store.release_lock(run['plan_id'], run_id)
            send_final_alert(store, run, alert)
        return None
    if not run.get('batch_done'):
        return None
    results = store.account_results(run_id)
    if any(account_id not in results for account_id in run.get('account_ids') or []):
        return None
    now = now or utc_now()
    owner = owner or 'finalizer:' + uuid.uuid4().hex
    run = lease.acquire(store, run_id, owner, now)
    if not run:
        return None  # another invocation is finishing the run, or has finished it
    try:
        final = _finish(store, run, results, now)
        committed = lease.commit(store, run_id, owner, final)
    except Exception:
        try:
            lease.release(store, run_id, owner)
        except Exception as error:
            log('finalize_release_failed', run_id=run_id, error=type(error).__name__)
        raise
    if not committed:
        log('finalize_lease_lost', run_id=run_id)
        return None
    store.release_lock(run['plan_id'], run_id)
    send_final_alert(store, committed, alert, results)
    log('finalized', run_id=run_id, plan_id=run['plan_id'], status=final['status'],
        accounts=len(run.get('account_ids') or []), failed=final['accounts_failed_final'],
        scope_changes=final['scope_changes'])
    return final['status']


def _accounts(run, results):
    ancestors = run.get('ancestors') or {}
    accounts = []
    for account_id in run.get('account_ids') or []:
        item = results.get(account_id) or {}
        accounts.append({'account_id': account_id, 'ancestors': ancestors.get(account_id) or [],
                         'status': item.get('status'), 'counts': item.get('counts'), 'error': item.get('error')})
    return accounts


def _trend_sk(run):
    return 'RUN#{}#{}'.format(run['started_at'], run['run_id'])


def _finish(store, run, results, now):
    """Scope changes, trend points and the trend summary; returns the final RUN values.

    Every write is keyed or conditional, so a retry repeats this safely."""
    run_id = run['run_id']
    now_iso = iso(now)
    plan_id = run['plan_id']

    scope_changed = apply_scope_changes(store, run, now_iso)

    sk = _trend_sk(run)
    accounts = _accounts(run, results)
    carried = {}
    for account in accounts:
        if account['status'] != 'SUCCEEDED':
            # before_sk: a retry must not carry forward a point an earlier attempt of this run wrote.
            point = store.latest_trend_point(plan_id, 'ACCT#' + account['account_id'], before_sk=sk,
                                             successful_only=True)
            if point and point.get('counts'):
                carried[account['account_id']] = point['counts']
    points = trend.build_points(accounts, carried)
    catalog = _catalog_meta(store, run_id)
    succeeded = sum(1 for a in accounts if a['status'] == 'SUCCEEDED')
    status = 'SUCCEEDED' if succeeded == len(accounts) else ('FAILED' if succeeded == 0 else 'PARTIAL')
    previous_org = store.latest_trend_point(plan_id, 'ORG', before_sk=sk)
    meta = {'scanner_git_ref': run.get('scanner_git_ref'), 'wa_catalog_sha256': catalog.get('sha256'),
            'account_set_hash': run.get('account_set_hash')}
    notes = trend.annotations(meta, previous_org)
    for scope, point in points.items():
        store.put_trend_point(plan_id, scope, run['started_at'], run_id, dict(
            point, status=status, annotations=notes if scope == 'ORG' else [], **meta))
    totals = (points.get('ORG') or {}).get('counts') or trend.empty_counts()

    summary = {'plan_id': plan_id, 'run_id': run_id, 'status': status, 'started_at': run['started_at'],
               'totals': totals, 'previous_totals': (previous_org or {}).get('counts'),
               'partial': bool((points.get('ORG') or {}).get('partial')),
               'accounts': [{k: a[k] for k in ('account_id', 'status', 'counts')} for a in accounts]}
    store.put_json(key_trend_summary(run_id, 'json'), summary)
    store.put_text(key_trend_summary(run_id, 'md'),
                   trend_summary_markdown(plan_id, dict(run, status=status), totals,
                                          summary['previous_totals'], accounts))
    return {'status': status, 'completed_at': now_iso, 'totals': totals, 'scope_changes': scope_changed,
            'wa_catalog': catalog, 'trend_annotations': notes,
            'accounts_succeeded': succeeded, 'accounts_failed_final': len(accounts) - succeeded}


def summary_alert(store, run, results):
    """The summary alert (design 6.1) of a finished run, built from its final write: every attempt sends the same."""
    run_id, plan_id = run['run_id'], run['plan_id']
    accounts = _accounts(run, results)
    previous_org = store.latest_trend_point(plan_id, 'ORG', before_sk=_trend_sk(run))
    notes = run.get('trend_annotations') or []
    new_high = []
    for account in accounts:
        for item in ((account.get('counts') or {}).get('new_high_checks') or []):
            new_high.append(dict(item, account_id=account['account_id']))
    partition_name = partition()
    region = os.environ.get('AWS_REGION', '')
    return {
        'type': alerts.TYPE_SUMMARY, 'plan_id': plan_id, 'run_id': run_id, 'status': run['status'],
        'started_at': run['started_at'], 'completed_at': run.get('completed_at'),
        'totals': run.get('totals') or trend.empty_counts(),
        'previous_totals': (previous_org or {}).get('counts'),
        'partial': any(a['status'] != 'SUCCEEDED' for a in accounts),  # the ORG trend point's partial flag
        'accounts': [{'account_id': a['account_id'], 'status': a['status'], 'counts': {
            k: (a.get('counts') or {}).get(k, 0) for k in ('open', 'new', 'resolved')}, 'error': a.get('error')}
            for a in accounts],
        'new_high_checks': new_high,
        'marker_stack_accounts': [a['account_id'] for a in accounts if a['status'] != 'SUCCEEDED'],
        'scanner_git_ref': run.get('scanner_git_ref'), 'scanner_changed': 'scanner_git_ref' in notes,
        'catalog_changed': 'wa_catalog_sha256' in notes, 'wa_catalog': run.get('wa_catalog') or {},
        'retry_of': run.get('retry_of'),
        'links': {
            'run': s3_object_console_url(partition_name, region, store.bucket, run_prefix(run_id)),
            'trend_summary': s3_object_console_url(partition_name, region, store.bucket,
                                                   key_trend_summary(run_id, 'md')),
        },
    }


def send_final_alert(store, run, alert, results=None):
    """Send the summary alert the final write recorded as owed, then record it as sent.

    A failed invoke raises and leaves it owed for the next call. Timeout alerts are the Watchdog's."""
    if run.get('final_alert') != 'pending' or run.get('status') == 'TIMED_OUT':
        return False
    alert(summary_alert(store, run, results if results is not None else store.account_results(run['run_id'])))
    lease.alert_sent(store, run['run_id'])
    return True


def handler(event, context, store=None, batch=None, alert=None):
    from monitor.store import Store
    import boto3
    store = store or Store()
    event = event or {}
    # The request ID owns the finalize lease: a Lambda retry of this event keeps it and takes the run back.
    request_id = getattr(context, 'aws_request_id', None)
    owner = 'finalizer:' + request_id if request_id else None
    if event.get('source') == 'aws.batch':
        run_id = run_id_from_batch_event(event)
        if not run_id:
            return {'ignored': True}
        batch = batch or boto3.client('batch')
        if handle_batch_done(store, batch, run_id, event.get('detail') or {}) is None:
            return {'ignored': True}
    else:
        run_id = event.get('run_id')
        if not run_id:
            return {'ignored': True}
    return {'run_id': run_id, 'status': finalize(store, run_id, alert, owner=owner)}
