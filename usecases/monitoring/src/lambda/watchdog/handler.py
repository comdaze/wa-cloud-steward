"""Watchdog (design 5.8, 6.1, 7): missed runs, timeouts, unfinished runs, stuck ingest, stale locks, exception expiry.

Runs every 15 minutes from an EventBridge rule.
"""

import json
import os
import sys
import uuid
from datetime import timedelta

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(_HERE, '..', '..', 'shared'),):
    if os.path.isdir(_path) and _path not in sys.path:
        sys.path.insert(0, _path)

from monitor import alerts, lease, plans  # noqa: E402
from monitor import exceptions as exc  # noqa: E402
from monitor.common import iso, parse_iso, utc_now  # noqa: E402
from monitor.runtime import invoke_alert, invoke_finalizer, log  # noqa: E402

MISSED_GRACE = timedelta(hours=1)


def _enabled_plans(store):
    result = []
    for raw in store.list_plans():
        try:
            plan = plans.validate_plan(raw, os.environ.get('AWS_REGION', 'us-east-1'),
                                       os.environ.get('ALLOWED_EMAIL_DOMAINS', '').split(','))
        except plans.InvalidPlan:
            continue
        if plan['enabled']:
            result.append(plan)
    return result


def check_missed(store, plan, runs, now, alert):
    # Each check alerts first and records the alert after: a failed invoke leaves no marker, so the next pass
    # alerts again; a repeated alert keeps its event_id, which the Alert Lambda deduplicates (design 6.3).
    scheduled = [run for run in runs if run.get('trigger') == 'schedule']
    if not scheduled or not scheduled[0].get('next_expected_at'):
        return None
    expected = parse_iso(scheduled[0]['next_expected_at'])
    watch = store.get_watch(plan['plan_id'], 'missed')
    if now > expected + MISSED_GRACE:
        if watch and watch.get('next_expected_at') == scheduled[0]['next_expected_at']:
            return 'already_alerted'
        alert({'type': alerts.TYPE_MISSED, 'plan_id': plan['plan_id'],
               'next_expected_at': scheduled[0]['next_expected_at'],
               'event_id': 'missed-{}-{}'.format(plan['plan_id'], scheduled[0]['next_expected_at'])})
        store.set_watch(plan['plan_id'], 'missed', {'next_expected_at': scheduled[0]['next_expected_at'],
                                                    'alerted_at': iso(now)})
        return 'missed'
    if watch:
        alert({'type': alerts.TYPE_RECOVERED, 'plan_id': plan['plan_id'], 'recovered_type': '漏扫',
               'event_id': 'recovered-missed-{}-{}'.format(plan['plan_id'], watch.get('next_expected_at'))})
        store.clear_watch(plan['plan_id'], 'missed')
        return 'recovered'
    return None


def check_timeouts(store, plan, runs, now, alert, owner):
    """End runs past their deadline as TIMED_OUT under the finalize lease (monitor.lease).

    ``finalized`` and an owed timeout alert are written with the status; the plan lock is freed and the alert sent
    after that write. A failure before it releases the lease and the next pass repeats the steps (conditional
    writes); an alert that could not be sent stays owed and is sent by the next pass."""
    timed_out, owed = [], []
    for run in runs:
        if run.get('status') == 'TIMED_OUT' and run.get('final_alert') == 'pending':
            owed.append(run)
            continue
        if run.get('status') != 'RUNNING' or not run.get('deadline_at'):
            continue
        if now <= parse_iso(run['deadline_at']):
            continue
        if not lease.acquire(store, run['run_id'], owner, now):
            continue  # the Finalizer is finishing it, or it is finished
        try:
            results = store.account_results(run['run_id'])
            for account_id in run.get('account_ids') or []:
                if account_id not in results:
                    store.put_account_result(run['run_id'], account_id,
                                             {'status': 'FAILED', 'error': 'run timed out', 'source': 'watchdog'})
            committed = lease.commit(store, run['run_id'], owner, {'status': 'TIMED_OUT', 'completed_at': iso(now)})
        except Exception:
            try:
                lease.release(store, run['run_id'], owner)
            except Exception as error:
                log('timeout_release_failed', run_id=run['run_id'], error=type(error).__name__)
            raise
        if not committed:
            continue
        store.release_lock(plan['plan_id'], run['run_id'])
        timed_out.append(run['run_id'])
        owed.append(committed)
    for run in owed:  # after every due run is ended: a failing Alert invoke leaves the rest owed, not stuck
        _timeout_alert(store, plan, run, alert)
    return timed_out


def _timeout_alert(store, plan, run, alert):
    alert({'type': alerts.TYPE_TIMEOUT, 'plan_id': plan['plan_id'], 'run_id': run['run_id'],
           'expected_hours': run.get('expected_hours')})
    lease.alert_sent(store, run['run_id'])


def check_unfinalized(store, runs, now, finalize):
    """Re-drive the Finalizer for a run it has not finished (design 5.8 recovery).

    Covers what the Lambda retries cannot (every Finalizer attempt failed, or its event was lost): a run that is
    complete but still RUNNING, and a finished run whose summary alert is still owed. Runs past their deadline are
    left to check_timeouts; a run whose finalize lease has not ended is being finished."""
    redriven = []
    for run in runs:
        if run.get('status') != 'RUNNING':
            if run.get('final_alert') == 'pending' and run.get('status') != 'TIMED_OUT':
                finalize({'run_id': run['run_id'], 'source': 'watchdog'})
                redriven.append(run['run_id'])
            continue
        if not run.get('batch_done'):
            continue
        if run.get('deadline_at') and now > parse_iso(run['deadline_at']):
            continue
        if lease.held(run, now):
            continue
        results = store.account_results(run['run_id'])
        if any(account_id not in results for account_id in run.get('account_ids') or []):
            continue  # ingest is still running
        finalize({'run_id': run['run_id'], 'source': 'watchdog'})
        redriven.append(run['run_id'])
    return redriven


def check_lock(store, plan_id, now, alert):
    owed = store.get_watch(plan_id, 'lock')
    if owed:  # an earlier pass freed an expired lock and could not send the alert
        _stuck_lock_alert(plan_id, owed['run_id'], alert)
        store.clear_watch(plan_id, 'lock')
    lock = store.get_lock(plan_id)
    if not lock:
        return None
    run = store.get_run(lock.get('run_id') or '')
    if run and run.get('status') != 'RUNNING':
        # The run is finished and its finish died before freeing the lock: free it now; nothing is stuck.
        if store.release_lock(plan_id, lock['run_id']):
            log('lock_released_after_finish', plan_id=plan_id, run_id=lock['run_id'])
            return 'released'
        return None
    if not lock.get('expires_at') or now <= parse_iso(lock['expires_at']):
        return None
    if run:
        return None  # a RUNNING run: check_timeouts ends it past its deadline
    # No run behind the expired lock (the Dispatcher died after taking it). Free the lock first, so a failing
    # Alert invoke cannot block every later dispatch, and keep the alert owed until it is sent.
    store.set_watch(plan_id, 'lock', {'run_id': lock['run_id']})
    store.release_lock(plan_id, lock['run_id'])
    _stuck_lock_alert(plan_id, lock['run_id'], alert)
    store.clear_watch(plan_id, 'lock')
    return 'released'


def _stuck_lock_alert(plan_id, run_id, alert):
    alert({'type': alerts.TYPE_STUCK, 'plan_id': plan_id, 'event_id': 'lock-{}'.format(run_id),
           'detail': '计划锁已过期（运行 {}），已释放。'.format(run_id)})


def check_dlqs(store, sqs, dlq_urls, alert):
    findings = {}
    for name, url in sorted(dlq_urls.items()):
        attributes = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=['ApproximateNumberOfMessages'])
        count = int(attributes['Attributes'].get('ApproximateNumberOfMessages', 0))
        watch = store.get_watch('_deployment', 'dlq-' + name)
        if count > 0 and not watch:
            alert({'type': alerts.TYPE_STUCK, 'plan_id': None, 'event_id': 'dlq-{}-{}'.format(name, iso(utc_now())),
                   'detail': '{} 的 DLQ 有 {} 条消息，请检查对应 Lambda 的日志后重新驱动。'.format(name, count)})
            store.set_watch('_deployment', 'dlq-' + name, {'count': count})
            findings[name] = 'alerted'
        elif count == 0 and watch:
            alert({'type': alerts.TYPE_RECOVERED, 'plan_id': None, 'recovered_type': '{} DLQ'.format(name),
                   'event_id': 'dlq-recovered-{}-{}'.format(name, iso(utc_now()))})
            store.clear_watch('_deployment', 'dlq-' + name)
            findings[name] = 'recovered'
    return findings


def check_exceptions(store, now, alert):
    items = store.list_exceptions()
    to_expire, warn_7d, warn_today = exc.expiry_events(items, now)
    for item in to_expire:
        try:
            store.put_exception(dict(item, status='expired', expired_at=iso(now)), expected_status='active')
        except Exception as error:
            log('exception_expire_failed', exception_id=item['exception_id'], error=type(error).__name__)
    for bucket, today in ((warn_7d, False), (warn_today, True)):
        def key(item, today=today):
            return 'exception-{}-{}'.format(item['exception_id'], 'today' if today else '7d')
        fresh = [item for item in bucket if store.claim_alert(key(item))]
        if fresh:
            try:
                alert({'type': alerts.TYPE_EXCEPTION_EXPIRING, 'plan_id': None, 'today': today,
                       'event_id': 'exc-{}-{}'.format('today' if today else '7d', iso(now)),
                       'exceptions': [{k: item.get(k) for k in ('exception_id', 'account_id', 'service', 'check_id',
                                                                'expires_at')} for item in fresh]})
            except Exception:
                for item in fresh:  # the warning was not sent: the next pass claims and sends it again
                    store.release_alert(key(item))
                raise
    return {'expired': len(to_expire), 'warn_7d': len(warn_7d), 'warn_today': len(warn_today)}


def handler(event, context, store=None, sqs=None, alert=None, now=None, finalize=None):
    from monitor.store import Store
    import boto3
    store = store or Store()
    alert = alert or invoke_alert
    finalize = finalize or invoke_finalizer
    now = now or utc_now()
    # The request ID owns the lease of a timeout in progress: a Lambda retry of this pass takes it back.
    owner = 'watchdog:' + (getattr(context, 'aws_request_id', None) or uuid.uuid4().hex)
    summary = {'plans': 0, 'missed': [], 'timed_out': [], 'finalize_redriven': [], 'locks_released': []}
    failures = []

    def run_check(name, check):
        """One failing check (an Alert invoke that is down, a throttled table) must not stop the others."""
        try:
            return check()
        except Exception as error:
            log('watchdog_check_failed', check=name, error=type(error).__name__)
            failures.append(error)
            return None

    for plan in _enabled_plans(store):
        summary['plans'] += 1
        runs = store.runs_for_plan(plan['plan_id'], limit=20)
        if run_check('missed', lambda: check_missed(store, plan, runs, now, alert)) == 'missed':
            summary['missed'].append(plan['plan_id'])
        summary['timed_out'].extend(run_check('timeouts', lambda: check_timeouts(
            store, plan, runs, now, alert, owner)) or [])
        summary['finalize_redriven'].extend(run_check('unfinalized', lambda: check_unfinalized(
            store, runs, now, finalize)) or [])
        if run_check('lock', lambda: check_lock(store, plan['plan_id'], now, alert)):
            summary['locks_released'].append(plan['plan_id'])
    dlq_urls = json.loads(os.environ.get('DLQ_URLS', '{}') or '{}')
    if dlq_urls:
        summary['dlq'] = run_check('dlq', lambda: check_dlqs(store, sqs or boto3.client('sqs'), dlq_urls, alert))
    summary['exceptions'] = run_check('exceptions', lambda: check_exceptions(store, now, alert))
    log('watchdog', **{k: (len(v) if isinstance(v, list) else v) for k, v in summary.items()})
    if failures:
        raise failures[0]  # the Lambda retries the pass; every check is safe to repeat
    return summary
