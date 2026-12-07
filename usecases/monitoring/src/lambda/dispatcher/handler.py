"""Dispatcher (design 4.2): lock, discover, write the run manifest, submit Batch jobs.

Event (from EventBridge Scheduler or scripts/trigger.py):
  {"plan_id": "...", "trigger": "schedule" | "manual" | "retry", "retry_of": "<run_id>"}
"""

import math
import os
import sys
from datetime import timedelta

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(_HERE, '..', '..', 'shared'), os.path.join(_HERE, '..', '..', 'vendor')):
    if os.path.isdir(_path) and _path not in sys.path:
        sys.path.insert(0, _path)

from monitor import alerts, plans, schedule  # noqa: E402
from monitor import exceptions as exc  # noqa: E402
from monitor.common import (  # noqa: E402
    iso, key_accounts, key_plan, key_suppressions, new_run_id, stable_hash, utc_now)
from monitor.runtime import env, invoke_alert, log, partition  # noqa: E402

TRIGGERS = ('schedule', 'manual', 'retry')
VCPUS_PER_JOB = 2
PREPARE_TIMEOUT_SECONDS = 1800


class DispatchError(Exception):
    pass


def expected_hours(account_count, account_timeout_hours, max_vcpus):
    """Design 6.1: ceil(accounts / concurrency) x account timeout + 2 hours."""
    concurrency = max(1, int(max_vcpus) // VCPUS_PER_JOB)
    return math.ceil(max(1, account_count) / concurrency) * account_timeout_hours + 2


def discover_organization(region):
    import _org_discovery
    return _org_discovery.discover(None, region, True)


def build_manifest(run_id, plan, selected, partition_name):
    role_name = plan['target']['role_name']
    return {
        'run_id': run_id,
        'plan_id': plan['plan_id'],
        'accounts': [{
            'index': index,
            'account_id': account['account_id'],
            'role_arn': 'arn:{}:iam::{}:role/{}'.format(partition_name, account['account_id'], role_name),
            'regions': plan['regions'],
            'services': plans.batch_services_arg(plan),
            'frameworks': plans.batch_frameworks_arg(plan),
            'ancestors': account['ancestors'],
        } for index, account in enumerate(selected)],
    }


def submit_jobs(batch, run_id, plan, account_count, job_queue, job_definition):
    common = {'jobQueue': job_queue, 'jobDefinition': job_definition, 'propagateTags': True,
              'tags': {'monitor:run_id': run_id, 'monitor:plan_id': plan['plan_id']}}
    environment = [{'name': 'RUN_ID', 'value': run_id}]
    prepare = batch.submit_job(
        jobName='prepare-' + run_id, timeout={'attemptDurationSeconds': PREPARE_TIMEOUT_SECONDS},
        containerOverrides={'command': ['prepare'], 'environment': environment}, **common)
    scan_kwargs = dict(
        jobName='scan-' + run_id, dependsOn=[{'jobId': prepare['jobId']}],
        timeout={'attemptDurationSeconds': int(plan['account_timeout_hours']) * 3600},
        containerOverrides={'command': ['scan'], 'environment': environment}, **common)
    # A Batch array needs at least two children; one account is a single job.
    if account_count > 1:
        scan_kwargs['arrayProperties'] = {'size': account_count}
    scan = batch.submit_job(**scan_kwargs)
    return prepare['jobId'], scan['jobId']


def handler(event, context, store=None, batch=None, discover=None, alert=None, now=None):
    from monitor.store import Store
    import boto3
    store = store or Store()
    batch = batch or boto3.client('batch')
    discover = discover or discover_organization
    alert = alert or invoke_alert
    now = now or utc_now()
    region = env('AWS_REGION')
    partition_name = partition()

    plan_id = (event or {}).get('plan_id')
    trigger = (event or {}).get('trigger', 'schedule')
    if trigger not in TRIGGERS:
        raise DispatchError('unknown trigger {!r}'.format(trigger))
    raw_plan = store.get_plan(plan_id) if isinstance(plan_id, str) else None
    if raw_plan is None:
        alert({'type': alerts.TYPE_DISPATCH_FAILED, 'plan_id': plan_id, 'error': 'plan not found'})
        return {'status': 'FAILED', 'error': 'plan not found'}
    try:
        plan = plans.validate_plan(raw_plan, region, os.environ.get('ALLOWED_EMAIL_DOMAINS', '').split(','))
    except plans.InvalidPlan as error:
        alert({'type': alerts.TYPE_PLAN_INVALID, 'plan_id': plan_id, 'error': str(error)})
        return {'status': 'FAILED', 'error': str(error)}
    if not plan['enabled'] and trigger == 'schedule':
        log('dispatch_skipped_disabled', plan_id=plan_id)
        return {'status': 'SKIPPED'}

    run_id = new_run_id(now)
    started_at = iso(now)
    if not store.acquire_lock(plan_id, run_id, iso(now + timedelta(hours=1))):
        lock = store.get_lock(plan_id) or {}
        alert({'type': alerts.TYPE_PREVIOUS_RUNNING, 'plan_id': plan_id, 'running_run_id': lock.get('run_id'),
               'event_id': run_id})
        log('dispatch_locked', plan_id=plan_id, run_id=run_id, holder=lock.get('run_id'))
        return {'status': 'LOCKED', 'holder': lock.get('run_id')}

    run = {
        'run_id': run_id, 'plan_id': plan_id, 'plan_revision': plan['revision'], 'status': 'RUNNING',
        'trigger': trigger, 'started_at': started_at, 'regions': plan['regions'],
        'services': plan['services'], 'frameworks': plan['frameworks'], 'plan': plan,
        'accounts_ingested': 0, 'accounts_failed': 0, 'finalized': False, 'batch_done': False,
        'scanner_git_ref': os.environ.get('SCANNER_GIT_REF', ''),
        'scanner_image_digest': os.environ.get('SCANNER_IMAGE', ''),
    }
    if trigger == 'retry':
        run['retry_of'] = event.get('retry_of')
    if trigger == 'schedule':
        run['next_expected_at'] = iso(schedule.next_run(plan['schedule']['expression'],
                                                        plan['schedule']['timezone'], now))
    previous = [r for r in store.runs_for_plan(plan_id, limit=5) if r['run_id'] != run_id]
    if previous:
        run['previous_run_id'] = previous[0]['run_id']
        run['previous_started_at'] = previous[0]['started_at']

    try:
        discovery = discover(region)
        selected, errors = plans.select_accounts(plan, discovery, env('ORGANIZATION_ID'))
        if trigger == 'retry':
            original = store.get_run(event.get('retry_of') or '')
            if not original or original.get('plan_id') != plan_id:
                raise DispatchError('retry_of must name an earlier run of this plan')
            failed = {account_id for account_id, item in store.account_results(original['run_id']).items()
                      if item.get('status') != 'SUCCEEDED'}
            selected = [account for account in selected if account['account_id'] in failed]
        if not selected:
            raise DispatchError('no ACTIVE account to scan' + ('; ' + '; '.join(errors) if errors else ''))
        manifest = build_manifest(run_id, plan, selected, partition_name)
        store.put_json(key_plan(run_id), plan)
        store.put_json(key_accounts(run_id), manifest)
        exception_items = store.list_exceptions()
        for account in selected:
            store.put_json(key_suppressions(run_id, account['account_id']),
                           exc.suppressions_for_account(exception_items, account['account_id'], now))
        account_ids = [account['account_id'] for account in selected]
        hours = expected_hours(len(selected), plan['account_timeout_hours'], os.environ.get('MAX_VCPUS', '16'))
        run.update({
            'accounts_total': len(selected), 'account_ids': account_ids,
            'account_set_hash': stable_hash(account_ids), 'expected_hours': hours,
            'deadline_at': iso(now + timedelta(hours=hours)),
            'organization_accounts': sorted(a['id'] for a in discovery.get('accounts') or [] if a.get('active')),
            'management_account_id': (discovery.get('organization') or {}).get('management_account_id'),
            'selection_errors': errors,
            'ancestors': {account['account_id']: account['ancestors'] for account in selected},
        })
        store.put_run(run)
        prepare_id, scan_id = submit_jobs(batch, run_id, plan, len(selected), env('JOB_QUEUE'),
                                          env('JOB_DEFINITION'))
        store.update_run(run_id, {'batch_job_ids': {'prepare': prepare_id, 'scan': scan_id},
                                  'scan_is_array': len(selected) > 1})
        store.extend_lock(plan_id, run_id, run['deadline_at'])
        for account in selected:
            store.touch_registry(account['account_id'], {
                'ancestors': account['ancestors'], 'last_run_id': run_id, 'last_seen_at': started_at,
                'management_account_id': run['management_account_id']})
    except Exception as error:
        message = str(error)[:500]
        run.update({'status': 'FAILED', 'completed_at': iso(utc_now()), 'finalized': True,
                    'error': message, 'accounts_total': run.get('accounts_total', 0)})
        store.put_run(run)
        store.release_lock(plan_id, run_id)
        alert({'type': alerts.TYPE_DISPATCH_FAILED, 'plan_id': plan_id, 'run_id': run_id, 'error': message})
        log('dispatch_failed', plan_id=plan_id, run_id=run_id, error=type(error).__name__)
        return {'status': 'FAILED', 'run_id': run_id, 'error': message}

    if errors:
        alert({'type': alerts.TYPE_DISPATCH_FAILED, 'plan_id': plan_id, 'run_id': run_id,
               'error': 'some accounts were skipped: ' + '; '.join(errors)})
    log('dispatched', plan_id=plan_id, run_id=run_id, accounts=len(selected), trigger=trigger)
    return {'status': 'RUNNING', 'run_id': run_id, 'accounts': len(selected)}
