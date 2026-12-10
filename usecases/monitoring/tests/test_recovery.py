"""Crash and redelivery recovery (design 5.8, 6.3): a failed step is finished by the retry, never lost.

Each test injects one failure into the moto pipeline of test_pipeline.py and checks that the Lambda retry, the
SQS redelivery or the next Watchdog pass completes the work, while the visible effects (status, trend point,
summary alert, lock release) still happen once.
"""

import types
from datetime import timedelta

import boto3
import pytest

from conftest import REGION
from monitor.common import iso, utc_now
from test_pipeline import A1, A2, PLAN, FakeBatch, dispatch, finalizer, ingest, ingest_all, watchdog, write_scan


@pytest.fixture
def stack(aws, recorder):
    aws.plans.put_item(Item=PLAN)
    return aws, FakeBatch(), recorder


class Killed(BaseException):
    """A Lambda timeout: the process stops, so no ``except Exception`` or cleanup in the handler runs."""


class FlakyAlert:
    """The async Alert invoke fails once for one alert type (throttling), then records like the Recorder."""

    def __init__(self, recorder, alert_type):
        self.recorder, self.alert_type, self.failed = recorder, alert_type, False

    def __call__(self, payload):
        if not self.failed and payload.get('type') == self.alert_type:
            self.failed = True
            raise RuntimeError('lambda:InvokeFunction throttled')
        self.recorder(payload)


def context(request_id):
    return types.SimpleNamespace(aws_request_id=request_id)


def batch_event(run_id, status='SUCCEEDED'):
    return {'source': 'aws.batch', 'detail': {'jobName': 'scan-' + run_id, 'status': status,
                                              'arrayProperties': {'size': 2}}}


def scanned_run(store, batch, recorder):
    """A run whose two accounts are ingested; only the Batch end event is still to come."""
    run_id = dispatch(store, batch, recorder)
    write_scan(store, run_id, A1, ['Log::app'])
    write_scan(store, run_id, A2, [])
    ingest_all(store, run_id, [A1, A2], recorder)
    return run_id


def delivered_summaries(recorder):
    """Summary alerts as the Alert Lambda delivers them: its dedupe key is run_id|channel|type (design 6.3)."""
    return {call['run_id']: call for call in recorder.of_type('summary')}


def assert_finished_once(store, run_id, recorder, status='SUCCEEDED'):
    run = store.get_run(run_id)
    assert run['status'] == status and run['finalized'] is True
    assert store.get_lock('org') is None
    summaries = delivered_summaries(recorder)
    assert list(summaries) == [run_id] and summaries[run_id]['status'] == status
    assert store.latest_trend_point('org', 'ORG')['run_id'] == run_id


# ---- Finalizer: a failed or killed finalize is finished by the retry (F1) ----

FAILING_STEPS = {'scope': 'registry', 'trend': 'put_trend_point', 'summary': 'put_text', 'status': 'update_run',
                 'lock': 'release_lock'}


@pytest.mark.parametrize('step', ['scope', 'trend', 'summary', 'alert', 'status', 'lock'])
def test_finalize_that_fails_at_any_step_is_finished_by_the_lambda_retry(stack, monkeypatch, step):
    store, batch, recorder = stack
    run1 = scanned_run(store, batch, recorder)
    alert = recorder
    if step == 'alert':
        alert = FlakyAlert(recorder, 'summary')
    else:
        name = FAILING_STEPS[step]
        real = getattr(store, name)

        def failing(*args, **kwargs):
            if step == 'status' and 'status' not in args[1]:
                return real(*args, **kwargs)  # only the write of the final status fails
            raise RuntimeError('simulated DynamoDB / S3 error in ' + name)
        monkeypatch.setattr(store, name, failing)
    with pytest.raises(RuntimeError):
        finalizer.handler(batch_event(run1), None, store=store, batch=batch, alert=alert)
    if step != 'alert':
        monkeypatch.setattr(store, FAILING_STEPS[step], real)
    if step != 'lock':
        assert store.get_run(run1)['status'] == 'RUNNING'
    # Lambda retries the same Batch event (retry_attempts=2 on the Finalizer):
    finalizer.handler(batch_event(run1), None, store=store, batch=batch, alert=recorder)
    assert_finished_once(store, run1, recorder)
    # The alert is invoked again only when the first attempt got past it; the Alert Lambda dedupes that one.
    assert len(recorder.of_type('summary')) == (2 if step == 'status' else 1)


def test_killed_finalize_is_taken_back_by_its_own_retry_and_by_nobody_else(stack, monkeypatch):
    store, batch, recorder = stack
    run1 = scanned_run(store, batch, recorder)
    real = store.put_trend_point

    def killed(*args, **kwargs):
        raise Killed()
    monkeypatch.setattr(store, 'put_trend_point', killed)
    with pytest.raises(Killed):
        finalizer.handler(batch_event(run1), context('req-1'), store=store, batch=batch, alert=recorder)
    monkeypatch.setattr(store, 'put_trend_point', real)
    # A different invocation (an Ingest redelivery) while the killed one's lease still runs does nothing.
    other = finalizer.handler({'run_id': run1, 'source': 'ingest'}, context('req-2'), store=store, alert=recorder)
    assert other['status'] is None and not recorder.of_type('summary')
    assert store.get_run(run1)['status'] == 'RUNNING'
    # Lambda retries the timed-out invocation with the same request ID: it takes the run back at once.
    retry = finalizer.handler(batch_event(run1), context('req-1'), store=store, batch=batch, alert=recorder)
    assert retry['status'] == 'SUCCEEDED'
    assert_finished_once(store, run1, recorder)


def test_after_a_killed_finalize_any_invocation_finishes_once_the_lease_ran_out(stack, monkeypatch):
    store, batch, recorder = stack
    run1 = scanned_run(store, batch, recorder)
    real = store.put_trend_point

    def killed(*args, **kwargs):
        raise Killed()
    monkeypatch.setattr(store, 'put_trend_point', killed)
    with pytest.raises(Killed):
        finalizer.handler(batch_event(run1), context('req-1'), store=store, batch=batch, alert=recorder)
    monkeypatch.setattr(store, 'put_trend_point', real)
    later = utc_now() + timedelta(minutes=16)
    assert finalizer.finalize(store, run1, recorder, now=later) == 'SUCCEEDED'
    assert_finished_once(store, run1, recorder)


def test_second_finalizer_does_no_work_while_the_first_holds_the_run(stack, monkeypatch):
    store, batch, recorder = stack
    run1 = scanned_run(store, batch, recorder)
    real = store.put_trend_point
    nested = {}

    def second_arrives(*args, **kwargs):
        if 'status' not in nested:
            nested['status'] = finalizer.finalize(store, run1, recorder)
        return real(*args, **kwargs)
    monkeypatch.setattr(store, 'put_trend_point', second_arrives)
    finalizer.handler(batch_event(run1), None, store=store, batch=batch, alert=recorder)
    assert nested['status'] is None
    assert_finished_once(store, run1, recorder)


# ---- Ingest: a redelivered message re-drives the Finalizer (F1, falsifier A1) ----

def test_redelivered_message_finishes_a_run_whose_finalizer_invoke_failed(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    write_scan(store, run1, A1, ['Log::app'])
    write_scan(store, run1, A2, [])
    finalizer.handler(batch_event(run1), None, store=store, batch=batch, alert=recorder)  # Batch end comes first
    finalize = lambda payload: finalizer.finalize(store, payload['run_id'], recorder)  # noqa: E731
    ingest.process_account(store, run1, A1, finalize=finalize)

    def throttled(payload):
        raise RuntimeError('lambda:InvokeFunction throttled')
    with pytest.raises(RuntimeError):
        ingest.process_account(store, run1, A2, finalize=throttled)  # the account result is already committed
    assert ingest.process_account(store, run1, A2, finalize=finalize) == 'duplicate'  # SQS redelivers
    assert_finished_once(store, run1, recorder)


def test_redelivery_after_the_run_finished_does_not_invoke_the_finalizer(stack):
    store, batch, recorder = stack
    run1 = scanned_run(store, batch, recorder)
    finalizer.handler(batch_event(run1), None, store=store, batch=batch, alert=recorder)
    invoked = []
    assert ingest.process_account(store, run1, A1, finalize=invoked.append) == 'duplicate'
    assert invoked == []


# ---- Watchdog: timeouts take the same lease; complete runs are re-driven (F1 class) ----

def test_timeout_that_fails_part_way_is_completed_by_the_next_watchdog_pass(stack):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder, trigger='schedule')
    later = utc_now() + timedelta(days=2)
    with pytest.raises(RuntimeError):
        watchdog.handler({}, None, store=store, alert=FlakyAlert(recorder, 'timeout'), now=later)
    summary = watchdog.handler({}, None, store=store, alert=recorder, now=later + timedelta(minutes=15))
    assert summary['timed_out'] == [run1]
    assert store.get_run(run1)['status'] == 'TIMED_OUT' and store.get_lock('org') is None
    assert len(recorder.of_type('timeout')) == 1
    assert {item['status'] for item in store.account_results(run1).values()} == {'FAILED'}


def test_watchdog_redrives_a_complete_run_whose_finalizer_never_finished(stack, monkeypatch):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    write_scan(store, run1, A1, ['Log::app'])
    write_scan(store, run1, A2, [])
    finalizer.handler(batch_event(run1), None, store=store, batch=batch, alert=recorder)

    def lost(payload):
        return None  # the async invoke was accepted, then every Finalizer attempt failed
    ingest.process_account(store, run1, A1, finalize=lost)
    ingest.process_account(store, run1, A2, finalize=lost)
    invoked = []

    def redrive(payload):
        invoked.append(payload)
        finalizer.finalize(store, payload['run_id'], recorder)
    monkeypatch.setattr(watchdog, 'invoke_finalizer', redrive, raising=False)
    watchdog.handler({}, None, store=store, alert=recorder)
    assert invoked == [{'run_id': run1, 'source': 'watchdog'}]
    assert_finished_once(store, run1, recorder)


def test_watchdog_leaves_incomplete_runs_and_live_leases_alone(stack, monkeypatch):
    store, batch, recorder = stack
    run1 = dispatch(store, batch, recorder)
    write_scan(store, run1, A1, ['Log::app'])
    write_scan(store, run1, A2, [])
    finalizer.handler(batch_event(run1), None, store=store, batch=batch, alert=recorder)
    ingest.process_account(store, run1, A1, finalize=lambda payload: None)
    invoked = []
    monkeypatch.setattr(watchdog, 'invoke_finalizer', invoked.append, raising=False)
    watchdog.handler({}, None, store=store, alert=recorder)
    assert invoked == []  # A2 is not ingested yet

    real = store.put_trend_point

    def killed(*args, **kwargs):
        raise Killed()
    monkeypatch.setattr(store, 'put_trend_point', killed)
    with pytest.raises(Killed):
        ingest.process_account(store, run1, A2, finalize=lambda p: finalizer.finalize(store, p['run_id'], recorder))
    monkeypatch.setattr(store, 'put_trend_point', real)
    watchdog.handler({}, None, store=store, alert=recorder)
    assert invoked == []  # a finalizer holds the lease
    watchdog.handler({}, None, store=store, alert=recorder, now=utc_now() + timedelta(minutes=16))
    assert invoked == [{'run_id': run1, 'source': 'watchdog'}]  # its lease ran out


# ---- Watchdog: alert first, then record that it was sent (F3 class: dedupe marker before the send) ----

PLAN_ORG = {'plan_id': 'org'}


def test_missed_run_alert_is_sent_by_the_next_pass_when_the_invoke_failed(stack):
    store, _, recorder = stack
    expected = utc_now()
    runs = [{'trigger': 'schedule', 'next_expected_at': iso(expected)}]
    now = expected + timedelta(hours=2)
    with pytest.raises(RuntimeError):
        watchdog.check_missed(store, PLAN_ORG, runs, now, FlakyAlert(recorder, 'missed_run'))
    assert watchdog.check_missed(store, PLAN_ORG, runs, now, recorder) == 'missed'
    assert len(recorder.of_type('missed_run')) == 1
    assert watchdog.check_missed(store, PLAN_ORG, runs, now, recorder) == 'already_alerted'


def test_recovered_alert_is_sent_by_the_next_pass_when_the_invoke_failed(stack):
    store, _, recorder = stack
    now = utc_now()
    store.set_watch('org', 'missed', {'next_expected_at': iso(now - timedelta(days=1)), 'alerted_at': iso(now)})
    runs = [{'trigger': 'schedule', 'next_expected_at': iso(now + timedelta(hours=1))}]
    with pytest.raises(RuntimeError):
        watchdog.check_missed(store, PLAN_ORG, runs, now, FlakyAlert(recorder, 'recovered'))
    assert watchdog.check_missed(store, PLAN_ORG, runs, now, recorder) == 'recovered'
    assert len(recorder.of_type('recovered')) == 1


def test_expired_lock_alert_is_sent_by_the_next_pass_when_the_invoke_failed(stack):
    store, _, recorder = stack
    now = utc_now()
    run_id = '20261207T000000000000Z-abcdef12'
    store.put_run({'run_id': run_id, 'plan_id': 'org', 'status': 'SUCCEEDED', 'finalized': True,
                   'started_at': iso(now - timedelta(days=1))})
    store.acquire_lock('org', run_id, iso(now - timedelta(hours=1)))
    with pytest.raises(RuntimeError):
        watchdog.check_lock(store, 'org', now, FlakyAlert(recorder, 'stuck'))
    assert watchdog.check_lock(store, 'org', now, recorder) == 'released'
    assert len(recorder.of_type('stuck')) == 1 and store.get_lock('org') is None


def test_dlq_alerts_are_sent_by_the_next_pass_when_the_invoke_failed(stack):
    store, _, recorder = stack
    sqs = boto3.client('sqs', region_name=REGION)
    url = sqs.create_queue(QueueName='ingest-dlq')['QueueUrl']
    sqs.send_message(QueueUrl=url, MessageBody='{}')
    with pytest.raises(RuntimeError):
        watchdog.check_dlqs(store, sqs, {'ingest': url}, FlakyAlert(recorder, 'stuck'))
    assert watchdog.check_dlqs(store, sqs, {'ingest': url}, recorder) == {'ingest': 'alerted'}
    sqs.purge_queue(QueueUrl=url)
    with pytest.raises(RuntimeError):
        watchdog.check_dlqs(store, sqs, {'ingest': url}, FlakyAlert(recorder, 'recovered'))
    assert watchdog.check_dlqs(store, sqs, {'ingest': url}, recorder) == {'ingest': 'recovered'}
    assert len(recorder.of_type('stuck')) == 1 and len(recorder.of_type('recovered')) == 1


def test_exception_expiry_warning_is_sent_by_the_next_pass_when_the_invoke_failed(stack):
    store, _, recorder = stack
    now = utc_now()
    store.put_exception({'exception_id': 'exc-0123456789ab', 'account_id': A1, 'service': 'cloudwatch',
                         'check_id': 'SetRetentionDays', 'reason': 'accepted', 'status': 'active',
                         'expires_at': iso(now + timedelta(days=3))})
    with pytest.raises(RuntimeError):
        watchdog.check_exceptions(store, now, FlakyAlert(recorder, 'exception_expiring'))
    watchdog.check_exceptions(store, now, recorder)
    sent = recorder.of_type('exception_expiring')
    assert len(sent) == 1 and [item['exception_id'] for item in sent[0]['exceptions']] == ['exc-0123456789ab']
