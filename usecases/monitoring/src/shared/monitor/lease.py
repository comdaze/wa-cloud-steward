"""Finalize lease on a RUN item (design 5.8): a run is finished once, and a crashed finish is recovered.

Two handlers finish a run: the Finalizer (normal completion) and the Watchdog (timeout). Each takes this lease
before any work and sets ``finalized`` only in the write that stores the final status. A crash therefore leaves
the run RUNNING, and the Lambda retry, an Ingest redelivery or the Watchdog finishes it again. Every step under the
lease is a keyed or conditional write, so a repeated attempt has no further effect. The run's last alert (summary
or timeout) is recorded as owed in that same final write and sent after it (``final_alert``), so a failing Alert
invoke never holds the run or the plan lock, and the alert is sent by the retry or the Watchdog.

RUN item attributes (absent until a finish starts):
  finalize_owner        holder of the lease: the Lambda request ID, which Lambda keeps when it retries an event
  finalize_lease_until  end of the lease; after it another invocation may take over from a holder that died
  finalizing_at         when the current holder took the lease (the Finalizer before this change wrote it with
                        ``finalized`` when it claimed a run)
  finalized             true once the run is finished; written together with the final status
  final_alert           'pending' from the final write until the summary or timeout alert was handed to the
                        Alert Lambda, then 'sent'

Runs claimed by the Finalizer before this change and never finished are RUNNING with finalized=true and no lease
attributes. Once that claim is older than LEASE its Lambda is gone, and ``acquire`` takes the run over.
"""

from datetime import datetime, timedelta, timezone

from .common import iso, utc_now

# Not shorter than the Finalizer and Watchdog Lambda timeouts (stack.py), so a holder that is still running
# never loses the lease; tests/test_infra.py checks this.
LEASE = timedelta(minutes=15)
_ENDED = iso(datetime(1970, 1, 1, tzinfo=timezone.utc))


def acquire(store, run_id, owner, now=None):
    """Take the lease for ``owner``; return the RUN item, or False.

    False unless the run is RUNNING and either free (never leased, lease ended, or held by ``owner`` itself:
    Lambda retries a timed-out invocation with the same request ID) or claimed by the Finalizer before this change
    longer than LEASE ago. Taking an old claim sets ``finalized`` back to false until this owner's final write."""
    now = now or utc_now()
    return store.update_run(
        run_id, {'finalize_owner': owner, 'finalize_lease_until': iso(now + LEASE), 'finalizing_at': iso(now),
                 'finalized': False},
        condition='#st = :running AND ('
                  '(#fin = :false AND (attribute_not_exists(#until) OR #until <= :now OR #owner = :me)) OR '
                  '(#fin = :true AND (attribute_not_exists(#at) OR #at <= :stale)))',
        condition_values={':running': 'RUNNING', ':false': False, ':true': True, ':now': iso(now), ':me': owner,
                          ':stale': iso(now - LEASE)},
        condition_names={'#st': 'status', '#fin': 'finalized', '#until': 'finalize_lease_until',
                         '#owner': 'finalize_owner', '#at': 'finalizing_at'})


def commit(store, run_id, owner, values):
    """Store the final ``values`` with ``finalized`` and an owed final alert in one write.

    Returns the RUN item, or False when ``owner`` no longer holds the lease."""
    return store.update_run(run_id, dict(values, finalized=True, final_alert='pending'),
                            condition='#owner = :me AND #fin = :false',
                            condition_values={':me': owner, ':false': False},
                            condition_names={'#owner': 'finalize_owner', '#fin': 'finalized'})


def release(store, run_id, owner):
    """End ``owner``'s lease after a failure, so the retry does not wait for it to run out."""
    return store.update_run(run_id, {'finalize_lease_until': _ENDED}, condition='#owner = :me AND #fin = :false',
                            condition_values={':me': owner, ':false': False},
                            condition_names={'#owner': 'finalize_owner', '#fin': 'finalized'})


def held(run, now=None):
    """True while a finish of ``run`` (a RUNNING RUN item) may still be in progress."""
    now = now or utc_now()
    if run.get('finalized'):  # claimed by the Finalizer before this change
        at = run.get('finalizing_at')
        return bool(at) and iso(now - LEASE) < at
    until = run.get('finalize_lease_until')
    return bool(until) and iso(now) < until


def alert_sent(store, run_id):
    store.update_run(run_id, {'final_alert': 'sent'})
