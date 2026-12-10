"""Finalize lease on a RUN item (design 5.8): a run is finished once, and a crashed finish is recovered.

Two handlers finish a run: the Finalizer (normal completion) and the Watchdog (timeout). Each takes this lease
before any work and sets ``finalized`` only in the write that stores the final status, after the work. A crash
therefore leaves ``finalized`` false, and the Lambda retry, an Ingest redelivery or the Watchdog finishes the run
again. Every step under the lease is a conditional or keyed write, or an alert the Alert Lambda deduplicates by
run_id (design 6.3), so a repeated attempt has no further visible effect.

RUN item attributes (absent until a finish starts):
  finalize_owner        holder of the lease: the Lambda request ID, which Lambda keeps when it retries an event
  finalize_lease_until  end of the lease; after it another invocation may take over from a holder that died
  finalizing_at         when the current holder took the lease (earlier versions wrote it with ``finalized``)
  finalized             true once the run is finished; written together with the final status
"""

from datetime import datetime, timedelta, timezone

from .common import iso, utc_now

# Not shorter than the Finalizer and Watchdog Lambda timeouts (stack.py), so a holder that is still running
# never loses the lease; tests/test_infra.py checks this.
LEASE = timedelta(minutes=15)
_ENDED = iso(datetime(1970, 1, 1, tzinfo=timezone.utc))


def acquire(store, run_id, owner, now=None):
    """Take the lease for ``owner``; return the RUN item, or False.

    False when the run is finished or not RUNNING, or another owner's lease has not ended. The same owner gets
    the lease back at once: Lambda retries a timed-out invocation with the same request ID."""
    now = now or utc_now()
    return store.update_run(
        run_id, {'finalize_owner': owner, 'finalize_lease_until': iso(now + LEASE), 'finalizing_at': iso(now)},
        condition='#st = :running AND #fin = :false AND '
                  '(attribute_not_exists(#until) OR #until <= :now OR #owner = :me)',
        condition_values={':running': 'RUNNING', ':false': False, ':now': iso(now), ':me': owner},
        condition_names={'#st': 'status', '#fin': 'finalized', '#until': 'finalize_lease_until',
                         '#owner': 'finalize_owner'})


def commit(store, run_id, owner, values):
    """Store the final ``values`` and ``finalized`` in one write; False when ``owner`` no longer holds the lease."""
    return store.update_run(run_id, dict(values, finalized=True), condition='#owner = :me AND #fin = :false',
                            condition_values={':me': owner, ':false': False},
                            condition_names={'#owner': 'finalize_owner', '#fin': 'finalized'})


def release(store, run_id, owner):
    """End ``owner``'s lease after a failure, so the retry does not wait for it to run out."""
    return store.update_run(run_id, {'finalize_lease_until': _ENDED}, condition='#owner = :me AND #fin = :false',
                            condition_values={':me': owner, ':false': False},
                            condition_names={'#owner': 'finalize_owner', '#fin': 'finalized'})


def held(run, now=None):
    """True while someone's lease on ``run`` (a RUN item) has not ended."""
    until = (run or {}).get('finalize_lease_until')
    return bool(until) and iso(now or utc_now()) < until
