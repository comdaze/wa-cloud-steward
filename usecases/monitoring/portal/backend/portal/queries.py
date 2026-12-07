"""The only place the portal calls the shared read API (phase 2 design 3.2, 4.3).

The portal and the MCP tools must return the same numbers, so reads go through the same
``monitor.store.Store`` methods. The phase 2 methods the real Store has to provide:

  findings_by_account(account_id, filters, cursor, limit) -> {'items': [...], 'cursor': key | None}
  findings_by_check(service, check_id, filters, cursor, limit) -> {'items': [...], 'cursor': key | None}
  observations(finding_id) -> {'state': STATE item | None, 'observations': [...]} (31 days, newest first)
  trend_points(plan_id, scope, since, until) -> list of trend points (oldest first)
  runs(plan_id, cursor) -> {'items': [...], 'cursor': key | None}

``cursor`` is the opaque position the Store handed out (the portal signs it); None starts at the top.
Methods that already exist in phase 1 (get_run, account_results, registry, list_plans, list_exceptions)
are used as they are.
"""

DEFAULT_LIMIT = 50
MAX_LIMIT = 200


def clamp(limit):
    try:
        return max(1, min(int(limit), MAX_LIMIT))
    except (TypeError, ValueError):
        return DEFAULT_LIMIT


def _page(result):
    """Accept the Store's {'items', 'cursor'} dict, an (items, next) pair or a bare list."""
    if isinstance(result, dict):
        return list(result['items']), result.get('cursor')
    if isinstance(result, tuple) and len(result) == 2:
        return list(result[0]), result[1]
    return list(result), None


def findings(store, account_id=None, service=None, check_id=None, filters=None, cursor=None, limit=DEFAULT_LIMIT):
    filters = {k: v for k, v in (filters or {}).items() if v}
    limit = clamp(limit)
    if account_id:
        return _page(store.findings_by_account(account_id, filters, cursor, limit))
    return _page(store.findings_by_check(service, check_id, filters, cursor, limit))


def finding_history(store, finding_id):
    history = store.observations(finding_id)
    if not history['state']:
        return None, []
    return history['state'], list(history['observations'])


def trend(store, plan_id, scope, since=None, until=None):
    return list(store.trend_points(plan_id, scope, since, until))


def posture(store, plan_id, scope):
    points = trend(store, plan_id, scope)
    return points[-1] if points else None


def runs(store, plan_id, cursor=None):
    return _page(store.runs(plan_id, cursor))


def run_detail(store, run_id):
    run = store.get_run(run_id)
    if run is None:
        return None, []
    accounts = [dict(result, account_id=account_id) for account_id, result in sorted(store.account_results(run_id).items())]
    return run, accounts


def accounts(store):
    return [dict(entry, account_id=account_id) for account_id, entry in sorted(store.registry().items())]
