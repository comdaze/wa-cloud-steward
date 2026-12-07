"""list_runs, get_run: read the Runs table."""

from common import (CURSOR_PLACEHOLDER, READ_ONLY, Cursor, Deps, Limit, PlanId, RunId, fit_rows, respond)

RUN_FIELDS = ('run_id', 'plan_id', 'status', 'trigger', 'started_at', 'completed_at', 'accounts_total',
              'accounts_ingested', 'accounts_failed', 'accounts_succeeded', 'accounts_failed_final',
              'scanner_git_ref', 'wa_catalog', 'trend_annotations', 'regions', 'services', 'totals', 'error',
              'retry_of')
ACCOUNT_FIELDS = ('status', 'error', 'scope', 'counts', 'stale', 'scanner_version', 'catalog_sha256',
                  'scan_started_at', 'scan_completed_at', 'attempts')


def _run_row(run):
    row = {name: run[name] for name in RUN_FIELDS if name in run}
    row['source'] = {'run_id': run['run_id']}
    return row


def register(mcp, deps: Deps):
    @mcp.tool(name='list_runs', annotations=READ_ONLY)
    def list_runs(plan_id: PlanId, cursor: Cursor = None, limit: Limit = 50):
        """Runs of a plan, newest first: status, account counts (total, ingested, failed), scanner git ref and
        WA catalog. Runs are kept for a year; their reports for about a month."""
        params = {'plan_id': plan_id, 'cursor': cursor, 'limit': limit}
        start = deps.position('list_runs', params, cursor)
        page = deps.store.runs(plan_id, start, limit)
        rows = [_run_row(item) for item in page['items']]
        kept = fit_rows(rows, lambda part: {'runs': part, 'next_cursor': CURSOR_PLACEHOLDER})
        key = page['cursor']
        if len(kept) < len(rows):
            last = kept[-1]
            key = {'pk': last['run_id'], 'sk': 'RUN', 'plan_id': plan_id, 'started_at': last['started_at']}
        data = {'plan_id': plan_id, 'runs': kept, 'next_cursor': deps.cursor('list_runs', params, key)}
        return respond(data, '{} runs'.format(len(kept)))

    @mcp.tool(name='get_run', annotations=READ_ONLY)
    def get_run(run_id: RunId, cursor: Cursor = None, limit: Limit = 50):
        """One run and the result of each of its accounts (status, counts, short error, scanner version).
        Accounts are paged for large runs."""
        params = {'run_id': run_id, 'cursor': cursor, 'limit': limit}
        run = deps.store.get_run(run_id)
        if run is None:
            return respond({'run_id': run_id, 'status': 'not_found'}, 'run not found')
        results = deps.store.account_results(run_id)
        rows = []
        for account_id in sorted(set(run.get('account_ids') or []) | set(results)):
            result = results.get(account_id)
            row = {'account_id': account_id}
            if result is None:
                row['status'] = 'PENDING'
            else:
                row.update({name: result[name] for name in ACCOUNT_FIELDS if name in result})
                row['error'] = (row.get('error') or '')[:300] or None
            rows.append(row)
        base = {'run': _run_row(run), 'accounts_in_run': len(rows)}
        data = deps.offset_page('get_run', params, rows, cursor, limit, 'accounts', base)
        return respond(data, '{} {}: {} of {} accounts'.format(run_id, run.get('status'), len(data['accounts']),
                                                                len(rows)))
