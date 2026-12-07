"""get_posture, get_trend: read the Trend table."""

from datetime import timedelta
from typing import Optional

from common import (READ_ONLY, Cursor, Deps, IsoTime, Limit, PlanId, Scope, detail_available, parse_time,
                    respond)

POINT_FIELDS = ('plan_id', 'scope', 'run_id', 'started_at', 'status', 'partial', 'accounts', 'carried_forward',
                'annotations', 'scanner_git_ref', 'wa_catalog_sha256', 'account_set_hash')


def _point(point, now):
    row = {name: point[name] for name in POINT_FIELDS if name in point}
    counts = dict(point.get('counts') or {})
    row['counts'] = counts
    row['detail_available'] = detail_available(point.get('started_at'), now)
    row['source'] = {'run_id': point.get('run_id')}
    return row


def register(mcp, deps: Deps):
    @mcp.tool(name='get_posture', annotations=READ_ONLY)
    def get_posture(plan_id: PlanId, scope: Scope = 'ORG'):
        """Latest trend point of a plan and scope: open findings by severity, service and pillar, HRI and MRI,
        coverage gaps, whether the point is partial (an account failed and its last counts were carried
        forward) and the annotations (scanner, WA catalog or account set changed). Counts only."""
        point = deps.store.latest_trend_point(plan_id, scope)
        if point is None:
            return respond({'plan_id': plan_id, 'scope': scope, 'status': 'no_data'},
                           'no trend point for {} {}'.format(plan_id, scope))
        data = _point(point, deps.clock())
        return respond(data, '{} {}: {} open, partial={}'.format(
            plan_id, scope, (point.get('counts') or {}).get('open', 0), bool(point.get('partial'))))

    @mcp.tool(name='get_trend', annotations=READ_ONLY)
    def get_trend(plan_id: PlanId, scope: Scope = 'ORG', since: IsoTime = None, until: IsoTime = None,
                  cursor: Cursor = None, limit: Limit = 50):
        """Trend points of a plan and scope between ``since`` and ``until`` (default: the last 90 days),
        oldest first. Points older than a month stay available as counts; ``detail_available`` is false for
        them because the per-finding detail and the reports have expired."""
        params = {'plan_id': plan_id, 'scope': scope, 'since': since, 'until': until, 'cursor': cursor,
                  'limit': limit}
        now = deps.clock()
        low = parse_time(since, (now - timedelta(days=90)).strftime('%Y-%m-%dT%H:%M:%S.%fZ'))
        high = parse_time(until)
        points = [_point(point, now) for point in deps.store.trend_points(plan_id, scope, low, high)]
        data = deps.offset_page('get_trend', params, points, cursor, limit, 'points',
                                {'plan_id': plan_id, 'scope': scope, 'total': len(points)})
        return respond(data, '{} of {} points'.format(len(data['points']), len(points)))
