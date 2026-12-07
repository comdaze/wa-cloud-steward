import React from 'react';
import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';
import { I18nProvider } from '../../i18n/I18nProvider';
import { MeContext } from '../../portal/common';
import { setCsrfToken, setRedirect } from '../../portal/api';

export const ALL_PERMISSIONS = ['view', 'export', 'scan_log', 'plans_write', 'runs_trigger', 'exceptions_submit',
  'exceptions_decide', 'audit_view', 'settings_write'];

export const ME = (permissions = ALL_PERMISSIONS) => ({
  user_id: 'u-1', display_name: 'Alice', roles: ['viewer'], permissions, csrf_token: 'csrf-1', agent_enabled: false });

const FINDING = { finding_id: 'f'.repeat(64), account_id: '111111111111', region: 'cn-north-1', service: 's3',
  check_id: 'BucketVersioning', resource: 'bucket-a', severity: 'H', status: 'open',
  first_seen_at: '2026-12-01T00:00:00Z', last_seen_at: '2026-12-07T00:00:00Z', bp_ids: ['SEC-1'] };
const RUN = { run_id: '20261207T000000000000Z-abcdef12', plan_id: 'org', status: 'SUCCEEDED', started_at: '2026-12-07T00:00:00Z',
  accounts_total: 3, accounts_failed: 1 };
const PLAN = { plan_id: 'org', revision: 2, enabled: true, target: { type: 'organization' }, regions: ['cn-north-1'],
  services: 'DEFAULT', frameworks: 'DEFAULT', schedule: { expression: 'rate(14 days)', timezone: 'Asia/Shanghai' },
  notifications: { emails: ['ops@example.com'], webhooks: [] } };

// Route table of canned API answers (portal/CONTRACT.md shapes).
export const ROUTES = {
  '/api/v1/plans': { items: [PLAN], next_cursor: null },
  '/api/v1/plans/org/sync': { schedule_state: 'ENABLED', last_error: null },
  '/api/v1/posture': { point: { totals: { open: 12, new: 2, resolved: 1, suppressed: 0, by_pillar: { security: 7 } }, partial: true } },
  '/api/v1/trend': { items: [{ started_at: '2026-12-01T00:00:00Z', totals: { open: 10 }, annotations: [] },
    { started_at: '2026-12-07T00:00:00Z', totals: { open: 12 }, partial: true, annotations: ['scanner'] }], next_cursor: null },
  '/api/v1/runs': { items: [RUN], next_cursor: null },
  ['/api/v1/runs/' + RUN.run_id]: { run: RUN, accounts: [{ account_id: '111111111111', status: 'FAILED', counts: {}, error: 'boom' }] },
  '/api/v1/accounts': { items: [{ account_id: '111111111111', ancestors: ['ou-1'], left_org: false }], next_cursor: null },
  '/api/v1/accounts/111111111111': { account: { account_id: '111111111111' }, exceptions: [], recent_runs: [] },
  '/api/v1/findings': { items: [FINDING], next_cursor: null },
  ['/api/v1/findings/' + FINDING.finding_id]: { finding: FINDING, observations: [{ run_id: 'r1', outcome: 'open', run_started_at: '2026-12-07T00:00:00Z' }] },
  '/api/v1/exceptions': { items: [{ exception_id: 'exc-000000000001', account_id: '111111111111', service: 's3',
    check_id: 'BucketVersioning', status: 'pending', reason: 'because', expires_at: '2027-01-01T00:00:00Z',
    requested_by_idc_user: 'u-other' }], next_cursor: null },
  '/api/v1/settings/roles': { viewer: ['g-v'], operator: [], approver: [], admin: ['g-a'], names: { 'g-a': 'Admins' }, overridden: false },
  '/api/v1/settings/channels': { items: [{ name: 'wecom-ops', configured: true }] },
  '/api/v1/audit': { items: [{ event_id: 'e1', time: '2026-12-07T00:00:00Z', event: 'login', phase: 'result', actor: 'u-1', result: 'ok' }],
    incomplete: true, session_users_conflict: false, next_cursor: null },
};

export function mockFetch(routes = ROUTES, calls = []) {
  const fetchMock = vi.fn(async (url, options = {}) => {
    const path = String(url).split('?')[0];
    calls.push({ url: String(url), options });
    const body = routes[path];
    if (body === undefined) return new Response(JSON.stringify({ error: 'not_found', message: 'nf' }), { status: 404 });
    if (body instanceof Response) return body;
    return new Response(JSON.stringify(body), { status: 200 });
  });
  globalThis.fetch = fetchMock;
  setCsrfToken('csrf-1');
  setRedirect(() => {});
  return fetchMock;
}

export function renderPage(element, { route = '/', permissions, locale = 'en', catalogs, me } = {}) {
  return render(
    <I18nProvider initialLocale={locale} catalogs={catalogs}>
      <MeContext.Provider value={me || ME(permissions)}>
        <MemoryRouter initialEntries={[route]}>{element}</MemoryRouter>
      </MeContext.Provider>
    </I18nProvider>,
  );
}

export const tick = () => new Promise((resolve) => setTimeout(resolve, 20));
