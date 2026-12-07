import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { api, loginUrl, safeNext, setCsrfToken, setRedirect, signOut } from '../../portal/api';
import { SafeMarkdown } from '../../portal/pages/reports';
import { Plans, planFromForm, validatePlanForm } from '../../portal/pages/config';
import { Findings } from '../../portal/pages/views';
import { navItems } from '../../portal/PortalApp';
import { makeT, CATALOGS } from '../../i18n';
import { ME, ROUTES, mockFetch, renderPage, tick } from './helpers';

const t = makeT(CATALOGS.en);

describe('api client', () => {
  it('sends the CSRF token on changes only, as JSON', async () => {
    const calls = [];
    mockFetch({ '/api/v1/x': { ok: true } }, calls);
    setCsrfToken('tok');
    await api.get('/x');
    await api.post('/x', { a: 1 });
    expect(calls[0].options.headers['X-CSRF-Token']).toBeUndefined();
    expect(calls[1].options.headers['X-CSRF-Token']).toBe('tok');
    expect(calls[1].options.headers['Content-Type']).toBe('application/json');
    expect(calls[1].options.body).toBe('{"a":1}');
  });

  it('redirects to the SAML login on 401 and keeps the target relative', async () => {
    const redirect = vi.fn();
    mockFetch({ '/api/v1/me': new Response('{}', { status: 401 }) });
    setRedirect(redirect);
    await expect(api.get('/me')).rejects.toMatchObject({ status: 401 });
    expect(redirect).toHaveBeenCalledTimes(1);
    expect(redirect.mock.calls[0][0].startsWith('/saml/login?next=')).toBe(true);
  });

  it.each(['//evil.example', 'https://evil.example', '/\\evil.example', '/a\nb', 'javascript:alert(1)', '/saml/acs'])(
    'never lets %j become a login target', (value) => {
      expect(safeNext(value)).toBe('/');
      expect(loginUrl(value)).toBe('/saml/login?next=%2F');
    });

  it('keeps ordinary paths', () => {
    expect(safeNext('/findings?status=open')).toBe('/findings?status=open');
  });

  it('turns API errors into ApiError with the code', async () => {
    mockFetch({ '/api/v1/x': new Response(JSON.stringify({ error: 'revision_conflict', message: 'm' }), { status: 409 }) });
    await expect(api.put('/x', {})).rejects.toMatchObject({ status: 409, code: 'revision_conflict' });
  });

  it('logs out with POST, CSRF and JSON', async () => {
    const calls = [];
    mockFetch({ '/saml/logout': { ok: true } }, calls);
    setCsrfToken('tok');
    await signOut();
    expect(calls[0].url).toBe('/saml/logout');
    expect(calls[0].options.method).toBe('POST');
    expect(calls[0].options.headers['X-CSRF-Token']).toBe('tok');
  });
});

describe('markdown', () => {
  it('drops scripts, handlers, images and unsafe links', () => {
    const source = [
      '# Title', '<script>window.pwned = 1</script>', '<img src=x onerror="window.pwned=1">',
      '![pic](https://evil.example/x.png)', '[bad](javascript:alert(1))', '[ok](https://example.com/x)', '[rel](./local.md)',
      '<iframe src="https://evil.example"></iframe>',
    ].join('\n\n');
    const { container } = render(<SafeMarkdown>{source}</SafeMarkdown>);
    expect(container.querySelector('script, img, iframe')).toBeNull();
    expect(container.innerHTML).not.toMatch(/onerror|javascript:/i);
    expect(window.pwned).toBeUndefined();
    const links = [...container.querySelectorAll('a')];
    expect(links.map((a) => a.getAttribute('href'))).toEqual(['https://example.com/x', './local.md']);
    links.forEach((a) => expect(a.getAttribute('rel')).toBe('noopener noreferrer'));
    expect(container.textContent).toContain('bad');
  });
});

describe('permissions hide controls', () => {
  it('shows navigation by permission', () => {
    const labels = (permissions) => navItems(t, ME(permissions)).filter((i) => i.type === 'link').map((i) => i.text);
    const viewer = labels(['view', 'export']);
    expect(viewer).not.toContain('Audit');
    expect(viewer).not.toContain('Settings');
    expect(labels(['view', 'audit_view'])).toContain('Audit');
    expect(labels(['view', 'settings_write'])).toContain('Settings');
    expect(labels(['view'])).not.toContain('Agent');
    const agent = navItems(t, { ...ME(['view']), agent_enabled: true });
    expect(agent.map((i) => i.text)).toContain('Agent');
  });

  it('hides plan editing for a viewer and shows it for an operator', async () => {
    mockFetch();
    const view = renderPage(<Plans />, { permissions: ['view'] });
    await act(tick);
    expect(screen.queryByText('Create plan')).toBeNull();
    expect(screen.queryByText('Run now')).toBeNull();
    view.unmount();
    renderPage(<Plans />, { permissions: ['view', 'plans_write', 'runs_trigger'] });
    await act(tick);
    expect(screen.getByText('Create plan')).toBeTruthy();
    expect(screen.getByText('Run now')).toBeTruthy();
  });
});

describe('plan form', () => {
  const base = { plan_id: 'org', enabled: true, target_type: 'organization', accounts: '', regions: 'cn-north-1',
    services: '', frameworks: '', expression: 'rate(7 days)', timezone: '', emails: 'a@example.com, b@example.com', webhooks: '' };

  it('validates field by field', () => {
    expect(validatePlanForm(base, t)).toEqual({});
    expect(validatePlanForm({ ...base, plan_id: 'bad id!' }, t)).toHaveProperty('plan_id');
    expect(validatePlanForm({ ...base, regions: ' , ' }, t)).toHaveProperty('regions');
    expect(validatePlanForm({ ...base, expression: ' ' }, t)).toHaveProperty('expression');
    expect(validatePlanForm({ ...base, target_type: 'accounts', accounts: '123' }, t)).toHaveProperty('accounts');
    expect(validatePlanForm({ ...base, target_type: 'accounts', accounts: '' }, t)).toHaveProperty('accounts');
  });

  it('builds the plan the backend validates', () => {
    expect(planFromForm({ ...base, target_type: 'accounts', accounts: '111111111111, 222222222222', revision: 3 })).toEqual({
      plan_id: 'org', enabled: true, revision: 3, target: { type: 'accounts', accounts: ['111111111111', '222222222222'] },
      regions: ['cn-north-1'], services: 'DEFAULT', frameworks: 'DEFAULT',
      schedule: { expression: 'rate(7 days)', timezone: 'Asia/Shanghai' },
      notifications: { emails: ['a@example.com', 'b@example.com'], webhooks: [] } });
  });

  it('shows server field errors next to the field', async () => {
    const fetchMock = mockFetch(ROUTES);
    fetchMock.mockImplementation(async (url, options = {}) => (options.method === 'POST'
      ? new Response(JSON.stringify({ error: 'invalid_plan', message: 'm', fields: { regions: 'regions has an invalid value' } }), { status: 400 })
      : new Response(JSON.stringify(ROUTES[String(url).split('?')[0]] || {}), { status: 200 })));
    renderPage(<Plans />, { permissions: ['view', 'plans_write'] });
    await act(tick);
    fireEvent.click(screen.getByText('Create plan'));
    fireEvent.change(screen.getAllByRole('textbox')[0], { target: { value: 'p1' } });
    fireEvent.change(screen.getByLabelText('Regions (comma separated)'), { target: { value: 'nowhere' } });
    fireEvent.click(screen.getByText('Save'));
    await waitFor(() => expect(document.body.textContent).toContain('regions has an invalid value'));
  });
});

describe('findings table', () => {
  it('filters server-side and pages with cursors', async () => {
    const calls = [];
    const page = (n, next) => new Response(JSON.stringify({ next_cursor: next, items: [{
      finding_id: String(n).repeat(64).slice(0, 64), account_id: '111111111111', region: 'cn-north-1', service: 's3',
      check_id: 'Check' + n, resource: 'r' + n, severity: 'H', status: 'open' }] }), { status: 200 });
    const fetchMock = mockFetch(ROUTES, calls);
    fetchMock.mockImplementation(async (url) => {
      calls.push(String(url));
      if (String(url).includes('cursor=c2')) return page(2, null);
      return page(1, 'c2');
    });
    renderPage(<Findings />, { permissions: ['view', 'export'] });
    const apply = screen.getByText('Apply').closest('button');
    expect(apply.disabled).toBe(true);
    fireEvent.change(document.querySelector('input[placeholder="123456789012"]'), { target: { value: '111111111111' } });
    await waitFor(() => expect(apply.disabled).toBe(false));
    fireEvent.click(apply);
    await waitFor(() => expect(screen.getByText('Check1')).toBeTruthy());
    expect(calls.some((c) => c.includes('account_id=111111111111') && c.includes('status=open'))).toBe(true);
    expect(screen.getByText('Export CSV')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Next page'));
    await waitFor(() => expect(screen.getByText('Check2')).toBeTruthy());
    expect(calls.some((c) => c.includes('cursor=c2'))).toBe(true);
  });
});

describe('report iframe', () => {
  it('is sandboxed without allow-same-origin and loads the single-file HTML endpoint', async () => {
    const { ReportPage } = await import('../../portal/pages/reports');
    const { Route, Routes } = await import('react-router-dom');
    mockFetch();
    const { container } = renderPage(
      <Routes><Route path="/reports/:runId/:accountId" element={<ReportPage />} /></Routes>,
      { route: '/reports/20261207T000000000000Z-abcdef12/111111111111' });
    await act(tick);
    const frame = container.querySelector('iframe');
    expect(frame).not.toBeNull();
    expect(frame.getAttribute('sandbox')).toBe('allow-scripts');
    expect(frame.getAttribute('src')).toBe('/api/v1/reports/20261207T000000000000Z-abcdef12/111111111111/html');
  });
});
