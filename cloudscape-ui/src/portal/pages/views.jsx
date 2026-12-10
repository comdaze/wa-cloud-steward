// Read-only views (design 6.1): overview, accounts, findings, pillars, runs.
import React, { useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select from '@cloudscape-design/components/select';
import SegmentedControl from '@cloudscape-design/components/segmented-control';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Alert from '@cloudscape-design/components/alert';
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useI18n } from '../../i18n/I18nProvider';
import { api } from '../api';
import { ErrorAlert, Num, PageHeader, ServerTable, Time, useCan, useLoad } from '../common';

export const SEVERITIES = ['H', 'M', 'L', 'I'];
export const FINDING_STATUSES = ['open', 'resolved', 'suppressed', 'out_of_scope'];

export function SeverityBadge({ value }) {
  const { t } = useI18n();
  const type = { H: 'error', M: 'warning', L: 'info', I: 'info' }[value] || 'pending';
  return <StatusIndicator type={type}>{t('portal.severity.' + (value || 'unknown'))}</StatusIndicator>;
}

function usePlans() {
  return useLoad(() => api.get('/plans'), []);
}

export function useRunColumns() {
  const { t } = useI18n();
  return [
    { id: 'run', header: t('portal.col.run'), cell: (r) => <Link to={'/runs/' + r.run_id}>{r.run_id}</Link> },
    { id: 'plan', header: t('portal.col.plan'), cell: (r) => r.plan_id },
    { id: 'status', header: t('portal.col.status'), cell: (r) => (
      <StatusIndicator type={r.status === 'SUCCEEDED' ? 'success' : r.status === 'RUNNING' ? 'in-progress' : 'warning'}>
        {r.status}</StatusIndicator>) },
    { id: 'started', header: t('portal.col.started'), cell: (r) => <Time value={r.started_at} /> },
    { id: 'accounts', header: t('portal.col.accounts'), cell: (r) => <Num value={r.accounts_total} /> },
    { id: 'failed', header: t('portal.col.failed'), cell: (r) => <Num value={r.accounts_failed || 0} /> },
  ];
}

const TOTAL_KEYS = ['open', 'new', 'resolved', 'suppressed'];

// Trend points store their numbers under `counts` (monitor/trend.py build_points).
export const pointCounts = (p) => p?.counts || p?.totals || {};

// Service Screener check categories (trend counts.by_category) -> Well-Architected pillars.
const CATEGORY_PILLAR = { S: 'security', R: 'reliability', C: 'cost', P: 'performance', O: 'operations' };

export function pillarCounts(p) {
  const out = {};
  Object.entries(pointCounts(p).by_category || {}).forEach(([category, n]) => {
    const pillar = CATEGORY_PILLAR[category];
    if (pillar) out[pillar] = (out[pillar] || 0) + Number(n || 0);
  });
  return out;
}

export function Overview() {
  const { t } = useI18n();
  const plans = usePlans();
  const [planId, setPlanId] = useState('');
  const [level, setLevel] = useState('ORG');
  const [target, setTarget] = useState('');
  const options = (plans.data?.items || []).map((p) => ({ value: p.plan_id, label: p.plan_id }));
  const active = planId || options[0]?.value || '';
  const scope = level === 'ORG' ? 'ORG' : target ? (level === 'OU' ? 'OU#' : 'ACCT#') + target : '';
  const posture = useLoad(() => (active && scope ? api.get('/posture', { plan_id: active, scope }) : Promise.resolve(null)),
    [active, scope]);
  const trend = useLoad(() => (active && scope ? api.get('/trend', { plan_id: active, scope }) : Promise.resolve(null)),
    [active, scope]);
  const point = posture.data?.point;
  const points = (trend.data?.items || []).map((p) => ({
    day: (p.started_at || '').slice(0, 10), open: pointCounts(p).open ?? 0, partial: Boolean(p.partial),
    annotations: p.annotations || [],
  }));
  const runs = useColumnsRuns(active);
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.nav.overview')} description={t('portal.overview.description')} />
      <ErrorAlert error={plans.error || posture.error || trend.error} />
      <Container header={<Header variant="h2">{t('portal.overview.scope')}</Header>}>
        <SpaceBetween size="m" direction="horizontal">
          <Select selectedOption={options.find((o) => o.value === active) || null} options={options}
            onChange={({ detail }) => setPlanId(detail.selectedOption.value)}
            placeholder={t('portal.overview.choosePlan')} ariaLabel={t('portal.col.plan')} />
          <SegmentedControl selectedId={level} onChange={({ detail }) => setLevel(detail.selectedId)}
            label={t('portal.overview.level')} options={[
              { id: 'ORG', text: t('portal.scope.org') }, { id: 'OU', text: t('portal.scope.ou') },
              { id: 'ACCT', text: t('portal.scope.acct') }]} />
          {level !== 'ORG' && <Input value={target} onChange={({ detail }) => setTarget(detail.value)}
            placeholder={level === 'OU' ? 'ou-xxxx-xxxxxxxx' : '123456789012'} ariaLabel={t('portal.overview.target')} />}
        </SpaceBetween>
      </Container>
      {point?.partial && <Alert type="warning">{t('portal.overview.partial')}</Alert>}
      <Container header={<Header variant="h2">{t('portal.overview.totals')}</Header>}>
        <ColumnLayout columns={4} variant="text-grid">
          {TOTAL_KEYS.map((key) => (
            <div key={key}><Box variant="awsui-key-label">{t('portal.totals.' + key)}</Box>
              <Box variant="awsui-value-large"><Num value={pointCounts(point)[key] ?? 0} /></Box></div>))}
        </ColumnLayout>
      </Container>
      <Container header={<Header variant="h2" description={t('portal.overview.retention')}>{t('portal.overview.trend')}</Header>}>
        <div style={{ height: 260 }}>
          <ResponsiveContainer>
            <LineChart data={points}><CartesianGrid strokeDasharray="3 3" /><XAxis dataKey="day" /><YAxis allowDecimals={false} />
              <Tooltip /><Legend />
              <Line type="monotone" dataKey="open" name={t('portal.totals.open')} stroke="#0972d3" dot={(props) => (
                <circle key={props.index} cx={props.cx} cy={props.cy} r={props.payload.annotations.length ? 6 : 3}
                  fill={props.payload.partial ? '#fff' : '#0972d3'} stroke="#0972d3" />)} />
            </LineChart>
          </ResponsiveContainer>
        </div>
        {points.some((p) => p.partial) && <Box color="text-status-inactive">{t('portal.overview.partialLegend')}</Box>}
      </Container>
      {runs}
    </SpaceBetween>
  );
}

function useColumnsRuns(planId) {
  const { t } = useI18n();
  const columns = useRunColumns();
  if (!planId) return null;
  return <ServerTable columns={columns} trackBy="run_id" deps={[planId]} header={<Header variant="h2">{t('portal.nav.runs')}</Header>}
    load={(cursor) => api.get('/runs', { plan_id: planId, cursor, limit: 5 })} />;
}

export function Runs() {
  const { t } = useI18n();
  const plans = usePlans();
  const [planId, setPlanId] = useState('');
  const options = (plans.data?.items || []).map((p) => ({ value: p.plan_id, label: p.plan_id }));
  const active = planId || options[0]?.value || '';
  const columns = useRunColumns();
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.nav.runs')} />
      <Select selectedOption={options.find((o) => o.value === active) || null} options={options}
        onChange={({ detail }) => setPlanId(detail.selectedOption.value)} placeholder={t('portal.overview.choosePlan')}
        ariaLabel={t('portal.col.plan')} />
      {active && <ServerTable columns={columns} trackBy="run_id" deps={[active]}
        load={(cursor) => api.get('/runs', { plan_id: active, cursor })} />}
    </SpaceBetween>
  );
}

export function RunDetail() {
  const { t } = useI18n();
  const { runId } = useParams();
  const operator = useCan('runs_trigger');
  const { data, error, reload } = useLoad(() => api.get('/runs/' + runId), [runId]);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState(null);
  const retry = async () => {
    setBusy(true);
    try { await api.post('/runs/' + runId + '/retry'); await reload(); } catch (e) { setActionError(e); }
    setBusy(false);
  };
  const columns = [
    { id: 'account', header: t('portal.col.account'), cell: (a) => <Link to={'/accounts/' + a.account_id}>{a.account_id}</Link> },
    { id: 'status', header: t('portal.col.status'), cell: (a) => a.status },
    { id: 'open', header: t('portal.totals.open'), cell: (a) => <Num value={a.counts?.open} /> },
    { id: 'error', header: t('portal.col.error'), cell: (a) => a.error || '' },
    { id: 'reports', header: t('portal.col.reports'), cell: (a) => <Link to={'/reports/' + runId + '/' + a.account_id}>{t('portal.reports.open')}</Link> },
  ];
  const markers = (data?.accounts || []).filter((a) => a.status !== 'SUCCEEDED').map((a) => a.account_id);
  return (
    <SpaceBetween size="l">
      <PageHeader title={runId} actions={operator && <Button onClick={retry} loading={busy}>{t('portal.runs.retry')}</Button>} />
      <ErrorAlert error={error || actionError} />
      {markers.length > 0 && <Alert type="warning">{t('portal.runs.markerStacks', { accounts: markers.join(', ') })}</Alert>}
      <Table columnDefinitions={columns} items={data?.accounts || []} trackBy="account_id" loading={!data && !error}
        loadingText={t('portal.loading')} header={<Header variant="h2">{t('portal.runs.accounts')}</Header>}
        empty={<Box textAlign="center">{t('portal.empty')}</Box>} />
    </SpaceBetween>
  );
}

export function Accounts() {
  const { t } = useI18n();
  const { data, error, loading } = useLoad(() => api.get('/accounts'), []);
  const columns = [
    { id: 'id', header: t('portal.col.account'), cell: (a) => <Link to={'/accounts/' + a.account_id}>{a.account_id}</Link> },
    { id: 'ou', header: t('portal.col.ou'), cell: (a) => (a.ancestors || []).join(' / ') },
    { id: 'left', header: t('portal.col.status'), cell: (a) => (a.left_org ? t('portal.accounts.left') : t('portal.accounts.active')) },
  ];
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.nav.accounts')} />
      <ErrorAlert error={error} />
      <Table columnDefinitions={columns} items={data?.items || []} loading={loading} loadingText={t('portal.loading')}
        trackBy="account_id" empty={<Box textAlign="center">{t('portal.empty')}</Box>} />
    </SpaceBetween>
  );
}

export function AccountDetail() {
  const { t } = useI18n();
  const { accountId } = useParams();
  const { data, error } = useLoad(() => api.get('/accounts/' + accountId), [accountId]);
  const columns = useFindingColumns();
  const exceptions = [
    { id: 'id', header: t('portal.col.exception'), cell: (e) => e.exception_id },
    { id: 'check', header: t('portal.col.check'), cell: (e) => e.service + '/' + e.check_id },
    { id: 'status', header: t('portal.col.status'), cell: (e) => e.status },
    { id: 'expires', header: t('portal.col.expires'), cell: (e) => <Time value={e.expires_at} /> },
  ];
  return (
    <SpaceBetween size="l">
      <PageHeader title={accountId} />
      <ErrorAlert error={error} />
      <ServerTable columns={columns} trackBy="finding_id" deps={[accountId]} header={<Header variant="h2">{t('portal.nav.findings')}</Header>}
        load={(cursor) => api.get('/findings', { account_id: accountId, status: 'open', cursor })} />
      <Table columnDefinitions={exceptions} items={data?.exceptions || []} header={<Header variant="h2">{t('portal.nav.exceptions')}</Header>}
        empty={<Box textAlign="center">{t('portal.empty')}</Box>} trackBy="exception_id" />
      <Table columnDefinitions={useRunColumns()} items={(data?.recent_runs || [])} header={<Header variant="h2">{t('portal.nav.runs')}</Header>}
        empty={<Box textAlign="center">{t('portal.empty')}</Box>} />
    </SpaceBetween>
  );
}

export function useFindingColumns() {
  const { t } = useI18n();
  return [
    { id: 'account', header: t('portal.col.account'), cell: (f) => f.account_id },
    { id: 'region', header: t('portal.col.region'), cell: (f) => f.region },
    { id: 'service', header: t('portal.col.service'), cell: (f) => f.service },
    { id: 'check', header: t('portal.col.check'), cell: (f) => <Link to={'/findings/' + f.finding_id}>{f.check_id}</Link> },
    { id: 'resource', header: t('portal.col.resource'), cell: (f) => f.resource },
    { id: 'severity', header: t('portal.col.severity'), cell: (f) => <SeverityBadge value={f.severity} /> },
    { id: 'status', header: t('portal.col.status'), cell: (f) => t('portal.status.' + f.status) },
    { id: 'first', header: t('portal.col.firstSeen'), cell: (f) => <Time value={f.first_seen_at} /> },
    { id: 'last', header: t('portal.col.lastSeen'), cell: (f) => <Time value={f.last_seen_at} /> },
  ];
}

export function Findings() {
  const { t } = useI18n();
  const canExport = useCan('export');
  const columns = useFindingColumns();
  const [mode, setMode] = useState('account');
  const [form, setForm] = useState({ account_id: '', service: '', check_id: '', status: 'open', severity: '', region: '' });
  const [applied, setApplied] = useState(null);
  const [exportState, setExportState] = useState({ error: null, link: null, rows: 0 });
  const valid = mode === 'account' ? /^\d{12}$/.test(form.account_id) : Boolean(form.service && form.check_id);
  const params = useMemo(() => (applied ? {
    ...(mode === 'account' ? { account_id: applied.account_id } : { service: applied.service, check_id: applied.check_id }),
    status: applied.status, severity: applied.severity, region: applied.region } : null), [applied, mode]);
  const set = (key) => ({ detail }) => setForm((f) => ({ ...f, [key]: detail.value }));
  const choice = (key, values, label) => ({
    selectedOption: form[key] ? { value: form[key], label: label(form[key]) } : { value: '', label: t('portal.filter.any') },
    options: [{ value: '', label: t('portal.filter.any') }, ...values.map((v) => ({ value: v, label: label(v) }))],
    onChange: ({ detail }) => setForm((f) => ({ ...f, [key]: detail.selectedOption.value })),
  });
  const doExport = async () => {
    try {
      const body = await api.post('/findings/export', params);
      setExportState({ error: null, link: body.download_path, rows: body.rows });
    } catch (error) { setExportState({ error, link: null, rows: 0 }); }
  };
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.nav.findings')} description={t('portal.findings.description')} />
      <Container>
        <SpaceBetween size="m">
          <SegmentedControl selectedId={mode} onChange={({ detail }) => { setMode(detail.selectedId); setApplied(null); }}
            label={t('portal.findings.by')} options={[{ id: 'account', text: t('portal.findings.byAccount') },
              { id: 'check', text: t('portal.findings.byCheck') }]} />
          <SpaceBetween size="m" direction="horizontal">
            {mode === 'account'
              ? <Input value={form.account_id} onChange={set('account_id')} placeholder="123456789012" ariaLabel={t('portal.col.account')} />
              : (<>
                <Input value={form.service} onChange={set('service')} placeholder="s3" ariaLabel={t('portal.col.service')} />
                <Input value={form.check_id} onChange={set('check_id')} placeholder="BucketVersioning" ariaLabel={t('portal.col.check')} />
              </>)}
            <Select {...choice('status', FINDING_STATUSES, (v) => t('portal.status.' + v))} ariaLabel={t('portal.col.status')} />
            <Select {...choice('severity', SEVERITIES, (v) => t('portal.severity.' + v))} ariaLabel={t('portal.col.severity')} />
            <Input value={form.region} onChange={set('region')} placeholder="cn-north-1" ariaLabel={t('portal.col.region')} />
            <Button variant="primary" disabled={!valid} onClick={() => setApplied({ ...form })}>{t('portal.filter.apply')}</Button>
          </SpaceBetween>
        </SpaceBetween>
      </Container>
      <ErrorAlert error={exportState.error} />
      {exportState.link && <Alert type="success">{t('portal.findings.exported', { rows: exportState.rows })}{' '}
        <a href={exportState.link}>{t('portal.findings.download')}</a></Alert>}
      {params && <ServerTable columns={columns} trackBy="finding_id" deps={[params]}
        header={<Header variant="h2" actions={canExport && <Button onClick={doExport}>{t('portal.findings.export')}</Button>}>
          {t('portal.nav.findings')}</Header>}
        load={(cursor) => api.get('/findings', { ...params, cursor })} />}
    </SpaceBetween>
  );
}

export function FindingDetail() {
  const { t } = useI18n();
  const { findingId } = useParams();
  const navigate = useNavigate();
  const canSubmit = useCan('exceptions_submit');
  const { data, error } = useLoad(() => api.get('/findings/' + findingId), [findingId]);
  const f = data?.finding;
  const columns = [
    { id: 'run', header: t('portal.col.run'), cell: (o) => o.run_id },
    { id: 'outcome', header: t('portal.col.outcome'), cell: (o) => o.outcome },
    { id: 'at', header: t('portal.col.started'), cell: (o) => <Time value={o.run_started_at} /> },
    { id: 'reason', header: t('portal.col.reason'), cell: (o) => o.reason || '' },
  ];
  return (
    <SpaceBetween size="l">
      <PageHeader title={f ? f.service + ' / ' + f.check_id : findingId}
        actions={canSubmit && f && <Button onClick={() => navigate('/exceptions', { state: { finding: f } })}>{t('portal.exceptions.submit')}</Button>} />
      <ErrorAlert error={error} />
      {f && <Container header={<Header variant="h2">{t('portal.findings.current')}</Header>}>
        <ColumnLayout columns={3} variant="text-grid">
          <div><Box variant="awsui-key-label">{t('portal.col.account')}</Box>{f.account_id}</div>
          <div><Box variant="awsui-key-label">{t('portal.col.region')}</Box>{f.region}</div>
          <div><Box variant="awsui-key-label">{t('portal.col.resource')}</Box>{f.resource}</div>
          <div><Box variant="awsui-key-label">{t('portal.col.severity')}</Box><SeverityBadge value={f.severity} /></div>
          <div><Box variant="awsui-key-label">{t('portal.col.status')}</Box>{t('portal.status.' + f.status)}</div>
          <div><Box variant="awsui-key-label">{t('portal.col.lastSeen')}</Box><Time value={f.last_seen_at} /></div>
        </ColumnLayout>
        {f.bp_ids && f.bp_ids.length > 0 && <Box margin={{ top: 's' }}>{t('portal.findings.bestPractices')}: {f.bp_ids.join(', ')}</Box>}
      </Container>}
      <Table columnDefinitions={columns} items={data?.observations || []} trackBy="run_id"
        header={<Header variant="h2" description={t('portal.findings.history31')}>{t('portal.findings.history')}</Header>}
        empty={<Box textAlign="center">{t('portal.empty')}</Box>} />
    </SpaceBetween>
  );
}

const PILLARS = [
  ['security', 'https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html'],
  ['reliability', 'https://docs.aws.amazon.com/wellarchitected/latest/reliability-pillar/welcome.html'],
  ['cost', 'https://docs.aws.amazon.com/wellarchitected/latest/cost-optimization-pillar/welcome.html'],
  ['performance', 'https://docs.aws.amazon.com/wellarchitected/latest/performance-efficiency-pillar/welcome.html'],
  ['operations', 'https://docs.aws.amazon.com/wellarchitected/latest/operational-excellence-pillar/welcome.html'],
];

export function Pillars() {
  const { t } = useI18n();
  const plans = usePlans();
  const active = plans.data?.items?.[0]?.plan_id || '';
  const { data, error } = useLoad(() => (active ? api.get('/posture', { plan_id: active, scope: 'ORG' }) : Promise.resolve(null)), [active]);
  const by = pillarCounts(data?.point);
  const columns = [
    { id: 'pillar', header: t('portal.col.pillar'), cell: (p) => <a href={p[1]} target="_blank" rel="noopener noreferrer">{t('portal.pillar.' + p[0])}</a> },
    { id: 'open', header: t('portal.totals.open'), cell: (p) => <Num value={by[p[0]] ?? 0} /> },
  ];
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.nav.pillars')} />
      <ErrorAlert error={error || plans.error} />
      <Table columnDefinitions={columns} items={PILLARS} trackBy="0" />
    </SpaceBetween>
  );
}
