// Configuration (design 6.3, 6.4): plans, exceptions, role mapping, notification channels.
import React, { useState } from 'react';
import { useLocation } from 'react-router-dom';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Textarea from '@cloudscape-design/components/textarea';
import { useI18n } from '../../i18n/I18nProvider';
import { api } from '../api';
import { ErrorAlert, PageHeader, Time, useCan, useLoad, useMe } from '../common';

export const CHANNEL_NAME = /^[a-z0-9][a-z0-9-]{1,62}$/;
const DATE_FORMAT = 'YYYY-MM-DD';
const csv = (value) => value.split(',').map((s) => s.trim()).filter(Boolean);

// Local checks mirror the backend (monitor.plans.validate_plan); the server remains the authority and its
// per-field errors are shown next to the field.
export function validatePlanForm(form, t) {
  const errors = {};
  if (!/^[A-Za-z0-9_-]{1,48}$/.test(form.plan_id)) errors.plan_id = t('portal.plans.err.planId');
  if (form.target_type === 'accounts' && !csv(form.accounts).every((a) => /^\d{12}$/.test(a))) errors.accounts = t('portal.plans.err.accounts');
  if (form.target_type === 'accounts' && csv(form.accounts).length === 0) errors.accounts = t('portal.plans.err.accountsRequired');
  if (csv(form.regions).length === 0) errors.regions = t('portal.plans.err.regions');
  if (!form.expression.trim()) errors.expression = t('portal.plans.err.schedule');
  return errors;
}

export function planFromForm(form) {
  const plan = {
    plan_id: form.plan_id, enabled: form.enabled, revision: form.revision || 1,
    target: form.target_type === 'accounts' ? { type: 'accounts', accounts: csv(form.accounts) } : { type: 'organization' },
    regions: csv(form.regions), services: form.services.trim() ? csv(form.services) : 'DEFAULT',
    frameworks: form.frameworks.trim() ? csv(form.frameworks) : 'DEFAULT',
    schedule: { expression: form.expression.trim(), timezone: form.timezone.trim() || 'Asia/Shanghai' },
    notifications: { emails: csv(form.emails), webhooks: csv(form.webhooks) },
  };
  return plan;
}

function formFromPlan(plan) {
  const list = (v) => (Array.isArray(v) ? v.join(', ') : '');
  return {
    plan_id: plan?.plan_id || '', enabled: plan ? plan.enabled !== false : true, revision: plan?.revision,
    target_type: plan?.target?.type || 'organization', accounts: list(plan?.target?.accounts),
    regions: list(plan?.regions), services: list(plan?.services), frameworks: list(plan?.frameworks),
    expression: plan?.schedule?.expression || 'rate(14 days)', timezone: plan?.schedule?.timezone || 'Asia/Shanghai',
    emails: list(plan?.notifications?.emails), webhooks: list(plan?.notifications?.webhooks),
  };
}

function PlanForm({ plan, onDone }) {
  const { t } = useI18n();
  const [form, setForm] = useState(() => formFromPlan(plan));
  const [errors, setErrors] = useState({});
  const [error, setError] = useState(null);
  const set = (key) => ({ detail }) => setForm((f) => ({ ...f, [key]: detail.value ?? detail.checked }));
  const save = async () => {
    const local = validatePlanForm(form, t);
    setErrors(local);
    if (Object.keys(local).length) return;
    try {
      const body = planFromForm(form);
      if (plan) await api.put('/plans/' + plan.plan_id, body); else await api.post('/plans', body);
      onDone();
    } catch (e) {
      setError(e);
      const fields = e.body?.fields || {};
      setErrors(Object.fromEntries(Object.entries(fields).map(([k, v]) => [k.replace(/^target\./, '').replace('schedule', 'expression'), v])));
    }
  };
  return (
    <Form actions={<SpaceBetween direction="horizontal" size="xs">
      <Button onClick={onDone}>{t('portal.cancel')}</Button><Button variant="primary" onClick={save}>{t('portal.save')}</Button></SpaceBetween>}>
      <SpaceBetween size="m">
        <ErrorAlert error={error && !error.body?.fields ? error : null} />
        <FormField label={t('portal.col.plan')} errorText={errors.plan_id}>
          <Input value={form.plan_id} disabled={Boolean(plan)} onChange={set('plan_id')} />
        </FormField>
        <Checkbox checked={form.enabled} onChange={set('enabled')}>{t('portal.plans.enabled')}</Checkbox>
        <FormField label={t('portal.plans.target')}>
          <Select selectedOption={{ value: form.target_type, label: t('portal.plans.target.' + form.target_type) }}
            options={['organization', 'accounts'].map((v) => ({ value: v, label: t('portal.plans.target.' + v) }))}
            onChange={({ detail }) => setForm((f) => ({ ...f, target_type: detail.selectedOption.value }))} />
        </FormField>
        {form.target_type === 'accounts' && <FormField label={t('portal.plans.accounts')} errorText={errors.accounts || errors.target}>
          <Input value={form.accounts} onChange={set('accounts')} /></FormField>}
        <FormField label={t('portal.plans.regions')} errorText={errors.regions}><Input value={form.regions} onChange={set('regions')} /></FormField>
        <FormField label={t('portal.plans.services')} errorText={errors.services}><Input value={form.services} onChange={set('services')} /></FormField>
        <FormField label={t('portal.plans.frameworks')} errorText={errors.frameworks}><Input value={form.frameworks} onChange={set('frameworks')} /></FormField>
        <FormField label={t('portal.plans.schedule')} errorText={errors.expression}><Input value={form.expression} onChange={set('expression')} /></FormField>
        <FormField label={t('portal.plans.timezone')}><Input value={form.timezone} onChange={set('timezone')} /></FormField>
        <FormField label={t('portal.plans.emails')} errorText={errors.notifications}><Input value={form.emails} onChange={set('emails')} /></FormField>
        <FormField label={t('portal.plans.webhooks')}><Input value={form.webhooks} onChange={set('webhooks')} /></FormField>
      </SpaceBetween>
    </Form>
  );
}

function SyncState({ planId }) {
  const { t } = useI18n();
  const { data } = useLoad(() => api.get('/plans/' + planId + '/sync'), [planId]);
  if (!data) return null;
  return <span>{data.schedule_state || t('portal.plans.noSchedule')}{data.last_error ? ' - ' + data.last_error : ''}</span>;
}

export function Plans() {
  const { t } = useI18n();
  const write = useCan('plans_write');
  const trigger = useCan('runs_trigger');
  const { data, error, reload } = useLoad(() => api.get('/plans'), []);
  const [editing, setEditing] = useState(null);
  const [actionError, setActionError] = useState(null);
  const act = async (fn) => { try { await fn(); await reload(); } catch (e) { setActionError(e); } };
  if (editing !== null) return <PlanForm plan={editing === 'new' ? null : editing} onDone={() => { setEditing(null); reload(); }} />;
  const columns = [
    { id: 'id', header: t('portal.col.plan'), cell: (p) => p.plan_id },
    { id: 'rev', header: t('portal.col.revision'), cell: (p) => p.revision },
    { id: 'enabled', header: t('portal.plans.enabled'), cell: (p) => (p.enabled ? t('portal.yes') : t('portal.no')) },
    { id: 'schedule', header: t('portal.plans.schedule'), cell: (p) => p.schedule?.expression },
    { id: 'sync', header: t('portal.plans.sync'), cell: (p) => <SyncState planId={p.plan_id} /> },
    { id: 'actions', header: t('portal.col.actions'), cell: (p) => (
      <SpaceBetween direction="horizontal" size="xs">
        {write && <Button onClick={() => setEditing(p)}>{t('portal.edit')}</Button>}
        {trigger && <Button onClick={() => act(() => api.post('/plans/' + p.plan_id + '/runs'))}>{t('portal.plans.runNow')}</Button>}
        {write && <Button onClick={() => { if (window.confirm(t('portal.plans.confirmDelete', { id: p.plan_id }))) act(() => api.del('/plans/' + p.plan_id)); }}>{t('portal.delete')}</Button>}
      </SpaceBetween>) },
  ];
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.nav.plans')} actions={write && <Button variant="primary" onClick={() => setEditing('new')}>{t('portal.plans.create')}</Button>} />
      <ErrorAlert error={error || actionError} />
      <Table columnDefinitions={columns} items={data?.items || []} trackBy="plan_id" loading={!data && !error}
        loadingText={t('portal.loading')} empty={<Box textAlign="center">{t('portal.empty')}</Box>} />
    </SpaceBetween>
  );
}

export function Exceptions() {
  const { t } = useI18n();
  const me = useMe();
  const location = useLocation();
  const submit = useCan('exceptions_submit');
  const decide = useCan('exceptions_decide');
  const { data, error, reload } = useLoad(() => api.get('/exceptions'), []);
  const finding = location.state?.finding;
  const [form, setForm] = useState({
    account_id: finding?.account_id || '', service: finding?.service || '', check_id: finding?.check_id || '',
    resource_id: finding?.resource || '', reason: '', expires_at: '' });
  const [actionError, setActionError] = useState(null);
  const send = async () => {
    try {
      await api.post('/exceptions', { ...form, resource_id: form.resource_id || undefined,
        expires_at: form.expires_at.length === 10 ? form.expires_at + 'T00:00:00Z' : form.expires_at });
      setActionError(null); await reload();
    } catch (e) { setActionError(e); }
  };
  const decision = async (item, approve) => {
    try { await api.post('/exceptions/' + item.exception_id + '/decision', { approve }); setActionError(null); await reload(); } catch (e) { setActionError(e); }
  };
  const columns = [
    { id: 'id', header: t('portal.col.exception'), cell: (e) => e.exception_id },
    { id: 'account', header: t('portal.col.account'), cell: (e) => e.account_id },
    { id: 'check', header: t('portal.col.check'), cell: (e) => e.service + '/' + e.check_id },
    { id: 'status', header: t('portal.col.status'), cell: (e) => t('portal.exceptions.status.' + e.status) },
    { id: 'reason', header: t('portal.col.reason'), cell: (e) => e.reason },
    { id: 'expires', header: t('portal.col.expires'), cell: (e) => <Time value={e.expires_at} /> },
    { id: 'actions', header: t('portal.col.actions'), cell: (e) => (decide && e.status === 'pending'
      && e.requested_by_idc_user !== me?.user_id ? (
        <SpaceBetween direction="horizontal" size="xs">
          <Button onClick={() => decision(e, true)}>{t('portal.exceptions.approve')}</Button>
          <Button onClick={() => decision(e, false)}>{t('portal.exceptions.reject')}</Button></SpaceBetween>) : null) },
  ];
  const field = (key, label, extra) => (
    <FormField label={label}><Input value={form[key]} onChange={({ detail }) => setForm((f) => ({ ...f, [key]: detail.value }))} {...extra} /></FormField>);
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.nav.exceptions')} />
      <ErrorAlert error={error || actionError} />
      {submit && <Container header={<Header variant="h2">{t('portal.exceptions.submit')}</Header>}>
        <SpaceBetween size="s">
          {field('account_id', t('portal.col.account'))}{field('service', t('portal.col.service'))}
          {field('check_id', t('portal.col.check'))}{field('resource_id', t('portal.col.resource'))}
          <FormField label={t('portal.col.reason')}><Textarea value={form.reason} onChange={({ detail }) => setForm((f) => ({ ...f, reason: detail.value }))} /></FormField>
          {field('expires_at', t('portal.col.expires'), { placeholder: DATE_FORMAT })}
          <Button variant="primary" onClick={send}>{t('portal.exceptions.submit')}</Button>
        </SpaceBetween></Container>}
      <Table columnDefinitions={columns} items={data?.items || []} trackBy="exception_id" loading={!data && !error}
        loadingText={t('portal.loading')} empty={<Box textAlign="center">{t('portal.empty')}</Box>} />
    </SpaceBetween>
  );
}

const ROLE_KEYS = ['viewer', 'operator', 'approver', 'admin'];

function RoleMapping() {
  const { t } = useI18n();
  const { data, error, reload } = useLoad(() => api.get('/settings/roles'), []);
  const [draft, setDraft] = useState(null);
  const [saveError, setSaveError] = useState(null);
  const value = draft || Object.fromEntries(ROLE_KEYS.map((r) => [r, (data?.[r] || []).join(', ')]));
  const save = async () => {
    try {
      await api.put('/settings/roles', Object.fromEntries(ROLE_KEYS.map((r) => [r, csv(value[r])])));
      setDraft(null); setSaveError(null); await reload();
    } catch (e) { setSaveError(e); }
  };
  return (
    <Container header={<Header variant="h2" description={t('portal.settings.rolesHelp')}>{t('portal.settings.roles')}</Header>}>
      <SpaceBetween size="s">
        <ErrorAlert error={error || saveError} />
        {data?.overridden && <Alert type="warning">{t('portal.settings.overridden')}</Alert>}
        {ROLE_KEYS.map((role) => (
          <FormField key={role} label={t('portal.role.' + role)}
            description={(data?.[role] || []).map((g) => data.names?.[g] || g).join(', ')}>
            <Input value={value[role]} onChange={({ detail }) => setDraft({ ...value, [role]: detail.value })} />
          </FormField>))}
        <Button variant="primary" onClick={save} disabled={Boolean(data?.overridden)}>{t('portal.save')}</Button>
      </SpaceBetween>
    </Container>
  );
}

function Channels() {
  const { t } = useI18n();
  const { data, error, reload } = useLoad(() => api.get('/settings/channels'), []);
  const [form, setForm] = useState({ name: '', type: 'wecom', url: '', secret: '' });
  const [actionError, setActionError] = useState(null);
  const [testResult, setTestResult] = useState(null);
  const nameError = form.name && !CHANNEL_NAME.test(form.name) ? t('portal.channels.nameRule') : '';
  const create = async () => {
    try {
      await api.post('/settings/channels', { ...form, secret: form.secret || undefined });
      setForm({ name: '', type: 'wecom', url: '', secret: '' }); setActionError(null); await reload();
    } catch (e) { setActionError(e); }
  };
  const columns = [
    { id: 'name', header: t('portal.col.name'), cell: (c) => c.name },
    { id: 'state', header: t('portal.col.status'), cell: () => t('portal.channels.configured') },
    { id: 'actions', header: t('portal.col.actions'), cell: (c) => (
      <SpaceBetween direction="horizontal" size="xs">
        <Button onClick={async () => { try { setTestResult(await api.post('/settings/channels/' + c.name + '/test')); } catch (e) { setActionError(e); } }}>
          {t('portal.channels.test')}</Button>
        <Button onClick={async () => { try { await api.del('/settings/channels/' + c.name); await reload(); } catch (e) { setActionError(e); } }}>
          {t('portal.delete')}</Button>
      </SpaceBetween>) },
  ];
  return (
    <SpaceBetween size="m">
      <ErrorAlert error={error || actionError} />
      {testResult && <Alert type={testResult.failed?.length ? 'error' : 'success'}>
        {testResult.failed?.length ? t('portal.channels.testFailed') : t('portal.channels.testSent')}</Alert>}
      <Table columnDefinitions={columns} items={data?.items || []} trackBy="name" header={<Header variant="h2">{t('portal.settings.channels')}</Header>}
        empty={<Box textAlign="center">{t('portal.empty')}</Box>} />
      <Container header={<Header variant="h2" description={t('portal.channels.secretHelp')}>{t('portal.channels.add')}</Header>}>
        <SpaceBetween size="s">
          <FormField label={t('portal.col.name')} errorText={nameError}>
            <Input value={form.name} onChange={({ detail }) => setForm((f) => ({ ...f, name: detail.value }))} /></FormField>
          <FormField label={t('portal.col.type')}>
            <Select selectedOption={{ value: form.type, label: form.type }}
              options={['wecom', 'dingtalk', 'feishu', 'slack'].map((v) => ({ value: v, label: v }))}
              onChange={({ detail }) => setForm((f) => ({ ...f, type: detail.selectedOption.value }))} /></FormField>
          <FormField label="URL"><Input type="url" value={form.url} onChange={({ detail }) => setForm((f) => ({ ...f, url: detail.value }))} /></FormField>
          <FormField label={t('portal.channels.signingKey')}><Input type="password" value={form.secret}
            onChange={({ detail }) => setForm((f) => ({ ...f, secret: detail.value }))} /></FormField>
          <Button variant="primary" onClick={create} disabled={!CHANNEL_NAME.test(form.name) || !form.url}>{t('portal.channels.add')}</Button>
        </SpaceBetween>
      </Container>
    </SpaceBetween>
  );
}

export function Settings() {
  const { t } = useI18n();
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.nav.settings')} />
      <RoleMapping />
      <Channels />
    </SpaceBetween>
  );
}
