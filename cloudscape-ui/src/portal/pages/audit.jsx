// Audit page (design 7.1, 7.2): who did what, with the MCP delay note and the incomplete-data banner.
import React, { useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useI18n } from '../../i18n/I18nProvider';
import { api } from '../api';
import { PageHeader, ServerTable, Time } from '../common';

export function AuditPage() {
  const { t } = useI18n();
  const [form, setForm] = useState({ actor: '', session_id: '' });
  const [applied, setApplied] = useState({ actor: '', session_id: '' });
  const [meta, setMeta] = useState({ incomplete: false, conflict: false });
  const columns = [
    { id: 'time', header: t('portal.col.time'), cell: (r) => <Time value={r.time} /> },
    { id: 'event', header: t('portal.col.event'), cell: (r) => r.event },
    { id: 'phase', header: t('portal.col.phase'), cell: (r) => t('portal.audit.phase.' + r.phase) },
    { id: 'actor', header: t('portal.col.actor'), cell: (r) => r.actor || '' },
    { id: 'target', header: t('portal.col.target'), cell: (r) => r.target || r.tool || '' },
    { id: 'result', header: t('portal.col.result'), cell: (r) => (r.unknown_result
      ? <StatusIndicator type="warning">{t('portal.audit.unknown')}</StatusIndicator>
      : r.result === 'failed' ? <StatusIndicator type="error">{r.result}</StatusIndicator> : r.result || '') },
    { id: 'session', header: t('portal.col.mcpSession'), cell: (r) => r.mcp_session_id || '' },
  ];
  const load = async (cursor) => {
    const body = await api.get('/audit', { ...applied, cursor });
    setMeta({ incomplete: Boolean(body.incomplete), conflict: Boolean(body.session_users_conflict) });
    return body;
  };
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.nav.audit')} description={t('portal.audit.delayNote')} />
      {meta.incomplete && <Alert type="warning" header={t('portal.audit.incompleteTitle')}>{t('portal.audit.incomplete')}</Alert>}
      {meta.conflict && <Alert type="error">{t('portal.audit.conflict')}</Alert>}
      <SpaceBetween direction="horizontal" size="s">
        <Input value={form.actor} onChange={({ detail }) => setForm((f) => ({ ...f, actor: detail.value }))}
          placeholder={t('portal.audit.actorFilter')} ariaLabel={t('portal.col.actor')} />
        <Input value={form.session_id} onChange={({ detail }) => setForm((f) => ({ ...f, session_id: detail.value }))}
          placeholder={t('portal.audit.sessionFilter')} ariaLabel={t('portal.col.mcpSession')} />
        <Button onClick={() => setApplied(form)}>{t('portal.filter.apply')}</Button>
      </SpaceBetween>
      <ServerTable columns={columns} load={load} deps={[applied]} trackBy="event_id"
        header={<Header variant="h2">{t('portal.nav.audit')}</Header>} empty={<Box textAlign="center">{t('portal.empty')}</Box>} />
    </SpaceBetween>
  );
}
