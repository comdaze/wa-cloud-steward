import React, { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import AppLayout from '@cloudscape-design/components/app-layout';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import SideNavigation from '@cloudscape-design/components/side-navigation';
import Spinner from '@cloudscape-design/components/spinner';
import TopNavigation from '@cloudscape-design/components/top-navigation';
import '@cloudscape-design/global-styles/index.css';
import { useI18n } from '../i18n/I18nProvider';
import { ApiError, api, setCsrfToken, signOut as postLogout } from './api';
import { ErrorAlert, MeContext } from './common';
import { AuditPage } from './pages/audit';
import { Exceptions, Plans, Settings } from './pages/config';
import { ReportPage } from './pages/reports';
import {
  AccountDetail, Accounts, FindingDetail, Findings, Overview, Pillars, RunDetail, Runs,
} from './pages/views';

// Language names are shown in their own language, not through t().
const LANGUAGES = [{ id: 'en', text: 'English' }, { id: 'zh-CN', text: '简体中文' }]; // eslint-disable-line no-restricted-syntax

function Message({ title, text }) {
  return <Box padding="xxl" textAlign="center"><Box variant="h1">{title}</Box><Box>{text}</Box></Box>;
}

// Items hidden unless the permission is held (design 4.4); the backend enforces the same matrix.
export function navItems(t, me) {
  const can = (p) => me.permissions.includes(p);
  const items = [
    { type: 'link', text: t('portal.nav.overview'), href: '/' },
    { type: 'link', text: t('portal.nav.accounts'), href: '/accounts' },
    { type: 'link', text: t('portal.nav.findings'), href: '/findings' },
    { type: 'link', text: t('portal.nav.pillars'), href: '/pillars' },
    { type: 'link', text: t('portal.nav.runs'), href: '/runs' },
    { type: 'divider' },
    { type: 'link', text: t('portal.nav.plans'), href: '/plans' },
    { type: 'link', text: t('portal.nav.exceptions'), href: '/exceptions' },
  ];
  if (can('audit_view')) items.push({ type: 'link', text: t('portal.nav.audit'), href: '/audit' });
  if (can('settings_write')) items.push({ type: 'link', text: t('portal.nav.settings'), href: '/settings' });
  if (me.agent_enabled) items.push({ type: 'divider' }, { type: 'link', text: t('portal.nav.agent'), href: '/agent' });
  return items;
}

function Shell({ me, onSignedOut }) {
  const { t, locale, setLocale } = useI18n();
  const navigate = useNavigate();
  const location = useLocation();
  const signOut = async () => {
    try { await postLogout(); } catch (error) { /* the signed-out page shows either way */ }
    onSignedOut();
  };
  return (
    <>
      <TopNavigation identity={{ href: '/', title: t('portal.title') }} utilities={[
        { type: 'menu-dropdown', text: t('portal.language'), iconName: 'globe',
          items: LANGUAGES.map((language) => ({ ...language, disabled: locale === language.id })),
          onItemClick: ({ detail }) => setLocale(detail.id) },
        { type: 'menu-dropdown', text: me.display_name || me.user_id, iconName: 'user-profile',
          items: [{ id: 'signout', text: t('portal.signOut') }], onItemClick: signOut },
      ]} />
      <AppLayout
        toolsHide
        navigation={<SideNavigation activeHref={location.pathname} items={navItems(t, me)}
          onFollow={(event) => { event.preventDefault(); navigate(event.detail.href); }} />}
        content={(
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/accounts" element={<Accounts />} />
            <Route path="/accounts/:accountId" element={<AccountDetail />} />
            <Route path="/findings" element={<Findings />} />
            <Route path="/findings/:findingId" element={<FindingDetail />} />
            <Route path="/pillars" element={<Pillars />} />
            <Route path="/runs" element={<Runs />} />
            <Route path="/runs/:runId" element={<RunDetail />} />
            <Route path="/reports/:runId/:accountId" element={<ReportPage />} />
            <Route path="/plans" element={<Plans />} />
            <Route path="/exceptions" element={<Exceptions />} />
            <Route path="/audit" element={<AuditPage />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="/agent/*" element={<Message title={t('portal.nav.agent')} text={t('portal.agent.unavailable')} />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>)}
      />
    </>
  );
}

export default function PortalApp() {
  const { t } = useI18n();
  const [state, setState] = useState({ me: null, error: null, signedOut: false });
  useEffect(() => {
    api.get('/me').then((me) => { setCsrfToken(me.csrf_token); setState({ me, error: null, signedOut: false }); },
      (error) => setState({ me: null, error, signedOut: false }));
  }, []);
  if (state.signedOut) {
    return <Message title={t('portal.signedOut.title')} text={t('portal.signedOut.text')} />;
  }
  if (state.error instanceof ApiError && state.error.status === 403) {
    return <Message title={t('portal.noPermission.title')} text={t('portal.noPermission.text')} />;
  }
  if (state.error) return <Box padding="l"><ErrorAlert error={state.error} /><Button onClick={() => window.location.reload()}>{t('portal.retry')}</Button></Box>;
  if (!state.me) return <Box textAlign="center" padding="xxl"><Spinner size="large" /></Box>;
  return (
    <MeContext.Provider value={state.me}>
      <BrowserRouter>
        <Shell me={state.me} onSignedOut={() => setState({ me: null, error: null, signedOut: true })} />
      </BrowserRouter>
    </MeContext.Provider>
  );
}
