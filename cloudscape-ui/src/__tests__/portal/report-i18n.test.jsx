// Design 8.2: the single-run report uses the same t() and the same catalogs.
import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { HashRouter, MemoryRouter, Route, Routes } from 'react-router-dom';
import RiskSummary from '../../components/RiskSummary';
import SuppressionModal from '../../components/SuppressionModal';
import ErrorBoundary from '../../components/ErrorBoundary';
import TrustedAdvisorPage from '../../components/TrustedAdvisorPage';
import CostOptimizationPage from '../../components/CostOptimizationPage';
import FindingsPage from '../../components/FindingsPage';
import GuardDutyDetail from '../../components/GuardDutyDetail';
import FrameworkDetail from '../../components/FrameworkDetail';
import CustomPage from '../../components/CustomPage';
import ServiceDetail from '../../components/ServiceDetail';
import { CATALOGS, PSEUDO_OPEN, pseudoCatalog } from '../../i18n';
import Dashboard from '../../components/Dashboard';
import ServiceScreenerTopNav from '../../components/TopNavigation';
import { I18nProvider } from '../../i18n/I18nProvider';
import { REPORT } from '../fixtures/report';

describe('report components', () => {
  it('render the dashboard in Chinese and in English from the same catalogs', () => {
    const view = (locale) => render(<I18nProvider initialLocale={locale}><HashRouter><Dashboard data={REPORT} /></HashRouter></I18nProvider>);
    const zh = view('zh-CN');
    expect(zh.container.textContent).toContain('评估摘要');
    expect(zh.container.textContent).not.toContain('Assessment Summary');
    zh.unmount();
    expect(view('en').container.textContent).toContain('Assessment Summary');
  });

  it('switches language from the top navigation without a reload', async () => {
    window.localStorage.removeItem('portal.locale');
    render(<I18nProvider initialLocale="en"><HashRouter><ServiceScreenerTopNav accountId="111111111111" availableAccounts={[]} /></HashRouter></I18nProvider>);
    fireEvent.click(screen.getAllByText('Language')[0]);
    fireEvent.click((await screen.findAllByText('简体中文'))[0]);
    await waitFor(() => expect(screen.getAllByText('语言').length).toBeGreaterThan(0));
  });
});

// Phase 3 follow-up: the remaining report components read their text from the catalogs.
const Boom = () => { throw new Error('boom'); };

describe('report components wired in the follow-up', () => {
  const noGuardDuty = { ...REPORT, guardduty: undefined };
  const cases = [
    ['RiskSummary', () => <RiskSummary data={REPORT} />, '风险摘要', 'Risk Summary'],
    ['SuppressionModal', () => <SuppressionModal data={REPORT} visible onDismiss={() => {}} />, '生效中的抑制规则', 'Active Suppressions'],
    ['ErrorBoundary', () => <ErrorBoundary><Boom /></ErrorBoundary>, '出错了', 'Something went wrong'],
    ['TrustedAdvisorPage', () => <TrustedAdvisorPage />, '没有可用的 Trusted Advisor 数据', 'No Trusted Advisor data available'],
    ['CostOptimizationPage', () => <CostOptimizationPage data={{}} />, 'Cost Optimization Hub 不可用', 'Cost Optimization Hub Unavailable'],
    ['FindingsPage', () => <FindingsPage data={{}} />, '发现项不可用', 'Findings unavailable'],
    ['GuardDutyDetail', () => <GuardDutyDetail data={noGuardDuty} />, '没有可用的 GuardDuty 数据', 'No GuardDuty data available'],
    ['FrameworkDetail', () => <FrameworkDetail data={{}} />, '未找到框架', 'Framework Not Found'],
    ['CustomPage', () => <CustomPage data={{}} />, '页面数据无效', 'Invalid page data'],
    ['ServiceDetail', () => <ServiceDetail />, '加载中', 'Loading...'],
  ];

  beforeEach(() => {
    window.__TA_DATA__ = { pillars: {} };
    vi.spyOn(console, 'error').mockImplementation(() => {});
  });
  afterEach(() => {
    delete window.__TA_DATA__;
    vi.restoreAllMocks();
  });

  const draw = (element, locale, catalogs) => render(
    <I18nProvider initialLocale={locale} catalogs={catalogs}>
      <MemoryRouter initialEntries={['/service/ec2']}>
        <Routes><Route path="/service/:serviceName" element={element} /></Routes>
      </MemoryRouter>
    </I18nProvider>,
  );

  it.each(cases)('%s renders in Chinese and English without raw keys', (name, make, zh, en) => {
    const chinese = draw(make(), 'zh-CN');
    expect(chinese.container.textContent + document.body.textContent).toContain(zh);
    expect(document.body.textContent).not.toMatch(/\breport\.[a-z]+\.[A-Za-z.]+/);
    chinese.unmount();
    draw(make(), 'en');
    expect(document.body.textContent).toContain(en);
  });

  it.each(cases)('%s marks its text in the pseudo-locale', (name, make, zh, en) => {
    draw(make(), 'en-XA', { en: CATALOGS.en, 'en-XA': pseudoCatalog() });
    expect(document.body.textContent).toContain(PSEUDO_OPEN + en);
  });
});
