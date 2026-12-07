// Design 8.2: the single-run report uses the same t() and the same catalogs.
import React from 'react';
import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { HashRouter } from 'react-router-dom';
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
