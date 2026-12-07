// Design 8.3: catalog parity, keys used in source exist, pseudo-locale sweep, both languages, no remount on switch.
import React, { useEffect } from 'react';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it, beforeEach } from 'vitest';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { CATALOGS, PSEUDO_CLOSE, PSEUDO_OPEN, detectLocale, makeT, pseudoCatalog } from '../../i18n';
import { useI18n } from '../../i18n/I18nProvider';
import { Route, Routes } from 'react-router-dom';
import { AuditPage } from '../../portal/pages/audit';
import { Exceptions, Plans, Settings } from '../../portal/pages/config';
import { ReportPage } from '../../portal/pages/reports';
import { AccountDetail, Accounts, FindingDetail, Findings, Overview, Pillars, RunDetail, Runs } from '../../portal/pages/views';
import { ME, ROUTES, mockFetch, renderPage, tick } from './helpers';

const SRC = path.resolve(__dirname, '../..');
const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
  const full = path.join(dir, entry.name);
  if (entry.isDirectory()) return entry.name === '__tests__' ? [] : walk(full);
  return /\.(jsx?|js)$/.test(entry.name) ? [full] : [];
});

describe('catalogs', () => {
  it('have the same keys and the same placeholders', () => {
    const en = Object.keys(CATALOGS.en).sort();
    expect(Object.keys(CATALOGS['zh-CN']).sort()).toEqual(en);
    en.forEach((key) => {
      const tokens = (text) => (text.match(/\{\w+\}/g) || []).sort();
      expect(tokens(CATALOGS['zh-CN'][key]), key).toEqual(tokens(CATALOGS.en[key]));
      expect(CATALOGS.en[key].trim(), key).not.toBe('');
      expect(CATALOGS['zh-CN'][key].trim(), key).not.toBe('');
    });
  });

  it('contain every key that t() uses in the source', () => {
    const files = [...walk(path.join(SRC, 'portal')), ...walk(path.join(SRC, 'components')), path.join(SRC, 'App.jsx')];
    const used = new Set();
    files.forEach((file) => {
      const text = fs.readFileSync(file, 'utf8');
      for (const match of text.matchAll(/\bt\('((?:portal|report)\.[\w.?]+)'/g)) used.add(match[1]);
    });
    expect(used.size).toBeGreaterThan(100);
    const keys = Object.keys(CATALOGS.en);
    const missing = [...used].filter((key) => (key.endsWith('.') ? !keys.some((k) => k.startsWith(key)) : !keys.includes(key)));
    expect(missing).toEqual([]);
  });

  it('falls back to English, then to the key, and fills placeholders', () => {
    const t = makeT({ a: 'A {n}' }, { a: 'x', b: 'B' });
    expect(t('a', { n: 2 })).toBe('A 2');
    expect(t('b')).toBe('B');
    expect(t('none')).toBe('none');
  });

  it('detects the first browser language', () => {
    expect(detectLocale(['zh-Hans-CN', 'en'])).toBe('zh-CN');
    expect(detectLocale(['en-US', 'zh'])).toBe('en');
    expect(detectLocale([])).toBe('en');
  });
});

const PAGES = [
  ['overview', '/', <Overview />],
  ['accounts', '/accounts', <Accounts />],
  ['account detail', '/accounts/111111111111', <Routes><Route path="/accounts/:accountId" element={<AccountDetail />} /></Routes>],
  ['findings', '/findings', <Findings />],
  ['finding detail', '/findings/' + 'f'.repeat(64), <Routes><Route path="/findings/:findingId" element={<FindingDetail />} /></Routes>],
  ['pillars', '/pillars', <Pillars />],
  ['runs', '/runs', <Runs />],
  ['run detail', '/runs/20261207T000000000000Z-abcdef12', <Routes><Route path="/runs/:runId" element={<RunDetail />} /></Routes>],
  ['report', '/reports/20261207T000000000000Z-abcdef12/111111111111',
    <Routes><Route path="/reports/:runId/:accountId" element={<ReportPage />} /></Routes>],
  ['plans', '/plans', <Plans />],
  ['exceptions', '/exceptions', <Exceptions />],
  ['audit', '/audit', <AuditPage />],
  ['settings', '/settings', <Settings />],
];

// Strings that are data, not interface text: IDs, numbers, API values and scanner-provided text.
const DATA = /^(?:[A-Z][a-z]{2} \d{1,2}, \d{4}, .*|[\w.-]+ \/ [\w.-]+|[^A-Za-z]*|[A-Za-z0-9_./#-]{1,80}|org|bucket-a|boom|because|ops@example\.com|wecom-ops|Alice|YYYY-MM-DD|SUCCEEDED|FAILED|ENABLED|rate\(14 days\)|Asia\/Shanghai|cn-north-1|wecom|dingtalk|feishu|slack|English|简体中文|u-1|s3\/BucketVersioning)$/;

function visibleText() {
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const out = [];
  while (walker.nextNode()) {
    const node = walker.currentNode;
    const text = node.textContent.trim();
    const tag = node.parentElement && node.parentElement.tagName;
    if (text && tag !== 'SCRIPT' && tag !== 'STYLE') out.push(text);
  }
  return out;
}

describe.each(PAGES)('page %s', (name, route, element) => {
  beforeEach(() => { mockFetch(); });

  it('shows no unmarked interface text in the pseudo-locale', async () => {
    renderPage(element, { route, catalogs: { en: CATALOGS.en, 'en-XA': pseudoCatalog() }, locale: 'en-XA' });
    await act(tick); await act(tick);
    const leaks = visibleText().filter((text) => !text.includes(PSEUDO_OPEN) && !DATA.test(text));
    expect(leaks).toEqual([]);
  });

  it.each(['en', 'zh-CN'])('renders in %s without raw keys', async (locale) => {
    renderPage(element, { route, locale });
    await act(tick); await act(tick);
    const text = document.body.textContent;
    expect(text).not.toMatch(/\bportal\.[a-z]+\.[A-Za-z]/);
    expect(text.length).toBeGreaterThan(10);
    if (locale === 'zh-CN') expect(text).toMatch(/[\u4e00-\u9fff]/);
  });
});

describe('language switch', () => {
  it('changes the text without remounting or leaving the page', async () => {
    mockFetch();
    let mounts = 0;
    const Probe = () => {
      const { t, setLocale, locale } = useI18n();
      useEffect(() => { mounts += 1; }, []);
      return <div><span data-testid="label">{t('portal.nav.overview')}</span>
        <button onClick={() => setLocale(locale === 'en' ? 'zh-CN' : 'en')}>switch</button></div>;
    };
    renderPage(<Probe />, { locale: 'en' });
    expect(screen.getByTestId('label').textContent).toBe('Overview');
    const before = window.location.href;
    fireEvent.click(screen.getByText('switch'));
    await waitFor(() => expect(screen.getByTestId('label').textContent).toBe('总览'));
    expect(mounts).toBe(1);
    expect(window.location.href).toBe(before);
    expect(window.localStorage.getItem('portal.locale')).toBe('zh-CN');
  });

  it('keeps the language only in the browser and never sends it to the API', async () => {
    const calls = [];
    mockFetch(ROUTES, calls);
    renderPage(<Plans />, { locale: 'zh-CN' });
    await act(tick);
    expect(JSON.stringify(calls)).not.toMatch(/zh-CN|locale|language/i);
    expect(ME()).not.toHaveProperty('locale');
  });
});
