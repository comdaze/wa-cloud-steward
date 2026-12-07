// Reports (design 6.2): sandboxed single-file HTML, artifact downloads, safe Markdown.
import React, { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import ReactMarkdown from 'react-markdown';
import rehypeSanitize from 'rehype-sanitize';
import Box from '@cloudscape-design/components/box';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Tabs from '@cloudscape-design/components/tabs';
import { useI18n } from '../../i18n/I18nProvider';
import { fetchText } from '../api';
import { ErrorAlert, PageHeader, useCan } from '../common';

const ARTIFACTS = ['summary-report.json', 'summary-report.md', 'summary-report.zh-CN.md', 'remediation-report.json',
  'remediation-report.md', 'remediation-report.zh-CN.md', 'api-full.json', 'api-evaluation.json', 'report.zip'];
const SAFE_LINK = /^(https?:\/\/|\/|#|\.\/|\.\.\/)/i;

// Markdown comes from scan results (resource names, tags) and is untrusted: no raw HTML, no images,
// links limited to http, https and relative paths, external links get rel=noopener noreferrer.
export function SafeMarkdown({ children }) {
  return (
    <ReactMarkdown
      rehypePlugins={[rehypeSanitize]}
      skipHtml
      disallowedElements={['img', 'script', 'iframe', 'style']}
      unwrapDisallowed
      urlTransform={(url) => (SAFE_LINK.test(url) ? url : '')}
      components={{
        a: ({ href, children: label }) => (href
          ? <a href={href} target="_blank" rel="noopener noreferrer">{label}</a>
          : <span>{label}</span>),
      }}
    >
      {children}
    </ReactMarkdown>
  );
}

function MarkdownReport({ path }) {
  const [state, setState] = useState({ text: null, error: null });
  useEffect(() => {
    let live = true;
    fetchText(path).then((text) => live && setState({ text, error: null }), (error) => live && setState({ text: null, error }));
    return () => { live = false; };
  }, [path]);
  return (<>
    <ErrorAlert error={state.error} />
    {state.text !== null && <SafeMarkdown>{state.text}</SafeMarkdown>}
  </>);
}

export function ReportPage() {
  const { t, locale } = useI18n();
  const { runId, accountId } = useParams();
  const operator = useCan('scan_log');
  const base = '/api/v1/reports/' + runId + '/' + accountId + '/';
  const markdownName = locale === 'zh-CN' ? 'summary-report.zh-CN.md' : 'summary-report.md';
  const files = operator ? [...ARTIFACTS, 'scan.log'] : ARTIFACTS;
  return (
    <SpaceBetween size="l">
      <PageHeader title={t('portal.reports.title')} description={runId + ' / ' + accountId} />
      <Tabs tabs={[
        { id: 'html', label: t('portal.reports.html'), content: (
          // sandbox without allow-same-origin: the report cannot read the portal's cookies or API
          <iframe title={t('portal.reports.html')} src={base + 'html'} sandbox="allow-scripts"
            style={{ width: '100%', height: '70vh', border: '1px solid #d5dbdb' }} />) },
        { id: 'md', label: t('portal.reports.summary'), content: <Container><MarkdownReport path={'/reports/' + runId + '/' + accountId + '/' + markdownName} /></Container> },
        { id: 'files', label: t('portal.reports.files'), content: (
          <Container header={<Header variant="h2">{t('portal.reports.files')}</Header>}>
            <ul>{files.map((name) => <li key={name}><a href={base + name}>{name}</a></li>)}</ul>
            <Box color="text-status-inactive">{t('portal.reports.zipHint')}</Box>
          </Container>) },
      ]} />
    </SpaceBetween>
  );
}
