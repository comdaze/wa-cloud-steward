import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Pagination from '@cloudscape-design/components/pagination';
import Table from '@cloudscape-design/components/table';
import Header from '@cloudscape-design/components/header';
import Box from '@cloudscape-design/components/box';
import { useI18n } from '../i18n/I18nProvider';

export const MeContext = createContext(null);
export const useMe = () => useContext(MeContext);

// Controls are hidden by permission; the backend enforces the same matrix (design 4.4).
export function useCan(permission) {
  const me = useMe();
  return Boolean(me && me.permissions && me.permissions.includes(permission));
}

export function useLoad(loader, deps) {
  const [state, setState] = useState({ loading: true, data: null, error: null });
  const run = useCallback(() => {
    setState((previous) => ({ ...previous, loading: true, error: null }));
    return loader().then(
      (data) => setState({ loading: false, data, error: null }),
      (error) => setState({ loading: false, data: null, error }),
    );
  }, deps);
  useEffect(() => { run(); }, [run]);
  return { ...state, reload: run };
}

export function ErrorAlert({ error }) {
  const { t } = useI18n();
  if (!error) return null;
  const known = error.code ? t('portal.error.' + error.code) : '';
  const text = known && known !== 'portal.error.' + error.code ? known : error.message;
  return <Alert type="error" header={t('portal.error.title')}>{text}</Alert>;
}

export function Time({ value }) {
  const { formatDateTime } = useI18n();
  const { text, utc } = formatDateTime(value);
  return <time dateTime={utc} title={utc}>{text}</time>;
}

export function Num({ value }) {
  const { formatNumber } = useI18n();
  return <span>{formatNumber(value)}</span>;
}

// Table with server-side paging: a stack of cursors gives "previous"; the next cursor comes from the API.
export function ServerTable({ columns, load, deps, header, filter, empty, variant = 'container', trackBy }) {
  const { t } = useI18n();
  const [cursors, setCursors] = useState([null]);
  const [pageIndex, setPageIndex] = useState(1);
  const [result, setResult] = useState({ loading: true, items: [], next: null, error: null });
  const depsKey = JSON.stringify(deps || []);
  useEffect(() => { setCursors([null]); setPageIndex(1); }, [depsKey]);
  const cursor = cursors[pageIndex - 1];
  useEffect(() => {
    let live = true;
    setResult((previous) => ({ ...previous, loading: true, error: null }));
    load(cursor).then(
      (data) => live && setResult({ loading: false, items: data.items || [], next: data.next_cursor, error: null }),
      (error) => live && setResult({ loading: false, items: [], next: null, error }),
    );
    return () => { live = false; };
  }, [cursor, depsKey]);
  const pages = cursors.length + (result.next ? 1 : 0);
  const change = ({ detail }) => {
    const index = detail.currentPageIndex;
    if (index > cursors.length && result.next) setCursors([...cursors, result.next]);
    setPageIndex(index);
  };
  return (
    <>
      <ErrorAlert error={result.error} />
      <Table
        variant={variant}
        columnDefinitions={columns}
        items={result.items}
        loading={result.loading}
        loadingText={t('portal.loading')}
        trackBy={trackBy}
        header={header}
        filter={filter}
        empty={<Box textAlign="center" color="inherit">{empty || t('portal.empty')}</Box>}
        pagination={<Pagination currentPageIndex={pageIndex} pagesCount={pages} openEnd={Boolean(result.next)}
          onChange={change} ariaLabels={{
            nextPageLabel: t('portal.pagination.next'), previousPageLabel: t('portal.pagination.previous'),
            pageLabel: (n) => t('portal.pagination.page', { n }),
          }} />}
      />
    </>
  );
}

export function PageHeader({ title, description, actions, counter }) {
  return <Header variant="h1" description={description} actions={actions} counter={counter}>{title}</Header>;
}
