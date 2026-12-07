import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import { I18nProvider as CloudscapeI18nProvider } from '@cloudscape-design/components/i18n';
import enMessages from '@cloudscape-design/components/i18n/messages/all.en';
import zhMessages from '@cloudscape-design/components/i18n/messages/all.zh-CN';
import {
  CATALOGS, LOCALES, STORAGE_KEY, detectLocale, formatDateTime, formatNumber, makeT, storedLocale,
} from './index';

const defaultValue = {
  locale: 'en',
  t: makeT(CATALOGS.en),
  setLocale: () => {},
  formatDateTime: (value) => formatDateTime(value, 'en'),
  formatNumber: (value) => formatNumber(value, 'en'),
};

// Without a provider (single-run report tests, embedded use) everything renders in English.
const I18nContext = createContext(defaultValue);

export function useI18n() {
  return useContext(I18nContext);
}

// `catalogs` replaces the built-in catalogs (the pseudo-locale test passes en-XA).
export function I18nProvider({ children, initialLocale, catalogs }) {
  const [locale, setLocaleState] = useState(() => initialLocale || storedLocale() || detectLocale());
  const source = catalogs || CATALOGS;
  const setLocale = useCallback((next) => {
    if (!LOCALES.includes(next)) return;
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch (error) {
      // Storage can be blocked; the choice then lasts for this page view only.
    }
    setLocaleState(next);
  }, []);
  const value = useMemo(() => ({
    locale,
    t: makeT(source[locale] || source.en),
    setLocale,
    formatDateTime: (date) => formatDateTime(date, locale),
    formatNumber: (number) => formatNumber(number, locale),
  }), [locale, source, setLocale]);
  return (
    <I18nContext.Provider value={value}>
      <CloudscapeI18nProvider messages={[locale === 'zh-CN' ? zhMessages : enMessages]} locale={locale}>
        {children}
      </CloudscapeI18nProvider>
    </I18nContext.Provider>
  );
}
