// Message catalogs, lookup and locale detection (design 8.1). No React here: tests and the lint
// scripts import this file directly.
import en from './en.json';
import zhCN from './zh-CN.json';

export const LOCALES = ['en', 'zh-CN'];
export const STORAGE_KEY = 'portal.locale';
export const CATALOGS = { en, 'zh-CN': zhCN };

// First visit: the first browser language wins; zh* selects Chinese, anything else English.
export function detectLocale(languages) {
  const list = languages || (typeof navigator !== 'undefined' ? navigator.languages || [navigator.language] : []);
  const first = (list || []).find(Boolean) || 'en';
  return String(first).toLowerCase().startsWith('zh') ? 'zh-CN' : 'en';
}

export function storedLocale() {
  try {
    const value = window.localStorage.getItem(STORAGE_KEY);
    return LOCALES.includes(value) ? value : null;
  } catch (error) {
    return null;
  }
}

export function interpolate(template, params) {
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name) => (name in params ? String(params[name]) : match));
}

// Missing keys fall back to English, then to the key itself so a gap is visible rather than blank.
export function makeT(catalog, fallback = en) {
  return (key, params) => {
    const template = catalog[key] ?? fallback[key] ?? key;
    return interpolate(template, params);
  };
}

// en-XA: every message wrapped in markers and lengthened. A visible string without markers was not
// translated through t() (design 8.3).
export const PSEUDO_OPEN = '\u27E6';
export const PSEUDO_CLOSE = '\u27E7';
export function pseudoCatalog(source = en) {
  const out = {};
  Object.keys(source).forEach((key) => {
    out[key] = PSEUDO_OPEN + source[key] + '~~' + PSEUDO_CLOSE;
  });
  return out;
}

const dateCache = {};
export function formatDateTime(value, locale) {
  if (!value) return { text: '', utc: '' };
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return { text: String(value), utc: String(value) };
  const key = locale;
  dateCache[key] = dateCache[key] || new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' });
  return { text: dateCache[key].format(date), utc: date.toISOString() };
}

export function formatNumber(value, locale) {
  if (value === null || value === undefined || value === '') return '';
  return new Intl.NumberFormat(locale).format(value);
}
