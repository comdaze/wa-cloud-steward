// API client for /api/v1 (portal/CONTRACT.md). Adds the CSRF token to every change, and sends the
// browser to the SAML login on 401. The login target is always a same-site relative path.

let csrfToken = '';
let redirect = (url) => window.location.assign(url);

export function setCsrfToken(token) {
  csrfToken = token || '';
}

export function setRedirect(fn) {
  redirect = fn;
}

// Same rule as the backend (design 4.1 step 5): one leading slash, no scheme, no backslash.
export function safeNext(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || value.length > 512) return '/';
  if (value.includes('\\') || /[\u0000-\u001f\u007f]/.test(value) // eslint-disable-line no-control-regex
     || value.split('?')[0].includes('://')) return '/';
  if (value.startsWith('/saml/')) return '/';
  return value;
}

export function loginUrl(path) {
  return '/saml/login?next=' + encodeURIComponent(safeNext(path));
}

export class ApiError extends Error {
  constructor(status, body) {
    super((body && body.message) || 'HTTP ' + status);
    this.status = status;
    this.code = body && body.error;
    this.body = body || {};
  }
}

export function query(params) {
  const search = new URLSearchParams();
  Object.entries(params || {}).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') search.set(key, value);
  });
  const text = search.toString();
  return text ? '?' + text : '';
}

export async function request(method, path, body) {
  const headers = { Accept: 'application/json' };
  const options = { method, headers, credentials: 'same-origin' };
  if (method !== 'GET') {
    headers['X-CSRF-Token'] = csrfToken;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
  }
  const response = await fetch('/api/v1' + path, options);
  if (response.status === 401) {
    redirect(loginUrl(window.location.pathname + window.location.search));
    throw new ApiError(401, { error: 'unauthenticated' });
  }
  const text = await response.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (error) {
    data = null;
  }
  if (!response.ok) throw new ApiError(response.status, data);
  return data;
}

export const api = {
  get: (path, params) => request('GET', path + query(params)),
  post: (path, body) => request('POST', path, body === undefined ? {} : body),
  put: (path, body) => request('PUT', path, body),
  del: (path) => request('DELETE', path),
};

// Raw artifacts (reports) are fetched as text; sandboxed HTML is shown through an iframe instead.
export async function fetchText(path) {
  const response = await fetch('/api/v1' + path, { credentials: 'same-origin' });
  if (response.status === 401) {
    redirect(loginUrl(window.location.pathname));
    throw new ApiError(401, { error: 'unauthenticated' });
  }
  if (!response.ok) throw new ApiError(response.status, null);
  return response.text();
}

// Logout is POST-only and needs the CSRF token; it ends the portal session only (design 4.3).
export async function signOut() {
  const response = await fetch('/saml/logout', {
    method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' },
  });
  return response.ok;
}
