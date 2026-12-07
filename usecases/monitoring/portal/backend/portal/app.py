"""FastAPI application: SAML login, sessions, security middleware and the SPA (design 3, 4).

API routes live in ``api.py`` and are mounted under ``/api/v1``.
"""

import hashlib
import hmac
import logging
import os
from datetime import timedelta
from html import escape
from urllib.parse import parse_qs

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response

from . import api
from .audit_core import iso, parse_iso
from .roles import IdentityError, UnknownUser, permissions_for, roles_from_groups
from .saml import SamlError, safe_next
from .security import CSRF_EXEMPT, HOST_EXEMPT, MUTATING, client_ip, has_body, host_of, origin_ok, security_headers

LOGGER = logging.getLogger('portal')
SESSION_COOKIE = '__Host-portal_session'
LOGIN_COOKIE = '__Host-portal_login'


class ApiError(Exception):
    def __init__(self, status, code, message='', **extra):
        super().__init__(message or code)
        self.status, self.code, self.message, self.extra = status, code, message or code, extra


class Principal:
    def __init__(self, session, ctx):
        self.session = session
        self.user_id = session['user_id']
        self.display_name = session.get('display_name') or session.get('user_name') or ''
        self.roles = session['roles']
        self.permissions = permissions_for(self.roles)
        self.csrf = session['csrf_token']
        self.group_ids = session.get('group_ids', [])
        self.ctx = ctx


def audit_ctx(request, session=None):
    ctx = {'ip': client_ip(request), 'user_agent': request.headers.get('user-agent', '')}
    if session:
        ctx['actor'] = session.get('user_id')
        ctx['session'] = hashlib.sha256(session['session_id'].encode()).hexdigest()[:16]
    return ctx


def _page(title, message, status):
    body = ('<!doctype html><html lang="en"><meta charset="utf-8"><title>{t}</title><body style="font-family:sans-serif;'
            'max-width:40em;margin:4em auto"><h1>{t}</h1><p>{m}</p></body></html>').format(t=escape(title), m=message)
    return Response(body, status_code=status, media_type='text/html')


def create_app(deps):
    settings = deps.settings
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.deps = deps

    # ---- middleware ----
    @app.middleware('http')
    async def guard(request: Request, call_next):
        path = request.url.path
        if path not in HOST_EXEMPT:
            if host_of(request) != settings.domain:
                return security_headers(JSONResponse({'error': 'bad_host', 'message': 'unexpected Host'}, 403))
            if request.method in MUTATING and path not in CSRF_EXEMPT:
                if not origin_ok(request, settings.origin):
                    return security_headers(JSONResponse({'error': 'bad_origin', 'message': 'cross-origin request'}, 403))
                if has_body(request) and not request.headers.get('content-type', '').lower().startswith('application/json'):
                    return security_headers(JSONResponse({'error': 'unsupported_media_type',
                                                          'message': 'application/json only'}, 415))
        response = await call_next(request)
        return security_headers(response)

    @app.exception_handler(ApiError)
    async def api_error(request, error):
        return JSONResponse(dict({'error': error.code, 'message': error.message}, **error.extra), error.status)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        return JSONResponse({'error': 'invalid_request', 'message': 'invalid request'}, 400)

    # ---- authentication dependencies ----
    def principal(request: Request):
        session_id = request.cookies.get(SESSION_COOKIE)
        session, reason = deps.sessions.get(session_id)
        if session is None:
            raise ApiError(401, 'unauthenticated', 'sign in required')
        if reason == 'expired':
            deps.audit.single('session_expired', dict(audit_ctx(request), actor=session['user_id']))
            raise ApiError(401, 'session_expired', 'session expired')
        session['session_id'] = session_id
        refresh_roles(session)
        deps.sessions.touch(session)
        if request.method in MUTATING and request.url.path not in CSRF_EXEMPT:
            if not hmac.compare_digest(request.headers.get('x-csrf-token', ''), session['csrf_token']):
                raise ApiError(403, 'csrf', 'missing or invalid CSRF token')
        return Principal(session, audit_ctx(request, session))

    def refresh_roles(session):
        """Re-read group membership every interval; fail closed (design 4.2)."""
        interval = timedelta(minutes=settings.roles_refresh_minutes)
        age = deps.sessions.clock() - parse_iso(session['roles_checked_at'])
        if age < interval:
            return
        try:
            user_id = deps.directory.user_id(session['user_name'])
            groups = deps.directory.group_ids(user_id)
            roles = roles_from_groups(groups, deps.mapping.get())
        except UnknownUser:
            deps.sessions.delete(session['session_id'])
            raise ApiError(403, 'no_permission', 'user no longer exists')
        except Exception as error:  # Identity Store error, throttling, timeout, mapping read failure
            LOGGER.warning('role refresh failed: %s', type(error).__name__)
            if age >= 2 * interval:
                raise ApiError(403, 'no_permission', 'roles could not be refreshed')
            raise ApiError(503, 'roles_unavailable', 'roles could not be refreshed, retry shortly')
        if user_id != session['user_id'] or not roles:
            deps.sessions.delete(session['session_id'])
            raise ApiError(403, 'no_permission', 'no permission')
        deps.sessions.update_roles(session, roles, groups)

    app.state.principal = principal
    api.mount(app, deps, principal, ApiError)

    # ---- unauthenticated ----
    @app.get('/healthz')
    def healthz():
        return {'status': 'ok'}

    @app.get('/saml/metadata')
    def metadata():
        return Response(deps.saml.metadata_xml(), media_type='application/samlmetadata+xml')

    @app.get('/saml/login')
    def login(request: Request, next: str = '/'):
        ip = client_ip(request)
        if not deps.limiter.allow(ip):
            return _page('Too many requests', 'Try again in a minute.', 429)
        request_id = deps.saml.new_request_id()
        binding = os.urandom(24).hex()
        deps.sessions.put_authn(request_id, safe_next(next), binding)
        response = RedirectResponse(deps.saml.login_redirect(request_id), status_code=302)
        response.set_cookie(LOGIN_COOKIE, binding, max_age=600, secure=True, httponly=True, samesite='none', path='/')
        return response

    @app.post('/saml/acs')
    async def acs(request: Request):
        ip = client_ip(request)
        ctx = audit_ctx(request)
        if not deps.limiter.allow(ip):
            return _page('Too many requests', 'Try again in a minute.', 429)
        form = parse_qs((await request.body())[:1024 * 1024].decode('utf-8', 'replace'))
        saml_response = (form.get('SAMLResponse') or [''])[0]
        relay = (form.get('RelayState') or [''])[0]

        def denied(reason, status=403):
            deps.limiter.fail(ip)
            deps.audit.single('login_denied', ctx, result='denied', details={'reason': reason})
            return _page('Sign-in failed / 登录失败', 'Start again from the portal address. / 请从门户地址重新登录。', status)

        try:
            claims = deps.saml.verify(saml_response, relay)
        except SamlError as error:
            LOGGER.warning('saml rejected: %s', error)
            return denied('saml_invalid')
        state = deps.sessions.consume_authn(relay, request.cookies.get(LOGIN_COOKIE))
        if state is None:
            return denied('login_state')
        if not deps.sessions.mark_assertion(claims.assertion_id):
            return denied('replay')
        try:
            user_id = deps.directory.user_id(claims.name_id)
            groups = deps.directory.group_ids(user_id)
            roles = roles_from_groups(groups, deps.mapping.get())
        except UnknownUser:
            return denied('unknown_user')
        except Exception as error:
            LOGGER.error('identity store failed at login: %s', type(error).__name__)
            return _page('Temporarily unavailable / 暂时不可用', 'Try again shortly. / 请稍后重试。', 503)
        if not roles:
            deps.audit.single('login_denied', dict(ctx, actor=user_id), result='denied', details={'reason': 'no_role'})
            response = _page('No permission / 没有权限', 'Your account is not in any portal group. / 您的账号不在任何门户用户组中。', 403)
            response.delete_cookie(LOGIN_COOKIE, path='/', secure=True, httponly=True, samesite='none')
            return response
        # A new session ID is issued; nothing from before the login is reused (session fixation).
        session_id, _ = deps.sessions.create(user_id, claims.name_id, claims.name or claims.email or claims.name_id,
                                            roles, groups)
        deps.audit.single('login', dict(ctx, actor=user_id, session=hashlib.sha256(session_id.encode()).hexdigest()[:16]))
        response = RedirectResponse(state.get('next') or '/', status_code=303)
        response.set_cookie(SESSION_COOKIE, session_id, secure=True, httponly=True, samesite='lax', path='/')
        response.delete_cookie(LOGIN_COOKIE, path='/', secure=True, httponly=True, samesite='none')
        return response

    @app.post('/saml/logout')
    def logout(request: Request):
        session_id = request.cookies.get(SESSION_COOKIE)
        session, _ = deps.sessions.get(session_id)
        if session is not None:
            session['session_id'] = session_id
            if not hmac.compare_digest(request.headers.get('x-csrf-token', ''), session['csrf_token']):
                raise ApiError(403, 'csrf', 'missing or invalid CSRF token')
            deps.sessions.delete(session_id)
            deps.audit.single('logout', audit_ctx(request, session))
        link = ''
        if settings.access_portal_url:
            link = ' <a href="{}">Access portal / 访问门户</a>'.format(escape(settings.access_portal_url, quote=True))
        response = _page('Signed out of the portal / 已退出门户',
                         'Your IAM Identity Center sign-in is still active; sign out in the access portal to leave '
                         'completely. / Identity Center 登录仍有效，需要完全退出请在访问门户中退出。' + link, 200)
        response.delete_cookie(SESSION_COOKIE, path='/', secure=True, httponly=True, samesite='lax')
        return response

    # ---- SPA ----
    @app.get('/{path:path}', include_in_schema=False)
    def spa(request: Request, path: str):
        if path.startswith(('api/', 'saml/')):
            return JSONResponse({'error': 'not_found', 'message': 'not found'}, 404)
        root = os.path.realpath(settings.static_dir)
        candidate = os.path.realpath(os.path.join(root, path))
        if path and candidate.startswith(root + os.sep) and os.path.isfile(candidate) \
                and os.path.basename(candidate) != 'index.html':
            return FileResponse(candidate)
        session, reason = deps.sessions.get(request.cookies.get(SESSION_COOKIE))
        if session is None or reason:
            from urllib.parse import quote
            target = request.url.path + ('?' + request.url.query if request.url.query else '')
            return RedirectResponse('/saml/login?next=' + quote(safe_next(target), safe='/'), status_code=302)
        index = os.path.join(root, 'index.html')
        if not os.path.isfile(index):
            return JSONResponse({'error': 'not_found', 'message': 'frontend not built'}, 404)
        return FileResponse(index)

    return app


def app_from_env():  # uvicorn --factory portal.app:app_from_env
    from .deps import build_deps
    from .reports import clean_leftovers
    clean_leftovers()
    return create_app(build_deps())
