"""Response headers, request checks and rate limiting (design 4.3)."""

import time
from collections import defaultdict, deque

GLOBAL_CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
              "font-src 'self'; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; "
              "frame-ancestors 'none'")
MUTATING = ('POST', 'PUT', 'DELETE', 'PATCH')
CSRF_EXEMPT = ('/saml/acs',)
HOST_EXEMPT = ('/healthz',)


def security_headers(response):
    headers = response.headers
    headers.setdefault('Content-Security-Policy', GLOBAL_CSP)
    headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    headers.setdefault('X-Content-Type-Options', 'nosniff')
    headers.setdefault('Referrer-Policy', 'same-origin')
    headers.setdefault('Cache-Control', 'no-store')
    return response


def client_ip(request):
    """The last X-Forwarded-For item is the one the ALB appended (the task SG admits only the ALB)."""
    forwarded = request.headers.get('x-forwarded-for')
    if forwarded:
        return forwarded.split(',')[-1].strip()
    return request.client.host if request.client else ''


def host_of(request):
    return request.headers.get('host', '').split(':')[0].lower()


def origin_ok(request, origin):
    value = request.headers.get('origin')
    if value is None:
        referer = request.headers.get('referer', '')
        value = referer.split('/', 3)[:3]
        value = '/'.join(value) if len(value) == 3 else ''
    return value == origin


def has_body(request):
    length = request.headers.get('content-length')
    return (length not in (None, '0')) or 'transfer-encoding' in request.headers


class RateLimiter:
    """Per source IP sliding window; in memory, per task (shortcut: not shared across tasks,
    use a DynamoDB counter when PortalDesiredCount > 1 needs a hard limit)."""

    def __init__(self, per_minute=20, failures=10, failure_window=300, clock=time.monotonic):
        self.per_minute, self.max_failures, self.failure_window, self.clock = per_minute, failures, failure_window, clock
        self.hits = defaultdict(deque)
        self.failed = defaultdict(deque)

    def _trim(self, queue, window):
        now = self.clock()
        while queue and now - queue[0] > window:
            queue.popleft()

    def allow(self, ip):
        hits, failed = self.hits[ip], self.failed[ip]
        self._trim(hits, 60)
        self._trim(failed, self.failure_window)
        if len(hits) >= self.per_minute or len(failed) >= self.max_failures:
            return False
        hits.append(self.clock())
        return True

    def fail(self, ip):
        self.failed[ip].append(self.clock())
