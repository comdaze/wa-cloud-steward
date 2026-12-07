"""SSRF-safe outbound HTTP (design 5.3 and 4.1).

``PinnedTransport`` resolves the host itself, checks every returned address, connects to the checked IP and keeps the
original host name for TLS (SNI and certificate verification) and the Host header. That closes the DNS rebinding gap
between "check" and "connect". Redirects are never followed by the transport.
"""

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

import httpx

DEFAULT_PORTS = (443,)

_ALWAYS_BLOCKED = [ipaddress.ip_network(n) for n in (
    '127.0.0.0/8', '::1/128', '169.254.0.0/16', 'fe80::/10', 'fd00:ec2::254/128', '0.0.0.0/8', '::/128')]
_PUBLIC_MODE_BLOCKED = _ALWAYS_BLOCKED + [ipaddress.ip_network(n) for n in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7', '64:ff9b::/96', '64:ff9b:1::/48',
    '192.0.0.0/24', '192.0.2.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4',
    '240.0.0.0/4', 'ff00::/8', '2001:db8::/32')]


class EndpointError(Exception):
    """``category`` is one of the selftest failure classes (design 5.2); ``detail`` never carries a response body."""

    def __init__(self, category: str, detail: str = ''):
        super().__init__(category if not detail else '{}: {}'.format(category, detail))
        self.category = category


@dataclass(frozen=True)
class EndpointPolicy:
    allowed_ports: Sequence[int] = DEFAULT_PORTS
    allowed_cidrs: Sequence[str] = field(default_factory=tuple)  # ModelEndpointAllowedCidrs (internal mode)

    @classmethod
    def from_env(cls, env) -> 'EndpointPolicy':
        ports = [int(p) for p in str(env.get('MODEL_ENDPOINT_ALLOWED_PORTS', '443')).split(',') if p.strip()]
        cidrs = tuple(c.strip() for c in str(env.get('MODEL_ENDPOINT_ALLOWED_CIDRS', '')).split(',') if c.strip())
        for cidr in cidrs:
            ipaddress.ip_network(cidr)  # fail fast on a bad deployment parameter
        return cls(allowed_ports=tuple(ports) or DEFAULT_PORTS, allowed_cidrs=cidrs)


def normalize_address(address: str):
    ip = ipaddress.ip_address(address.split('%')[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped  # ::ffff:a.b.c.d is checked as a.b.c.d
    return ip


def check_address(address: str, policy: EndpointPolicy = EndpointPolicy()) -> None:
    try:
        ip = normalize_address(address)
    except ValueError:
        raise EndpointError('blocked_address', 'not an IP address')
    if any(ip in net for net in _ALWAYS_BLOCKED):
        raise EndpointError('blocked_address')
    if policy.allowed_cidrs and any(ip in ipaddress.ip_network(c) for c in policy.allowed_cidrs):
        return  # explicit internal-mode allow; loopback, link-local and metadata were refused above
    if any(ip in net for net in _PUBLIC_MODE_BLOCKED) or not ip.is_global:
        raise EndpointError('blocked_address')


def validate_url(url: str, policy: EndpointPolicy = EndpointPolicy(),
                 allowed_hosts: Optional[Iterable[str]] = None) -> Tuple[str, int]:
    """Return (host, port) of an acceptable https URL, or raise ``EndpointError('blocked_address')``."""
    parts = urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password:
        raise EndpointError('blocked_address', 'only https URLs without credentials')
    try:
        port = parts.port or 443
    except ValueError:
        raise EndpointError('blocked_address', 'bad port')
    if port not in policy.allowed_ports:
        raise EndpointError('blocked_address', 'port not allowed')
    host = parts.hostname.lower().rstrip('.')
    if allowed_hosts is not None and host not in {h.lower() for h in allowed_hosts}:
        raise EndpointError('blocked_address', 'host not allowed')
    return host, port


Resolver = Callable[[str, int], List[str]]


def system_resolver(host: str, port: int) -> List[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except socket.gaierror as exc:
        raise EndpointError('dns_failed', str(exc.args[0]) if exc.args else '')


def resolve_checked(host: str, port: int, policy: EndpointPolicy, resolver: Resolver = system_resolver) -> List[str]:
    """Resolve and require every returned address to pass (a mixed answer is refused, not filtered)."""
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        addresses = resolver(host, port)
    if not addresses:
        raise EndpointError('dns_failed', 'no addresses')
    for address in addresses:
        check_address(address, policy)
    return addresses


class PinnedTransport(httpx.AsyncBaseTransport):
    """Async httpx transport that connects to a checked IP while TLS still uses the original host name."""

    def __init__(self, policy: EndpointPolicy = EndpointPolicy(), resolver: Resolver = system_resolver,
                 inner: Optional[httpx.AsyncBaseTransport] = None, allowed_hosts: Optional[Iterable[str]] = None,
                 allow_redirect_responses: bool = False):
        self.policy = policy
        self.resolver = resolver
        self.inner = inner or httpx.AsyncHTTPTransport(retries=0)
        self.allowed_hosts = None if allowed_hosts is None else tuple(allowed_hosts)
        self.allow_redirect_responses = allow_redirect_responses

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host, port = validate_url(str(request.url), self.policy, self.allowed_hosts)
        address = resolve_checked(host, port, self.policy, self.resolver)[0]
        literal = '[{}]'.format(address) if ':' in address else address
        netloc = literal if port == 443 else '{}:{}'.format(literal, port)
        parts = urlsplit(str(request.url))
        pinned = httpx.Request(
            request.method, urlunsplit((parts.scheme, netloc, parts.path, parts.query, '')),
            headers=request.headers, stream=request.stream,  # Host stays the original name
            extensions={**request.extensions, 'sni_hostname': host})
        response = await self.inner.handle_async_request(pinned)
        if 300 <= response.status_code < 400 and not self.allow_redirect_responses:
            await response.aclose()
            raise EndpointError('http_status {}'.format(response.status_code), 'redirects are not followed')
        return response

    async def aclose(self) -> None:
        await self.inner.aclose()


def classify_exception(exc: BaseException) -> str:
    """Map a client exception to a selftest category without echoing any response content."""
    chain, seen = [], set()
    current = exc
    while current is not None and id(current) not in seen:
        chain.append(current)
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    for item in chain:
        if isinstance(item, EndpointError):
            return item.category
    for item in chain:
        status = getattr(item, 'status_code', None)
        if isinstance(status, int):
            return 'http_status {}'.format(status)
    for item in chain:
        name = type(item).__name__.lower()
        if 'timeout' in name or isinstance(item, TimeoutError):
            return 'connect_timeout'
    for item in chain:
        text = (type(item).__name__ + str(item)).lower()
        if 'ssl' in text or 'certificate' in text or 'tls' in text:
            return 'tls_error'
    for item in chain:
        if isinstance(item, (httpx.ConnectError, ConnectionError, OSError)):
            return 'connect_error'
    return 'bad_response'
