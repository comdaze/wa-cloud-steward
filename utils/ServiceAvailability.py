"""Fast detection of AWS endpoints that do not exist in the scanned partition/Region.

AWS China and other partitions do not offer every service or feature. Calling
a missing regional endpoint makes botocore retry connection errors with
backoff, which costs minutes per service. Some checks then treat the missing
data as a finding, for example "no Bedrock guardrails". AWS publishes DNS names
only for endpoints that exist, so a DNS lookup of the client's resolved
endpoint tells us quickly and reliably that a service is absent.

The lookup is skipped when an HTTPS proxy is configured, because local DNS may
not resolve public names in that setup; callers then fall back to handling
EndpointConnectionError as before.

Checks that cannot run record a coverage gap instead of a pass or a failure.
Screener drains the gaps after each service and writes them beside the service
results. The summary report then lists every unexecuted check.
"""

import os
import socket
from urllib.parse import urlparse

from utils.Config import Config

PROXY_VARIABLES = ('HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy')
_DEFINITIVE_DNS_ERRORS = {
    code for code in (getattr(socket, 'EAI_NONAME', None), getattr(socket, 'EAI_NODATA', None))
    if code is not None
}

_endpoint_cache = {}
_gaps = []


def endpoint_host(client):
    try:
        return urlparse(client.meta.endpoint_url).hostname
    except AttributeError:
        return None


def is_endpoint_available(client):
    """Return False only when the client's endpoint hostname definitively does not exist."""
    if client is None:
        return False
    if any(os.environ.get(variable) for variable in PROXY_VARIABLES):
        return True
    host = endpoint_host(client)
    if not host:
        return True
    if host not in _endpoint_cache:
        try:
            socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            _endpoint_cache[host] = True
        except socket.gaierror as error:
            # Temporary resolver failures must not hide a service that exists.
            _endpoint_cache[host] = error.errno not in _DEFINITIVE_DNS_ERRORS
        except OSError:
            _endpoint_cache[host] = True
    return _endpoint_cache[host]


def record_gap(feature, reason, region=None, service=None, checks=None):
    """Record a check or feature that could not run in the current Region.

    checks: check IDs left without a result. The framework pages show those as
    not evaluated; an empty list means the affected checks are unknown, so every
    check of the service without a result is shown as possibly not evaluated.
    """
    entry = {
        'region': region or Config.get('CURRENT_REGION', ''),
        'feature': feature,
        'reason': reason,
    }
    if service:
        entry['service'] = service
    if checks is not None:
        entry['checks'] = sorted(set(checks))
    if entry not in _gaps:
        _gaps.append(entry)


def record_unavailable_endpoint(feature, client, region=None, checks=None, service=None):
    host = endpoint_host(client) or 'unknown endpoint'
    record_gap(feature, 'service endpoint {} does not exist in this partition/Region'.format(host), region,
               service=service, checks=checks)


def drain_gaps():
    """Return and clear the gaps recorded since the last drain."""
    drained = list(_gaps)
    del _gaps[:]
    return drained


def reset_cache():
    _endpoint_cache.clear()
