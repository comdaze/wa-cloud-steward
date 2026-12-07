"""Shared pieces of the MCP server: input types, result shaping and size limits (design 4.1, 4.2)."""

import json
import os
import sys
from pathlib import Path
from typing import Annotated, Optional

from fastmcp.exceptions import ToolError
from fastmcp.tools import ToolResult
from mcp.types import TextContent
from pydantic import Field

HERE = Path(__file__).resolve().parent

# `monitor` is packaged at the zip root; in a checkout it lives in src/shared.
try:
    import monitor  # noqa: F401
except ImportError:  # pragma: no cover - depends on the layout
    sys.path.insert(0, str(HERE.parent / 'src' / 'shared'))

from monitor.common import (  # noqa: E402
    ACCOUNT_PATTERN, FINDING_STATUSES, PLAN_ID_PATTERN, REGION_PATTERN, RETENTION_DAYS_DETAIL, RUN_ID_PATTERN,
    iso, parse_iso, utc_now)

READ_ONLY = {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False}
DEFAULT_LIMIT = 50
MAX_LIMIT = 200
DEFAULT_MAX_RESULT_BYTES = 64 * 1024
REPORT_RETENTION_DAYS = 31  # runs/ lifecycle rule of the phase 1 bucket

SEVERITIES = ('H', 'M', 'L', 'I')
PILLARS = ('cost', 'fnd', 'ops', 'perf', 'rel', 'sec', 'sus')
LANGUAGES = ('en', 'zh-CN')
EXCEPTION_STATUSES = ('pending', 'active', 'rejected', 'expired')

# Strict parameter types: JSON Schema patterns/enums reach the client, pydantic enforces them.
AccountId = Annotated[str, Field(pattern=ACCOUNT_PATTERN.pattern, description='12-digit AWS account ID')]
RegionName = Annotated[str, Field(pattern=REGION_PATTERN.pattern, max_length=32, description='AWS Region, e.g. cn-north-1')]
PlanId = Annotated[str, Field(pattern=PLAN_ID_PATTERN.pattern, description='Monitoring plan ID')]
RunId = Annotated[str, Field(pattern=RUN_ID_PATTERN.pattern, description='Run ID, e.g. 20261207T000000000000Z-0123abcd')]
Scope = Annotated[str, Field(pattern=r'^(ORG|OU#ou-[a-z0-9-]{4,32}|ACCT#\d{12})$',
                             description='ORG, OU#<ou id> or ACCT#<account id>')]
FindingId = Annotated[str, Field(pattern=r'^[0-9a-f]{64}$', description='Finding ID (SHA-256 hex)')]
ServiceName = Annotated[str, Field(pattern=r'^[a-z0-9]{1,40}$', description='Service key, e.g. ec2')]
CheckId = Annotated[str, Field(pattern=r'^[A-Za-z0-9_.-]{1,128}$', description='Check ID, e.g. EC2NewGen')]
EntryId = Annotated[str, Field(pattern=r'^R-\d{3,6}$', description='Remediation entry, valid only within one run')]
BpId = Annotated[str, Field(pattern=r'^[A-Z]{2,5}\d{2}-BP\d{2}$', description='Well-Architected best practice ID')]
Cursor = Annotated[Optional[str], Field(max_length=4096, description='Opaque cursor from the previous page')]
Limit = Annotated[int, Field(ge=1, le=MAX_LIMIT, description='Page size (default 50, at most 200)')]
IsoTime = Annotated[Optional[str], Field(pattern=r'^\d{4}-\d{2}-\d{2}(T[0-9:.]+Z?)?$', max_length=40,
                                        description='ISO-8601 UTC time or date')]
Severity = Annotated[Optional[str], Field(pattern='^[HMLI]$', description='H, M, L or I')]
FindingStatus = Annotated[Optional[str], Field(pattern='^(' + '|'.join(FINDING_STATUSES) + ')$')]
Language = Annotated[str, Field(pattern='^(en|zh-CN)$')]
Pillar = Annotated[str, Field(pattern='^(' + '|'.join(PILLARS) + ')$',
                              description='Well-Architected area: cost, fnd, ops, perf, rel, sec or sus')]


class ToolFailure(ToolError):
    """Raised for a rejected request (bad cursor, mismatched selectors); shown to the model as a tool error."""


def max_result_bytes():
    try:
        return max(1024, int(os.environ.get('MAX_RESULT_BYTES', DEFAULT_MAX_RESULT_BYTES)))
    except ValueError:
        return DEFAULT_MAX_RESULT_BYTES


def size_of(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(',', ':'), default=str).encode('utf-8'))


def fit_rows(rows, wrap, limit_bytes=None):
    """Keep the longest prefix of ``rows`` whose ``wrap(prefix)`` serializes within the byte limit.

    Always keeps at least one row (a single oversize row is returned as is rather than looping forever)."""
    limit_bytes = limit_bytes or max_result_bytes()
    if size_of(wrap(rows)) <= limit_bytes:
        return rows
    low, high = 1, len(rows)  # binary search on the prefix length
    while low < high:
        middle = (low + high + 1) // 2
        if size_of(wrap(rows[:middle])) <= limit_bytes:
            low = middle
        else:
            high = middle - 1
    return rows[:max(low, 1)]


def parse_time(value, default=None):
    """Normalize a date or datetime to the ISO form of ``monitor.common.iso``."""
    if not value:
        return default
    try:
        parsed = parse_iso(value)
    except ValueError:
        raise ToolFailure('invalid time: {}'.format(value))
    return iso(parsed)


def report_expiry(run, now=None):
    """The run's report expiry (4.1): ``(expired, expired_at_iso)`` from ``started_at`` plus 31 days."""
    from datetime import timedelta
    started = parse_iso(run.get('started_at'))
    if started is None:
        return False, None
    expires = started + timedelta(days=REPORT_RETENTION_DAYS)
    return (now or utc_now()) > expires, iso(expires)


def detail_available(started_at, now=None):
    """Observations and reports are kept 31 days; older trend points carry only counts."""
    from datetime import timedelta
    started = parse_iso(started_at)
    return bool(started and (now or utc_now()) - started <= timedelta(days=RETENTION_DAYS_DETAIL))


def respond(data, summary):
    """Structured content plus one short text line (the long form is the structured part)."""
    return ToolResult(content=[TextContent(type='text', text=summary)], structured_content=data)


CURSOR_PLACEHOLDER = 'x' * 420  # room for the next_cursor when sizing a page


class Deps:
    """What the tools need: the store, the cursor codec, the check index path and a clock."""

    def __init__(self, store, codec, check_index_path=None, clock=utc_now):
        self.store, self.codec, self.check_index_path, self.clock = store, codec, check_index_path, clock

    def position(self, tool, params, cursor):
        """Decode ``cursor`` for this query (None for the first page)."""
        return self.codec.decode(cursor, tool, params) if cursor else None

    def cursor(self, tool, params, position):
        return self.codec.encode(tool, params, position) if position else None

    def offset(self, tool, params, cursor):
        position = self.position(tool, params, cursor)
        if position is None:
            return 0
        if not isinstance(position, dict) or not isinstance(position.get('o'), int) or position['o'] < 0:
            raise ToolFailure('invalid cursor')
        return position['o']

    def offset_page(self, tool, params, items, cursor, limit, field, base=None):
        """Page an in-memory list: ``{**base, field: rows, 'next_cursor': str | None}``, rows byte-limited."""
        start = self.offset(tool, params, cursor)
        window = items[start:start + (limit or DEFAULT_LIMIT)]
        base = dict(base or {})
        rows = fit_rows(window, lambda part: dict(base, **{field: part, 'next_cursor': CURSOR_PLACEHOLDER}))
        end = start + len(rows)
        base[field] = rows
        base['next_cursor'] = self.cursor(tool, params, {'o': end}) if end < len(items) else None
        return base


def warn(event, **fields):
    """One JSON line on stdout (CloudWatch Logs), same channel as the audit lines."""
    print(json.dumps(dict(fields, event=event, level='WARN', ts=iso(utc_now())), sort_keys=True, default=str),
          flush=True)
