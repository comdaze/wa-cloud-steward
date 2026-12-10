"""Untrusted-text wrapping (design 3.5, "input wrapping").

Text that an account user or a web page controls (resource names, tags, descriptions, finding details,
documentation bodies) is wrapped in ``<untrusted source="...">...</untrusted>`` before it reaches the model.
This lowers the chance that injected instructions are followed. It is not a security boundary: the boundary is the
absence of write tools and the fixed template library (design 3.5, 6.4).
"""

import re
import unicodedata
from typing import Any, Iterable

FIELD_MAX_CHARS = 256
# Tool-result keys whose values come from the member account. Aligned with the phase 2 result fields (mcp/tools):
# ``resource`` (query_findings rows, get_finding_history state, list_exceptions), ``reason`` (observations and
# exceptions), ``affected_resources`` (read_remediation_report), ``content`` / ``markdown`` (read_summary_report
# pages) and ``error`` (get_run and list_runs rows: scan and Batch error text, which can quote AWS error messages
# naming member-account resources). The wrapper is applied to every string under these keys at any depth, and to
# any key in extra_keys.
ACCOUNT_TEXT_KEYS = frozenset({
    'resource', 'resources', 'resource_id', 'resource_name', 'name', 'tags', 'tag', 'description', 'detail', 'details',
    'message', 'reason', 'content', 'markdown', 'comment', 'comments', 'title_detail', 'quote', 'evidence', 'value', 'values', 'affected_resources',
    'error',
})
# Report pages are long by design (phase 2 read_summary_report); cutting them at 256 characters would make them unreadable.
# Error text is kept whole too: the MCP server already cuts it (300 characters per account, 500 for a run).
LONG_TEXT_KEYS = frozenset({'content', 'markdown', 'error'})
LONG_TEXT_MAX_CHARS = 20000
# Removed before the tag escape: control (Cc), format (Cf: bidi controls, zero-width characters, soft hyphen, BOM,
# tag characters) and line/paragraph separators. A format character inside "</untrusted>" would otherwise hide the
# tag from _TAG while the model may still read it as a tag.
_INVISIBLE = frozenset({'Cc', 'Cf', 'Zl', 'Zp'})
_KEPT = frozenset('\t\n\r')
_TAG = re.compile(r'<\s*(/?)\s*untrusted', re.IGNORECASE)
_SOURCE_BAD = re.compile(r'[^A-Za-z0-9_.:/#-]')


class _Wrapped(str):
    """A string returned by ``wrap``. Only these count as already wrapped: text from a tool result that merely looks
    wrapped (a member account can name a resource ``<untrusted source="x">...</untrusted>``) is wrapped again."""

    __slots__ = ()


def _strip_invisible(text: str) -> str:
    return ''.join(ch for ch in text if ch in _KEPT or unicodedata.category(ch) not in _INVISIBLE)


def sanitize(text: str, max_chars: int = FIELD_MAX_CHARS) -> str:
    """Strip control, format (bidi, zero-width) and separator characters, escape any untrusted tag, cut to ``max_chars``."""
    text = _strip_invisible(str(text))
    truncated = len(text) > max_chars
    text = text[:max_chars]
    text = _TAG.sub(lambda m: '&lt;' + m.group(1) + 'untrusted', text)
    return text + ('…[truncated]' if truncated else '')


def wrap(text: Any, source: str, max_chars: int = FIELD_MAX_CHARS) -> str:
    safe_source = _SOURCE_BAD.sub('_', source)[:80]
    return _Wrapped('<untrusted source="{}">{}</untrusted>'.format(safe_source, sanitize(text, max_chars)))


def is_wrapped(text: Any) -> bool:
    """True only for a value ``wrap`` returned in this process; never decided from what the text looks like."""
    return isinstance(text, _Wrapped)


def wrap_tool_result(value: Any, source: str, extra_keys: Iterable[str] = (), _inside: int = 0) -> Any:
    """Return a copy of a tool result with account-controlled strings wrapped.

    Idempotent for its own output (``read_more`` re-wraps stored parts): a value ``wrap`` produced is kept as it is,
    and any other string is wrapped, however it looks. ``_inside`` is 0 outside an untrusted container, else the
    character limit of the enclosing key."""
    keys = ACCOUNT_TEXT_KEYS | frozenset(extra_keys)
    if isinstance(value, str):
        return value if (not _inside or is_wrapped(value)) else wrap(value, source, _inside)
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            # Dict keys under an untrusted container (tag keys) are text too.
            new_key = wrap(key, source) if _inside and isinstance(key, str) and not is_wrapped(key) else key
            limit = _inside or ((LONG_TEXT_MAX_CHARS if key in LONG_TEXT_KEYS else FIELD_MAX_CHARS) if key in keys else 0)
            out[new_key] = wrap_tool_result(item, source, extra_keys, limit)
        return out
    if isinstance(value, (list, tuple)):
        return [wrap_tool_result(item, source, extra_keys, _inside) for item in value]
    return value
