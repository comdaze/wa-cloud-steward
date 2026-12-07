"""Untrusted-text wrapping (design 3.5, "input wrapping").

Text that an account user or a web page controls (resource names, tags, descriptions, finding details,
documentation bodies) is wrapped in ``<untrusted source="...">...</untrusted>`` before it reaches the model.
This lowers the chance that injected instructions are followed. It is not a security boundary: the boundary is the
absence of write tools and the fixed template library (design 3.5, 6.4).
"""

import re
from typing import Any, Iterable

FIELD_MAX_CHARS = 256
# Tool-result keys whose values come from the member account. Aligned with the phase 2 result fields (mcp/tools):
# ``resource`` (query_findings rows, get_finding_history state, list_exceptions), ``reason`` (observations and
# exceptions), ``affected_resources`` (read_remediation_report) and ``content`` / ``markdown`` (read_summary_report
# pages). The wrapper is applied to every string under these keys at any depth, and to any key in extra_keys.
ACCOUNT_TEXT_KEYS = frozenset({
    'resource', 'resources', 'resource_id', 'resource_name', 'name', 'tags', 'tag', 'description', 'detail', 'details',
    'message', 'reason', 'content', 'markdown', 'comment', 'comments', 'title_detail', 'quote', 'evidence', 'value', 'values', 'affected_resources',
})
# Report pages are long by design (phase 2 read_summary_report); cutting them at 256 characters would make them unreadable.
LONG_TEXT_KEYS = frozenset({'content', 'markdown'})
LONG_TEXT_MAX_CHARS = 20000
_CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2066-\u2069]')
_TAG = re.compile(r'<\s*(/?)\s*untrusted', re.IGNORECASE)
_SOURCE_BAD = re.compile(r'[^A-Za-z0-9_.:/#-]')


def sanitize(text: str, max_chars: int = FIELD_MAX_CHARS) -> str:
    """Strip control and bidi characters, escape any untrusted tag, cut to ``max_chars``."""
    text = _CONTROL.sub('', str(text))
    truncated = len(text) > max_chars
    text = text[:max_chars]
    text = _TAG.sub(lambda m: '&lt;' + m.group(1) + 'untrusted', text)
    return text + ('…[truncated]' if truncated else '')


def wrap(text: Any, source: str, max_chars: int = FIELD_MAX_CHARS) -> str:
    safe_source = _SOURCE_BAD.sub('_', source)[:80]
    return '<untrusted source="{}">{}</untrusted>'.format(safe_source, sanitize(text, max_chars))


def is_wrapped(text: str) -> bool:
    return isinstance(text, str) and text.startswith('<untrusted source="') and text.endswith('</untrusted>')


def wrap_tool_result(value: Any, source: str, extra_keys: Iterable[str] = (), _inside: int = 0) -> Any:
    """Return a copy of a tool result with account-controlled strings wrapped (idempotent).

    ``_inside`` is 0 outside an untrusted container, else the character limit of the enclosing key."""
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
