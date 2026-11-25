"""Output encoding for values that reach the HTML reports.

Resource identifiers, check values, GuardDuty findings, workbook cells and
suppression entries come from the scanned account or from operator input, so
they are escaped before they are concatenated into HTML.
"""
import json
import re
from html import escape

# Drivers format multi-line check values with <br> and occasionally <b>; these
# attribute-free tags are restored after escaping so the reports keep their layout.
_CHECK_VALUE_TAGS = re.compile(r'&lt;(/?b|br\s*/?)&gt;', re.IGNORECASE)


def escapeHtml(value):
    """Escape a value for HTML text or a quoted attribute. None becomes ''."""
    return escape('' if value is None else str(value), quote=True)


def escapeCheckValue(value):
    """Escape a check's observed value but keep its <br> and <b> line formatting."""
    return _CHECK_VALUE_TAGS.sub(lambda match: '<' + match.group(1) + '>', escapeHtml(value))


def script_safe_json(value):
    """JSON for an inline <script>: <, >, & and line separators are \\u-escaped, so a
    string such as "</script><img onerror=...>" stays data and cannot close the element."""
    text = json.dumps(value, separators=(',', ':'))
    for char, escaped in (('<', '\\u003c'), ('>', '\\u003e'), ('&', '\\u0026'),
                          ('\u2028', '\\u2028'), ('\u2029', '\\u2029')):
        text = text.replace(char, escaped)
    return text
