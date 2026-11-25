"""Output encoding for values that reach the HTML reports.

Resource identifiers, check values, GuardDuty findings, workbook cells and
suppression entries come from the scanned account or from operator input, so
they are escaped before they are concatenated into HTML.
"""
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
