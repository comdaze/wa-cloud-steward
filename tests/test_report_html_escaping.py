"""
Scanned-account values must reach the HTML reports escaped (Security Agent
finding f-9395cfa0, stored XSS in the AdminLTE report, and f-a0ff26bf for the
framework data shared with the Cloudscape report).

A resource name such as an EC2 key pair or CloudWatch alarm can contain
arbitrary characters, so every identifier, check value, GuardDuty finding,
workbook cell and suppression entry is HTML-escaped. The <br>/<b> markup that
drivers use to lay out multi-line check values is kept.
"""
import os
import sys

import openpyxl
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.HtmlEscape import escapeHtml, escapeCheckValue  # noqa: E402
from services.PageBuilder import PageBuilder  # noqa: E402
from services.guardduty.GuarddutypageBuilder import GuarddutypageBuilder  # noqa: E402
from frameworks.Framework import Framework  # noqa: E402
from utils.CustomPage.Pages.Findings.FindingsPageBuilder import FindingsPageBuilder  # noqa: E402

PAYLOAD = "x'><img src=x onerror=alert(1)>"
IDENTIFIER = 'KeyPair::' + PAYLOAD


def _assert_no_live_markup(html):
    assert PAYLOAD not in html
    assert '<img' not in html
    assert '&lt;img src=x onerror=alert(1)&gt;' in html


class _Reporter:
    def __init__(self, detail):
        self._detail = detail

    def getDetail(self):
        return self._detail


def test_escape_helpers():
    assert escapeHtml(None) == ''
    assert escapeHtml("<a href='x'>") == '&lt;a href=&#x27;x&#x27;&gt;'
    value = 'Recommended: >50<br>Current: <b>5</b><br/><script>x</script> <region>'
    assert escapeCheckValue(value) == (
        'Recommended: &gt;50<br>Current: <b>5</b><br/>&lt;script&gt;x&lt;/script&gt; &lt;region&gt;'
    )
    # Tags with attributes are never restored.
    assert escapeCheckValue('<b onclick=x>') == '&lt;b onclick=x&gt;'


def test_summary_card_escapes_identifier_in_link_and_text():
    builder = PageBuilder('ec2', None)
    html = builder.generateSummaryCardContent({
        '^description': 'Unused key pairs: <b>1</b>',
        '__affectedResources': {'cn-north-1': [IDENTIFIER]},
    })
    _assert_no_live_markup(html)
    # Repo-authored description markup is unchanged.
    assert 'Unused key pairs: <b>1</b>' in html
    assert "href='#ec2-KeyPair::x&#x27;&gt;&lt;img" in html


def test_detail_table_escapes_value_and_keeps_line_breaks():
    builder = PageBuilder('ec2', None)
    html = builder.generateTable({
        'KeyPairUnused': {'criticality': 'H', 'value': 'first<br>' + PAYLOAD, 'shortDesc': 'Remove it'},
    })
    _assert_no_live_markup(html)
    assert '<td>first<br>x&#x27;&gt;' in html


def test_detail_cards_escape_identifier_in_id_and_title():
    builder = PageBuilder('ec2', _Reporter({
        'cn-north-1': {IDENTIFIER: {'KeyPairUnused': {'criticality': 'L', 'value': 1, 'shortDesc': 'x'}}},
    }))
    html = '\n'.join(builder.buildContentDetail_default())
    _assert_no_live_markup(html)
    assert "id='ec2-KeyPair::x&#x27;&gt;&lt;img" in html
    # The category badge script inserts text, not HTML.
    assert ".text(t.data('span-category'))" in ''.join(builder.js)


def test_suppression_table_escapes_operator_values():
    class Manager:
        is_loaded = True
        suppressions = {
            'service_rules': {'ec2': [PAYLOAD]},
            'resource_specific': {'ec2': {'KeyPairUnused': [IDENTIFIER]}},
        }

    html = PageBuilder('ec2', None).generateSuppressionConfigHTML(Manager())
    _assert_no_live_markup(html)


def test_guardduty_findings_list_escapes_finding_fields():
    builder = GuarddutypageBuilder.__new__(GuarddutypageBuilder)
    builder.findingsLink = {'EC2Recon': "https://example.com/'><script>"}
    html = builder._buildFindingsList('High Severity', [{
        'EC2': {'Recon': [{
            'isArchived': False, 'failResolvedAfterXDays': False, 'region': 'cn-north-1',
            'Count': 1, 'Title': 'Port probe on ' + PAYLOAD, 'days': 2, 'Id': 'abc',
        }]},
    }])
    _assert_no_live_markup(html)
    assert '<script>' not in html


def test_framework_details_escape_affected_resources():
    framework = Framework.__new__(Framework)
    checks, _links, comp = framework.formatCheckAndLinks([{
        'c': 'KeyPairUnused', 'd': 'Remove unused key pairs', 'l': '',
        'r': {'cn-north-1': [IDENTIFIER, 'KeyPair::ok']},
    }])
    assert comp == -1
    _assert_no_live_markup(checks)
    assert '<li><b>[cn-north-1]</b>KeyPair::x&#x27;&gt;&lt;img src=x onerror=alert(1)&gt;, KeyPair::ok</li>' in checks


def test_findings_page_escapes_workbook_cells():
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet.title = 'ec2'
    sheet.append(['Region', 'Check', 'Type', 'ResourceID', 'Severity', 'Status'])
    sheet.append(['cn-north-1', 'KeyPairUnused', 'S', IDENTIFIER, 'High', 'New'])
    builder = FindingsPageBuilder.__new__(FindingsPageBuilder)
    builder.wb = workbook
    html = builder.genTableHTML()
    _assert_no_live_markup(html)
