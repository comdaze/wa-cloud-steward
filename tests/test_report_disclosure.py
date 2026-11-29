"""
Report paths that hid missing data or trusted unvalidated input
(AWS Security Agent scan-6962d4fb):
- f-b47f82b9: a Trusted Advisor pillar that failed was shown as zero findings
  with no coverage gap, and list_recommendations was not paged.
- f-8a5647a1: the Trusted Advisor file cache was trusted without ownership,
  symlink, account, version or payload-age checks.
- f-583e6d26: TAPageBuilder wrote Trusted Advisor text into CPTA.html unescaped.
- f-f5d5a664: a checkpoint value JSON could not encode (a Glue datetime) made
  Evaluator.run raise after the checks had finished, dropping the resource.
- f-e33c6d54: the fallback api-full.json writer emitted no suppression or
  coverage-gap disclosure.
"""
import ast
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils.Config import Config  # noqa: E402
from utils.Checkpoint import Checkpoint  # noqa: E402
from utils import ServiceAvailability  # noqa: E402
from utils.CustomPage.Pages.TA.TA import TA  # noqa: E402
from utils.CustomPage.Pages.TA.TAPageBuilder import TAPageBuilder  # noqa: E402
from utils.SummaryReport import build_summary  # noqa: E402
import utils.OutputGenerator as OutputGenerator  # noqa: E402
from services.Evaluator import Evaluator  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCOUNT = '111122223333'


# --- Trusted Advisor pillars ---------------------------------------------------

def _ta_client(failing=(), pages=None):
    pages = pages or {}

    def list_recommendations(**kwargs):
        if 'maxResults' in kwargs:
            return {'recommendationSummaries': []}
        pillar = kwargs['pillar']
        if pillar in failing:
            raise RuntimeError('ThrottlingException: rate exceeded')
        return pages.get((pillar, kwargs.get('nextToken')), {'recommendationSummaries': []})

    client = MagicMock()
    client.list_recommendations.side_effect = list_recommendations
    client.get_recommendation.return_value = {'recommendation': {'description': 'd'}}
    return client


def _recommendation(name, errors):
    return {'arn': 'arn:' + name, 'name': name, 'status': 'error', 'awsServices': ['s3'],
            'resourcesAggregates': {'errorCount': errors, 'warningCount': 0, 'okCount': 0}}


@pytest.fixture
def gaps(monkeypatch):
    recorded = []
    monkeypatch.setattr(ServiceAvailability, 'record_gap', lambda *a, **k: recorded.append((a, k)))
    return recorded


def test_failed_pillar_is_a_gap_not_zero_findings(gaps):
    ta = TA()
    data = ta._build_with_trustedadvisor_api(_ta_client(failing={'security'}))
    assert 'SECURITY' not in data
    assert data['PERFORMANCE'][2] == {'Error': 0, 'Warning': 0, 'OK': 0}
    assert 'ThrottlingException' in ta.failedPillars['SECURITY']
    assert any('security' in args[0] for args, _ in gaps)
    ta.taFindings = data
    printed = json.loads(ta.printInfo('ta'))
    assert printed['pillars']['SECURITY']['error'].startswith('Not evaluated')
    assert 'error' not in printed['pillars']['PERFORMANCE']


def test_pillar_recommendations_are_paged(gaps):
    pages = {
        ('security', None): {'recommendationSummaries': [_recommendation('a', 1)], 'nextToken': 'n1'},
        ('security', 'n1'): {'recommendationSummaries': [_recommendation('b', 2)]},
    }
    data = TA()._build_with_trustedadvisor_api(_ta_client(pages=pages))
    assert data['SECURITY'][2]['Error'] == 3
    assert gaps == []


# --- Trusted Advisor file cache ---------------------------------------------------

def _write_cache(path, **overrides):
    payload = {
        'version': TA.CACHE_VERSION,
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'account_id': ACCOUNT,
        'taFindings': {'SECURITY': [[], ['Services'], {'Error': 0, 'Warning': 0, 'OK': 0}]},
        'taError': '',
    }
    payload.update(overrides)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding='utf-8')
    os.chmod(path, 0o600)
    return path


def test_valid_cache_is_used(tmp_path):
    path = _write_cache(tmp_path / ACCOUNT / '__ta.json')
    ta = TA()
    assert ta._load_from_cache(str(path), ACCOUNT) is True
    assert 'SECURITY' in ta.taFindings


@pytest.mark.parametrize('overrides', [
    {'account_id': '444455556666'},
    {'version': '1.0'},
    {'timestamp': (datetime.now(timezone.utc) - timedelta(hours=5)).isoformat()},
    {'timestamp': 'not-a-date'},
    {'taFindings': {'SECURITY': '<script>'}},
])
def test_cache_for_another_account_format_or_age_is_ignored(tmp_path, overrides):
    path = _write_cache(tmp_path / ACCOUNT / '__ta.json', **overrides)
    os.utime(path)  # a fresh mtime must not make an old payload valid
    assert TA()._load_from_cache(str(path), ACCOUNT) is False


def test_group_writable_or_symlinked_cache_is_ignored(tmp_path):
    path = _write_cache(tmp_path / ACCOUNT / '__ta.json')
    os.chmod(path, 0o666)
    assert TA()._load_from_cache(str(path), ACCOUNT) is False
    real = _write_cache(tmp_path / 'elsewhere.json')
    link = tmp_path / 'other' / '__ta.json'
    link.parent.mkdir()
    link.symlink_to(real)
    assert TA()._load_from_cache(str(link), ACCOUNT) is False


def test_save_replaces_a_planted_symlink(tmp_path):
    target = tmp_path / 'victim.txt'
    target.write_text('keep', encoding='utf-8')
    path = tmp_path / 'cache' / ACCOUNT / '__ta.json'
    path.parent.mkdir(parents=True)
    path.symlink_to(target)
    ta = TA()
    ta.taFindings = {'SECURITY': [[], ['Services'], {'Error': 0, 'Warning': 0, 'OK': 0}]}
    ta._save_to_cache(str(path), ACCOUNT, ['us-east-1'])
    assert target.read_text(encoding='utf-8') == 'keep'
    assert not path.is_symlink()
    assert (path.parent.stat().st_mode & 0o777) == 0o700
    assert TA()._load_from_cache(str(path), ACCOUNT) is True


# --- Trusted Advisor HTML ---------------------------------------------------------

PAYLOAD = '<img src=x onerror=alert(1)>'


def _builder(**data):
    builder = TAPageBuilder.__new__(TAPageBuilder)
    builder.data = SimpleNamespace(**{'taError': '', 'taFindings': {}, 'failedPillars': {}, **data})
    builder.hasError = bool(builder.data.taError)
    return builder


def test_ta_error_text_is_escaped():
    html = ''.join(_builder(taError=PAYLOAD).buildContentSummary_customPage())
    assert '<img' not in html and '&lt;img' in html


def test_ta_failed_pillars_are_listed():
    html = ''.join(_builder(failedPillars={'SECURITY': PAYLOAD}).buildContentSummary_customPage())
    assert 'SECURITY' in html and '<img' not in html


def test_ta_table_cells_are_escaped_but_keep_the_status_badge():
    row = ['s3' + PAYLOAD,
           "<span class='badge badge-danger'>ERROR</span> Bucket " + PAYLOAD + " <i>(Source: trustedadvisor_api)</i>",
           '1', '0', '0', '2026-01-01 UTC',
           'Alert<br><b>Criteria</b>' + PAYLOAD]
    head = ['Services', 'Findings', '# Error', '# Warning', '# OK', 'Last Updated' + PAYLOAD]
    html = _builder().formatOutput('SECURITY', head, [row])
    assert '<img' not in html
    assert "<span class='badge badge-danger'>ERROR</span> Bucket &lt;img" in html
    assert '<i>(Source: trustedadvisor_api)</i>' in html
    assert 'Alert<br><b>Criteria</b>&lt;img' in html


def test_ta_forged_badge_markup_is_escaped():
    row = ['s3', "<span class='badge badge-danger' onclick='x'>ERROR</span> n", '1', '0', '0', 'u', 'd']
    html = _builder().formatOutput('SECURITY', ['a', 'b', 'c', 'd', 'e', 'f'], [row])
    assert "onclick='x'>" not in html


# --- Checkpoint serialisation --------------------------------------------------------

def test_checkpoint_accepts_values_json_cannot_encode(tmp_path, monkeypatch):
    monkeypatch.setattr(Checkpoint, '_itemFilePath', staticmethod(lambda *a: str(tmp_path / 'glue.jsonl')))
    Checkpoint._cache.pop(str(tmp_path / 'glue.jsonl'), None)
    when = datetime(2026, 1, 1, tzinfo=timezone.utc)
    Checkpoint.markDone(ACCOUNT, 'glue', 'us-east-1', 'ConnectionDriver', 'c1',
                        {'SslEnabled': [-1, 'off']}, {'creationTime': when})
    record = json.loads((tmp_path / 'glue.jsonl').read_text(encoding='utf-8'))
    assert record['results'] == {'SslEnabled': [-1, 'off']}
    assert record['info']['creationTime'] == str(when)


class _Driver(Evaluator):
    def __init__(self):
        super().__init__()
        self._resourceName = 'r1'

    def _checkSomething(self):
        self.results['Something'] = [-1, 'bad']


class _FakeService:
    pass


def test_a_failed_checkpoint_write_keeps_the_results(monkeypatch):
    monkeypatch.setattr(Checkpoint, 'isDone', staticmethod(lambda *a: False))

    def broken(*args):
        raise TypeError('Object of type datetime is not JSON serializable')

    monkeypatch.setattr(Checkpoint, 'markDone', staticmethod(broken))
    Config.set('scanned__fakeservice', {'resources': 0, 'rules': 0, 'exceptions': 0})
    Config.set('_FakeService::rules', [])
    Config.set('_Driver::methods', [])
    driver = _Driver()
    driver.run(_FakeService)
    assert driver.results == {'Something': [-1, 'bad']}


# --- api-full.json disclosure ----------------------------------------------------------

def test_scan_metadata_carries_suppressions_and_gaps(monkeypatch):
    gap = {'service': 's3', 'feature': 'S3 Macie check', 'reason': 'not offered'}
    monkeypatch.setattr(Config, 'get', staticmethod(
        lambda key, default=None: {'COVERAGE_GAPS': [gap]}.get(key, default)))
    meta = OutputGenerator.scanMetadata(ACCOUNT, ['cn-north-1'])
    assert meta['accountId'] == ACCOUNT
    assert meta['coverage_gaps'] == [gap]
    assert meta['suppressions'] == {'serviceLevelSuppressions': [], 'resourceSuppressions': []}


def test_fallback_writer_adds_metadata_before_writing_api_full():
    tree = ast.parse((ROOT / 'Screener.py').read_text(encoding='utf-8'))
    method = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'generateScreenerOutput')
    source = ast.unparse(method)
    assert "apiResultArray['__metadata'] = scanMetadata(" in source
    assert source.index("apiResultArray['__metadata']") < source.index('/api-full.json')


def test_summary_without_metadata_says_disclosure_is_unknown():
    catalog = json.loads((ROOT / 'frameworks/WA/catalog.json').read_text(encoding='utf-8'))
    without = build_summary({}, catalog, generated_at='2026-01-01T00:00:00Z')
    assert any('no __metadata' in item for item in without['limitations'])
    with_meta = build_summary({'__metadata': {'accountId': ACCOUNT, 'regions': []}}, catalog,
                              generated_at='2026-01-01T00:00:00Z')
    assert not any('no __metadata' in item for item in with_meta['limitations'])


def test_fallback_ta_json_marks_failed_pillars(tmp_path, monkeypatch):
    # f-76d2b4b4: generateTAData built ta.json from taFindings only.
    import Screener as screener_module

    def fake_build(self):
        self.taFindings = {'PERFORMANCE': [[], ['Services'], {'Error': 0, 'Warning': 0, 'OK': 0}]}
        self.taError = ''
        self.failedPillars = {'SECURITY': 'ThrottlingException'}

    monkeypatch.setattr(TA, 'build', fake_build)
    screener_module.Screener.generateTAData(str(tmp_path))
    data = json.loads((tmp_path / 'ta.json').read_text(encoding='utf-8'))
    assert data['pillars']['SECURITY']['error'] == 'Not evaluated: ThrottlingException'
    assert 'error' not in data['pillars']['PERFORMANCE']


# Security Agent scan-6962d4fb LOW: an unavailable findings list read as "0 active findings".
def test_findings_extraction_failures_carry_an_error(tmp_path, monkeypatch):
    generator = OutputGenerator.OutputGenerator.__new__(OutputGenerator.OutputGenerator)
    generator.html_folder = str(tmp_path)
    missing = generator._extract_findings_from_excel()
    assert missing['findings'] == [] and 'workItem.xlsx' in missing['error']
    (tmp_path / 'workItem.xlsx').write_bytes(b'not a workbook')
    broken = generator._extract_findings_from_excel()
    assert broken['findings'] == [] and broken['error'].startswith('Findings extraction failed')
