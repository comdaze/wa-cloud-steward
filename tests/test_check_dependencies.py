import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'skills' / 'aws-service-screener' / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import check_dependencies as check  # noqa: E402


def test_node_engine_range_matches_package_json_semantics():
    engines = '^20.19.0 || >=22.12.0'
    assert check.satisfies_node_range((20, 19, 0), engines)
    assert check.satisfies_node_range((20, 20, 1), engines)
    assert not check.satisfies_node_range((20, 18, 9), engines)
    assert not check.satisfies_node_range((21, 7, 0), engines)
    assert not check.satisfies_node_range((22, 11, 0), engines)
    assert check.satisfies_node_range((22, 12, 0), engines)
    assert check.satisfies_node_range((26, 13, 0), engines)


def test_missing_node_fails_only_when_cloudscape_is_required(monkeypatch):
    monkeypatch.setattr(check.shutil, 'which', lambda name: None)
    required = check.Report()
    check.check_cloudscape(required, ROOT, required=True, build=False)
    assert required.items[0]['status'] == 'FAIL' and '--no-cloudscape' in required.items[0]['fix']
    optional = check.Report()
    check.check_cloudscape(optional, ROOT, required=False, build=False)
    assert optional.items[0]['status'] == 'INFO' and not optional.failed()


def test_old_node_is_reported_with_the_supported_range(monkeypatch):
    monkeypatch.setattr(check.shutil, 'which', lambda name: '/usr/bin/' + name)
    monkeypatch.setattr(check, 'run', lambda command, cwd=None, timeout=60: (0, 'v22.11.0\n'))
    report = check.Report()
    check.check_cloudscape(report, ROOT, required=True, build=False)
    assert report.items[0]['status'] == 'FAIL'
    assert '^20.19.0 || >=22.12.0' in report.items[0]['detail']


def test_package_probe_reports_missing_and_outdated_requirements(tmp_path):
    requirements = tmp_path / 'requirements.txt'
    requirements.write_text('pytest>=1.0\nsurely-not-installed-package>=1.0\n# comment\n-e .\n', encoding='utf-8')
    code, output = check.run([sys.executable, '-c', check.PACKAGE_PROBE, str(requirements)])
    assert code == 0, output
    probe = json.loads(output.strip().splitlines()[-1])
    status = {item['name']: item['ok'] for item in probe['packages']}
    assert status == {'pytest': True, 'surely-not-installed-package': False}


def test_report_renders_fix_hints_and_readiness():
    report = check.Report()
    report.add('core', 'Python packages', 'FAIL', 'boto3>=1.35 (installed: missing)', 'pip install -r requirements.txt')
    report.add('optional', 'git', 'INFO', 'not found')
    text = check.render(report)
    assert 'fix: pip install -r requirements.txt' in text
    assert 'Result: NOT READY (1 failed, 0 warnings)' in text
