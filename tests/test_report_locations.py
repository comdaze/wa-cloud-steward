"""All launchers publish to reports/<run-id>/ with extracted HTML and a latest link."""

import json
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'skills' / 'aws-service-screener' / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import run_batch  # noqa: E402
import run_scan  # noqa: E402


def _zip(path, members):
    with zipfile.ZipFile(str(path), 'w') as bundle:
        for name, content in members.items():
            bundle.writestr(name, content)


def test_default_run_directory_is_under_reports(tmp_path):
    assert run_batch.run_directory(tmp_path, 'run-1') == tmp_path / 'reports' / 'run-1'
    assert run_batch.run_directory(tmp_path, 'run-1', str(tmp_path / 'elsewhere')) == tmp_path / 'elsewhere'


def test_latest_link_moves_to_newest_run(tmp_path):
    first = tmp_path / 'reports' / 'run-1'
    second = tmp_path / 'reports' / 'run-2'
    first.mkdir(parents=True)
    second.mkdir()
    run_batch.update_latest_link(first)
    run_batch.update_latest_link(second)
    latest = tmp_path / 'reports' / 'latest'
    assert latest.is_symlink() and latest.resolve() == second.resolve()
    # Runs written elsewhere do not touch reports/latest.
    assert run_batch.update_latest_link(tmp_path / 'custom') is None


def test_extract_report_adds_entry_page_and_keeps_relative_layout(tmp_path):
    archive = tmp_path / 'report.zip'
    _zip(archive, {
        'aws/111122223333/index.html': '<html>dashboard</html>',
        'aws/111122223333/ec2.html': '<link href="../res/app.css">',
        'aws/res/app.css': 'body{}',
    })
    entry = run_batch.extract_report(archive, tmp_path / 'html', '111122223333')
    assert entry == tmp_path / 'html' / 'index.html'
    assert 'aws/111122223333/index.html' in entry.read_text()
    assert (tmp_path / 'html' / 'aws' / 'res' / 'app.css').is_file()


def test_extract_report_rejects_paths_outside_destination(tmp_path):
    archive = tmp_path / 'evil.zip'
    _zip(archive, {'../escape.txt': 'x', 'aws/111122223333/index.html': ''})
    with pytest.raises(RuntimeError, match='unsafe path'):
        run_batch.extract_report(archive, tmp_path / 'html', '111122223333')
    assert not (tmp_path / 'escape.txt').exists()


def test_scan_command_omits_profile_for_default_credentials():
    row = {
        'profile': '', 'regions': ['cn-north-1'], 'services': [], 'frameworks': [],
        'worker_counts': None, 'beta': True, 'disable_custom_pages': False, 'parallel': True,
    }
    command = run_batch.build_scan_command(row, Path('run_scan.py'))
    assert '--profile' not in command
    assert '--parallel' in command and '--beta' in command


def test_single_scan_publishes_a_run_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(run_batch, 'resolve_identity', lambda profile, region, python, environment=None: {
        'account_id': '111122223333', 'arn_partition': 'aws-cn',
    })
    captured = {}

    def fake_run_account(row, root, launcher, python_executable, output_dir, environment=None):
        captured.update(row=row, output_dir=output_dir)
        account_dir = output_dir / row['output_name']
        (account_dir / 'html').mkdir(parents=True)
        (account_dir / 'html' / 'index.html').write_text('<html></html>')
        result = run_batch.initial_result(row)
        result.update(status='SUCCEEDED', html_index=str(account_dir / 'html' / 'index.html'))
        return result

    monkeypatch.setattr(run_batch, 'run_account', fake_run_account)

    class Args:
        profile = 'bjs'
        regions = 'cn-north-1,cn-northwest-1'
        services = 'ec2,s3'
        frameworks = None
        worker_counts = 2
        beta = False
        no_cloudscape = False
        disable_custom_pages = False
        parallel = False
        output_dir = None

    assert run_scan.run_published_scan(Args, tmp_path, '/python') == 0
    row = captured['row']
    assert row['cloudscape'] is True and row['beta'] is False
    assert row['output_name'] == '111122223333-bjs'
    assert row['services'] == ['ec2', 's3'] and row['partition'] == 'aws-cn'
    run_dir = captured['output_dir']
    assert run_dir.parent == tmp_path / 'reports'
    summary = json.loads((run_dir / 'run-summary.json').read_text())
    assert summary['schema_version'] == 'service-screener.run-summary.v1'
    assert summary['execution']['source'] == 'single'
    assert (tmp_path / 'reports' / 'latest').resolve() == run_dir.resolve()
    assert '[111122223333-bjs/html/index.html](111122223333-bjs/html/index.html)' in (run_dir / 'run-summary.md').read_text()


def test_single_scan_rejects_partition_mismatch(tmp_path, monkeypatch):
    monkeypatch.setattr(run_batch, 'resolve_identity', lambda *args, **kwargs: {
        'account_id': '111122223333', 'arn_partition': 'aws',
    })

    class Args:
        profile = None
        regions = 'cn-north-1'
        services = frameworks = worker_counts = output_dir = None
        beta = disable_custom_pages = parallel = no_cloudscape = False

    with pytest.raises(SystemExit, match='partition aws'):
        run_scan.run_published_scan(Args, tmp_path, '/python')
    assert not (tmp_path / 'reports').exists()


def test_cloudscape_option_defaults_to_beta_for_main_py():
    from utils.OutputGenerator import cloudscape_enabled
    assert cloudscape_enabled(None, False) is False   # upstream: no --beta, no Cloudscape
    assert cloudscape_enabled(None, True) is True     # upstream: --beta implies Cloudscape
    assert cloudscape_enabled('1', False) is True     # launchers pass it explicitly
    assert cloudscape_enabled('0', True) is False     # beta features without Cloudscape


def test_manifest_cloudscape_column_defaults_on_and_can_be_disabled(tmp_path):
    manifest = tmp_path / 'accounts.csv'
    manifest.write_text(
        'profile,account_id,partition,regions,cloudscape,beta\n'
        'a,111122223333,aws-cn,cn-north-1,,false\n'
        'b,444455556666,aws-cn,cn-north-1,false,true\n', encoding='utf-8')
    first, second = run_batch.load_manifest(manifest)
    assert (first['cloudscape'], first['beta']) == (True, False)
    assert (second['cloudscape'], second['beta']) == (False, True)
    assert '--no-cloudscape' not in run_batch.build_scan_command(first, Path('run_scan.py'))
    command = run_batch.build_scan_command(second, Path('run_scan.py'))
    assert '--no-cloudscape' in command and '--beta' in command


def test_example_manifests_enable_cloudscape_without_beta():
    assets = SCRIPTS.parent / 'assets'
    rows = run_batch.load_manifest(assets / 'accounts.example.csv')
    assert [row['cloudscape'] for row in rows] == [True, False]
    assert not any(row['beta'] for row in rows)


def test_report_ui_flags_missing_cloudscape_only_when_requested(tmp_path):
    account_dir = tmp_path / 'acct'
    account_dir.mkdir()
    (account_dir / 'index.html').write_text('<html></html>')
    (account_dir / 'report-ui.json').write_text(json.dumps({'cloudscape': False}))
    assert run_batch.read_report_ui(account_dir, {'cloudscape': True})['cloudscape_requested'] is True
    assert run_batch.read_report_ui(account_dir, {'cloudscape': False})['cloudscape_requested'] is False
    assert run_batch.report_ui_label({'report_ui': {'cloudscape': False, 'cloudscape_requested': True}}) == \
        'AdminLTE only (Cloudscape failed)'
