import importlib.util
import json
import threading
import time
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / 'skills' / 'aws-service-screener' / 'scripts' / 'run_batch.py'
SPEC = importlib.util.spec_from_file_location('service_screener_run_batch', SCRIPT)
run_batch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run_batch)
SCAN_SCRIPT = ROOT / 'skills' / 'aws-service-screener' / 'scripts' / 'run_scan.py'
SCAN_SPEC = importlib.util.spec_from_file_location('service_screener_run_scan', SCAN_SCRIPT)
run_scan = importlib.util.module_from_spec(SCAN_SPEC)
SCAN_SPEC.loader.exec_module(run_scan)


def _write_manifest(tmp_path, row, header=None):
    header = header or [
        'enabled', 'profile', 'account_id', 'partition', 'regions', 'services',
        'frameworks', 'beta', 'disable_custom_pages', 'worker_counts',
        'output_name', 'organization_id', 'organizational_unit', 'notes',
    ]
    path = tmp_path / 'accounts.csv'
    path.write_text(','.join(header) + '\n' + ','.join(row) + '\n', encoding='utf-8')
    return path


def test_example_manifest_has_two_enabled_china_accounts():
    rows = run_batch.load_manifest(
        ROOT / 'skills' / 'aws-service-screener' / 'assets' / 'accounts.example.csv'
    )

    assert len(rows) == 2
    assert {row['partition'] for row in rows} == {'aws-cn'}
    assert rows[0]['regions'] == ['cn-north-1', 'cn-northwest-1']
    assert rows[0]['organization_id'] == 'o-example'


def test_manifest_requires_account_partition_and_regions(tmp_path):
    path = _write_manifest(
        tmp_path,
        ['true', 'bjs', '123', 'aws', 'cn-north-1', 'DEFAULT', 'DEFAULT', 'false', 'false', '', '', '', '', ''],
    )

    with pytest.raises(ValueError, match='account_id must be 12 digits'):
        run_batch.load_manifest(path)


def test_manifest_rejects_partition_region_mismatch(tmp_path):
    path = _write_manifest(
        tmp_path,
        ['true', 'bjs', '111122223333', 'aws', 'cn-north-1', 'DEFAULT', 'DEFAULT', 'false', 'false', '', '', '', '', ''],
    )

    with pytest.raises(ValueError, match='partition does not match regions'):
        run_batch.load_manifest(path)


def test_manifest_never_contains_credentials_columns(tmp_path):
    path = _write_manifest(
        tmp_path,
        ['true', 'bjs', '111122223333', 'aws-cn', 'cn-north-1', 'DEFAULT', 'DEFAULT', 'false', 'false', '', '', '', '', ''],
        header=['enabled', 'profile', 'account_id', 'partition', 'regions', 'access_key'],
    )

    with pytest.raises(ValueError, match='forbidden credential columns'):
        run_batch.load_manifest(path)


def test_scan_command_preserves_declared_scope():
    row = {
        'profile': 'bjs',
        'regions': ['cn-north-1', 'cn-northwest-1'],
        'services': ['ec2', 's3'],
        'frameworks': ['WA'],
        'worker_counts': 2,
        'beta': True,
        'disable_custom_pages': True,
    }
    command = run_batch.build_scan_command(row, Path('/repo/run_scan.py'))

    assert command[1] == '/repo/run_scan.py'
    assert command[command.index('--profile') + 1] == 'bjs'
    assert command[command.index('--regions') + 1] == 'cn-north-1,cn-northwest-1'
    assert command[command.index('--services') + 1] == 'ec2,s3'
    assert command[command.index('--frameworks') + 1] == 'WA'
    assert '--acknowledge-empty-marker-stack' in command


@pytest.mark.parametrize('credential_header', [
    'aws_secret_access_key', 'SecretAccessKey', 'AWS_SESSION_TOKEN', 'external_id'
])
def test_manifest_rejects_credential_header_variants(tmp_path, credential_header):
    path = tmp_path / 'accounts.csv'
    path.write_text(
        'profile,account_id,partition,regions,{}\n'.format(credential_header)
        + 'bjs,111122223333,aws-cn,cn-north-1,do-not-store-this\n',
        encoding='utf-8',
    )

    with pytest.raises(ValueError, match='forbidden credential columns'):
        run_batch.load_manifest(path)


def test_manifest_rejects_unknown_columns(tmp_path):
    path = tmp_path / 'accounts.csv'
    path.write_text(
        'profile,account_id,partition,regions,unexpected\n'
        'bjs,111122223333,aws-cn,cn-north-1,value\n',
        encoding='utf-8',
    )

    with pytest.raises(ValueError, match='unknown columns'):
        run_batch.load_manifest(path)


def test_batch_directory_creation_is_exclusive(tmp_path):
    output = tmp_path / 'batch'
    run_batch.create_batch_directory(output)

    with pytest.raises(RuntimeError, match='already exists'):
        run_batch.create_batch_directory(output)


def test_secure_copy_and_summary_validation_isolated(tmp_path):
    source = tmp_path / 'source.zip'
    source.write_bytes(b'report')
    destination = tmp_path / 'row' / 'report.zip'
    run_batch.secure_copy(source, destination)

    assert destination.read_bytes() == b'report'
    assert destination.stat().st_mode & 0o777 == 0o600
    summary = tmp_path / 'summary.json'
    summary.write_text(json.dumps({
        'scan': {
            'account_id': '111122223333',
            'regions': ['cn-north-1', 'cn-northwest-1'],
        }
    }))
    row = {
        'account_id': '111122223333',
        'regions': ['cn-northwest-1', 'cn-north-1'],
    }
    assert run_batch.validate_scan_summary(summary, row)['scan']['account_id'] == '111122223333'


def test_identity_verification_rejects_wrong_account(monkeypatch):
    class Completed:
        returncode = 0
        stdout = json.dumps({
            'Account': '999900001111',
            'Arn': 'arn:aws-cn:sts::999900001111:assumed-role/Scanner/session',
        })

    monkeypatch.setattr(run_batch.subprocess, 'run', lambda *args, **kwargs: Completed())
    row = {
        'profile': 'bjs',
        'account_id': '111122223333',
        'partition': 'aws-cn',
        'regions': ['cn-north-1'],
    }

    with pytest.raises(RuntimeError, match='resolved to account'):
        run_batch.verify_identity(row, '/path/to/python')


def _write_report_zip(path, account_id):
    import zipfile
    with zipfile.ZipFile(str(path), 'w') as bundle:
        bundle.writestr('aws/{}/index.html'.format(account_id), '<html>{}</html>'.format(account_id))
        bundle.writestr('aws/res/app.css', 'body{}')


def _batch_row(index):
    return {
        'profile': 'profile-{}'.format(index),
        'account_id': '{:012d}'.format(index),
        'partition': 'aws-cn',
        'regions': ['cn-north-1'],
        'organization_id': '',
        'organizational_unit': '',
        'output_name': 'account-{}'.format(index),
        'services': [],
        'frameworks': [],
        'worker_counts': None,
        'beta': False,
        'disable_custom_pages': False,
    }


def test_scan_work_directory_isolates_mutable_paths(tmp_path):
    work_directory = tmp_path / 'account-work'

    run_scan.prepare_work_directory(ROOT, work_directory, cloudscape=True)

    assert (work_directory / 'services').is_symlink()
    assert (work_directory / 'frameworks').is_symlink()
    assert (work_directory / 'templates').is_symlink()
    assert (work_directory / 'info.json').is_symlink()
    assert (work_directory / 'adminlte' / 'aws' / 'res' / 'dist').is_dir()
    assert (work_directory / 'cloudscape-ui' / 'src').is_dir()
    assert (work_directory / 'cloudscape-ui' / 'node_modules').is_symlink()
    assert not (work_directory / 'output.zip').exists()
    assert not (work_directory / '__fork').exists()


def test_scan_command_uses_private_work_directory():
    row = {
        'profile': 'bjs',
        'regions': ['cn-north-1'],
        'services': [],
        'frameworks': [],
        'worker_counts': None,
        'beta': False,
        'disable_custom_pages': False,
    }

    command = run_batch.build_scan_command(
        row, Path('/repo/run_scan.py'), Path('/batch/account/.scanner-work')
    )

    assert command[command.index('--work-dir') + 1] == '/batch/account/.scanner-work'


def test_parallel_accounts_publish_from_separate_workspaces(tmp_path, monkeypatch):
    rows = [_batch_row(index) for index in range(2)]
    output_dir = tmp_path / 'batch'
    output_dir.mkdir()
    observed_workspaces = set()
    lock = threading.Lock()

    monkeypatch.setattr(run_batch, 'verify_identity', lambda row, python, environment=None: None)

    class Completed:
        returncode = 0

    def fake_scan(command, cwd, stdout, stderr, env):
        work_directory = Path(command[command.index('--work-dir') + 1])
        account_id = env['SERVICE_SCREENER_EXPECTED_ACCOUNT']
        with lock:
            observed_workspaces.add(work_directory)
        account_dir = work_directory / 'adminlte' / 'aws' / account_id
        account_dir.mkdir(parents=True)
        (account_dir / 'summary-report.json').write_text(json.dumps({
            'scan': {'account_id': account_id, 'regions': ['cn-north-1']}
        }), encoding='utf-8')
        (account_dir / 'summary-report.md').write_text('# report\n', encoding='utf-8')
        (account_dir / 'index.html').write_text('<html></html>', encoding='utf-8')
        _write_report_zip(work_directory / 'output.zip', account_id)
        return Completed()

    monkeypatch.setattr(run_batch.subprocess, 'run', fake_scan)
    worker = lambda row: run_batch.run_account(
        row, ROOT, SCRIPT.with_name('run_scan.py'), '/python', output_dir
    )

    results = run_batch.run_accounts(rows, 2, True, worker)

    assert len(observed_workspaces) == 2
    assert all(result['status'] == 'SUCCEEDED' for result in results)
    for row in rows:
        row_dir = output_dir / row['output_name']
        assert (row_dir / 'report.zip').is_file()
        assert (row_dir / 'html' / 'aws' / row['account_id'] / 'index.html').read_text() == '<html>{}</html>'.format(row['account_id'])
        assert 'aws/{}/index.html'.format(row['account_id']) in (row_dir / 'html' / 'index.html').read_text()
        assert not (row_dir / '.scanner-work').exists()


def test_account_scheduler_runs_up_to_configured_parallelism():
    rows = [_batch_row(index) for index in range(4)]
    lock = threading.Lock()
    release = threading.Event()
    active = 0
    peak = 0
    started = 0

    def worker(row):
        nonlocal active, peak, started
        with lock:
            active += 1
            started += 1
            peak = max(peak, active)
            if started == 2:
                release.set()
        assert release.wait(timeout=1)
        time.sleep(0.01)
        with lock:
            active -= 1
        result = run_batch.initial_result(row)
        result['status'] = 'SUCCEEDED'
        return result

    results = run_batch.run_accounts(rows, 2, True, worker)

    assert peak == 2
    assert [result['profile'] for result in results] == [row['profile'] for row in rows]
    assert all(result['status'] == 'SUCCEEDED' for result in results)


def test_account_scheduler_stops_new_work_after_failure():
    rows = [_batch_row(index) for index in range(4)]

    def worker(row):
        result = run_batch.initial_result(row)
        if row['output_name'] == 'account-0':
            result['error'] = 'failed'
            return result
        time.sleep(0.05)
        result['status'] = 'SUCCEEDED'
        return result

    results = run_batch.run_accounts(rows, 2, False, worker)

    assert [result['status'] for result in results] == [
        'FAILED', 'SUCCEEDED', 'SKIPPED', 'SKIPPED'
    ]
