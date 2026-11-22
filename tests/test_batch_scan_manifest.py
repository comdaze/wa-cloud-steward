import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / '.kiro' / 'skills' / 'aws-service-screener' / 'scripts' / 'run_batch.py'
SPEC = importlib.util.spec_from_file_location('service_screener_run_batch', SCRIPT)
run_batch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run_batch)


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
        ROOT / '.kiro' / 'skills' / 'aws-service-screener' / 'assets' / 'accounts.example.csv'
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
