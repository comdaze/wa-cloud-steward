#!/usr/bin/env python3
"""Run multiple Service Screener profiles from a validated CSV manifest.

Account scans use private work directories, so independent accounts can run in
parallel without sharing __fork, adminlte, caches, logs, or output.zip. The
manifest contains profile names and scope only, never credentials.
"""

import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import csv
import json
import os
import re
import shutil
# subprocess is required for fixed argv execution; shell mode is never used.
import subprocess  # nosec B404
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from _repository import find_repository_root


REQUIRED_COLUMNS = ('profile', 'account_id', 'partition', 'regions')
FORBIDDEN_COLUMNS = {
    'access_key', 'access_key_id', 'aws_access_key_id', 'secret_key',
    'secret_access_key', 'aws_secret_access_key', 'session_token',
    'aws_session_token', 'password', 'external_id', 'secretaccesskey',
    'accesskeyid',
}
OPTIONAL_COLUMNS = {
    'enabled', 'services', 'frameworks', 'beta', 'disable_custom_pages',
    'worker_counts', 'output_name', 'organization_id', 'organizational_unit',
    'notes',
}
ALLOWED_COLUMNS = set(REQUIRED_COLUMNS) | OPTIONAL_COLUMNS
PROFILE_PATTERN = re.compile(r'^[A-Za-z0-9_+=,.@:/-]+$')
ACCOUNT_PATTERN = re.compile(r'^\d{12}$')
REGION_PATTERN = re.compile(r'^[a-z]{2}(?:-[a-z]+)+-\d+$')
NAME_PATTERN = re.compile(r'^[A-Za-z0-9._-]+$')
TRUE_VALUES = {'1', 'true', 'yes', 'y'}
FALSE_VALUES = {'', '0', 'false', 'no', 'n'}


def select_python(repository):
    for candidate in (
        repository / '.venv' / 'bin' / 'python',
        repository / '.venv' / 'Scripts' / 'python.exe',
    ):
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def create_batch_directory(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError as error:
        raise RuntimeError('batch output directory already exists: {}'.format(path)) from error
    os.chmod(str(path), 0o700)


def secure_directory(path):
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(str(path), 0o700)


def secure_write_json(path, value):
    secure_directory(path.parent)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write('\n')
    os.chmod(str(path), 0o600)


def secure_write_text(path, value):
    secure_directory(path.parent)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
        output.write(value)
    os.chmod(str(path), 0o600)


def parse_bool(value, field, row_number):
    normalized = str(value or '').strip().lower()
    if normalized in TRUE_VALUES:
        return True
    if normalized in FALSE_VALUES:
        return False
    raise ValueError('row {}: {} must be true or false'.format(row_number, field))


def split_values(value):
    return [item.strip() for item in re.split(r'[;,]', str(value or '')) if item.strip()]


def derive_partition(regions):
    partitions = {'aws-cn' if region.startswith('cn-') else 'aws' for region in regions}
    if len(partitions) != 1:
        raise ValueError('regions cannot span AWS partitions')
    return partitions.pop()


def parse_regions(raw, partition, row_number):
    """Validate a row's Regions and confirm they belong to its declared partition."""
    regions = split_values(raw.get('regions'))
    if partition not in ('aws', 'aws-cn'):
        raise ValueError('row {}: partition must be aws or aws-cn'.format(row_number))
    if not regions or any(REGION_PATTERN.fullmatch(region) is None for region in regions):
        raise ValueError('row {}: invalid or empty regions'.format(row_number))
    if derive_partition(regions) != partition:
        raise ValueError('row {}: partition does not match regions'.format(row_number))
    return regions


def parse_scan_options(raw, row_number):
    """Parse the scan-scope columns shared by account and organization manifests."""
    workers = str(raw.get('worker_counts') or '').strip()
    if workers:
        try:
            worker_counts = int(workers)
        except ValueError as error:
            raise ValueError('row {}: worker_counts must be an integer'.format(row_number)) from error
        if worker_counts < 1:
            raise ValueError('row {}: worker_counts must be at least 1'.format(row_number))
    else:
        worker_counts = None
    return {
        'services': split_values(raw.get('services')),
        'frameworks': split_values(raw.get('frameworks')),
        'beta': parse_bool(raw.get('beta'), 'beta', row_number),
        'disable_custom_pages': parse_bool(
            raw.get('disable_custom_pages'), 'disable_custom_pages', row_number
        ),
        'worker_counts': worker_counts,
    }


def read_manifest_rows(path, required_columns, allowed_columns):
    """Yield normalized, non-empty, enabled CSV rows after header validation."""
    with path.open(encoding='utf-8-sig', newline='') as source:
        reader = csv.DictReader(source)
        original_fields = reader.fieldnames or []
        normalized_fields = [str(field or '').strip().lower() for field in original_fields]
        if len(normalized_fields) != len(set(normalized_fields)):
            raise ValueError('manifest contains duplicate column names')
        missing = [column for column in required_columns if column not in normalized_fields]
        if missing:
            raise ValueError('manifest is missing columns: {}'.format(', '.join(missing)))
        forbidden = sorted(set(normalized_fields) & FORBIDDEN_COLUMNS)
        if forbidden:
            raise ValueError('manifest contains forbidden credential columns: {}'.format(', '.join(forbidden)))
        unknown = sorted(set(normalized_fields) - set(allowed_columns))
        if unknown:
            raise ValueError('manifest contains unknown columns: {}'.format(', '.join(unknown)))
        for row_number, source_row in enumerate(reader, 2):
            if source_row.get(None):
                raise ValueError('row {} has more values than columns'.format(row_number))
            raw = {
                str(key or '').strip().lower(): value
                for key, value in source_row.items() if key is not None
            }
            if not any(str(value or '').strip() for value in raw.values()):
                continue
            if not parse_bool(raw.get('enabled', 'true'), 'enabled', row_number):
                continue
            yield row_number, raw


def load_manifest(path):
    rows = []
    for row_number, raw in read_manifest_rows(path, REQUIRED_COLUMNS, ALLOWED_COLUMNS):
        profile = str(raw.get('profile') or '').strip()
        account_id = str(raw.get('account_id') or '').strip()
        partition = str(raw.get('partition') or '').strip()
        if PROFILE_PATTERN.fullmatch(profile) is None:
            raise ValueError('row {}: invalid profile name'.format(row_number))
        if ACCOUNT_PATTERN.fullmatch(account_id) is None:
            raise ValueError('row {}: account_id must be 12 digits'.format(row_number))
        regions = parse_regions(raw, partition, row_number)
        output_name = str(raw.get('output_name') or '{}-{}'.format(account_id, profile)).strip()
        if NAME_PATTERN.fullmatch(output_name) is None:
            raise ValueError('row {}: invalid output_name'.format(row_number))
        row = {
            'row': row_number,
            'profile': profile,
            'account_id': account_id,
            'partition': partition,
            'regions': regions,
        }
        row.update(parse_scan_options(raw, row_number))
        row.update({
            'output_name': output_name,
            'organization_id': str(raw.get('organization_id') or '').strip(),
            'organizational_unit': str(raw.get('organizational_unit') or '').strip(),
            'notes': str(raw.get('notes') or '').strip(),
        })
        rows.append(row)
    if not rows:
        raise ValueError('manifest has no enabled account rows')
    names = [row['output_name'] for row in rows]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError('duplicate output_name values: {}'.format(', '.join(duplicates)))
    return rows


def _error_tail(text, limit=300):
    """Return the last non-empty stderr line for diagnosis without dumping logs."""
    lines = [line.strip() for line in str(text or '').splitlines() if line.strip()]
    return lines[-1][:limit] if lines else ''


def verify_identity(row, python_executable, environment=None):
    script = (
        'import boto3,json,sys; '
        's=boto3.Session(profile_name=sys.argv[1],region_name=sys.argv[2]); '
        'print(json.dumps(s.client("sts").get_caller_identity()))'
    )
    command = [python_executable, '-c', script, row['profile'], row['regions'][0]]
    # The executable and all arguments come from validated fields above.
    completed = subprocess.run(  # nosec B603
        command, capture_output=True, text=True, timeout=120, env=environment
    )
    if completed.returncode != 0:
        detail = _error_tail(completed.stderr)
        raise RuntimeError('credential verification failed for profile {}{}'.format(
            row['profile'], ': {}'.format(detail) if detail else ''
        ))
    try:
        identity = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError('credential verification returned invalid output for profile {}'.format(row['profile'])) from error
    actual_account = str(identity.get('Account') or '')
    arn = str(identity.get('Arn') or '')
    arn_parts = arn.split(':')
    actual_partition = arn_parts[1] if len(arn_parts) > 1 else ''
    if actual_account != row['account_id']:
        raise RuntimeError(
            'profile {} resolved to account {}, expected {}'.format(
                row['profile'], actual_account or 'unknown', row['account_id']
            )
        )
    if actual_partition != row['partition']:
        raise RuntimeError(
            'profile {} resolved to partition {}, expected {}'.format(
                row['profile'], actual_partition or 'unknown', row['partition']
            )
        )
    return {'account_id': actual_account, 'arn_partition': actual_partition}


def build_scan_command(row, launcher, work_directory=None):
    command = [
        sys.executable, str(launcher), '--profile', row['profile'],
        '--regions', ','.join(row['regions']),
        '--resume', '1' if row.get('resume') else '0',
        '--acknowledge-empty-marker-stack',
    ]
    if work_directory is not None:
        command.extend(['--work-dir', str(work_directory)])
    if row['services'] and row['services'] != ['DEFAULT']:
        command.extend(['--services', ','.join(row['services'])])
    if row['frameworks'] and row['frameworks'] != ['DEFAULT']:
        command.extend(['--frameworks', ','.join(row['frameworks'])])
    if row['worker_counts'] is not None:
        command.extend(['--worker-counts', str(row['worker_counts'])])
    if row['beta']:
        command.append('--beta')
    if row['disable_custom_pages']:
        command.append('--disable-custom-pages')
    return command


def secure_copy(source, destination):
    secure_directory(destination.parent)
    temporary = destination.with_name('.{}.partial'.format(destination.name))
    shutil.copyfile(str(source), str(temporary))
    os.chmod(str(temporary), 0o600)
    os.replace(str(temporary), str(destination))


def validate_scan_summary(path, row):
    if not path.is_file():
        raise RuntimeError('scanner completed without summary-report.json')
    try:
        summary = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError('scanner produced an unreadable summary-report.json') from error
    scan = summary.get('scan') or {}
    if str(scan.get('account_id') or '') != row['account_id']:
        raise RuntimeError('scanner summary account does not match the manifest row')
    if sorted(scan.get('regions') or []) != sorted(row['regions']):
        raise RuntimeError('scanner summary regions do not match the manifest row')
    return summary


def read_report_ui(account_dir, row):
    """Read which HTML interfaces the scanner produced for this account."""
    path = account_dir / 'report-ui.json'
    try:
        outcome = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError):
        outcome = {'adminlte': (account_dir / 'index.html').is_file(), 'cloudscape': False}
    if not (account_dir / 'index.html').is_file():
        raise RuntimeError('scanner completed without index.html')
    return {
        'cloudscape_requested': bool(row.get('beta')),
        'cloudscape': bool(outcome.get('cloudscape')),
        'adminlte_entry': outcome.get('adminlte_entry') or 'index.html',
    }


def report_ui_label(result):
    ui = result.get('report_ui') or {}
    if not ui:
        return ''
    if ui.get('cloudscape'):
        return 'Cloudscape + AdminLTE'
    return 'AdminLTE only (Cloudscape failed)' if ui.get('cloudscape_requested') else 'AdminLTE'


def render_summary(batch):
    execution = batch.get('execution') or {}
    lines = [
        '# Service Screener Batch Summary', '',
        '> Confidential: contains AWS account and posture metadata.', '',
        '- Batch ID: `{}`'.format(batch['batch_id']),
        '- Started: `{}`'.format(batch['started_at']),
        '- Completed: `{}`'.format(batch['completed_at']),
        '- Execution: `{}` (maximum {} concurrent accounts)'.format(
            execution.get('mode', 'sequential'),
            execution.get('max_concurrent_accounts', 1),
        ),
        '- Accounts requested: {}'.format(len(batch['results'])), '',
        '| Profile | Account | Partition | Regions | Status | HTML UI | Archive |',
        '|---|---|---|---|---|---|---|',
    ]
    for result in batch['results']:
        lines.append('| `{}` | `{}` | `{}` | {} | {} | {} | {} |'.format(
            result['profile'], result['account_id'], result['partition'],
            ', '.join('`{}`'.format(region) for region in result['regions']),
            result['status'], report_ui_label(result), result.get('archive') or '',
        ))
    lines.append('')
    return '\n'.join(lines)


def initial_result(row):
    return {
        'profile': row['profile'],
        'account_id': row['account_id'],
        'partition': row['partition'],
        'regions': row['regions'],
        'organization_id': row['organization_id'],
        'organizational_unit': row['organizational_unit'],
        'status': 'FAILED',
    }


def run_account(row, root, launcher, python_executable, output_dir, environment=None):
    """Run one account inside a private workspace and publish validated files.

    ``environment`` lets callers such as the organization runner point the
    scanner at a generated shared-config file; it never carries credentials.
    """
    result = initial_result(row)
    row_dir = output_dir / row['output_name']
    work_directory = row_dir / '.scanner-work'
    secure_directory(row_dir)
    secure_directory(work_directory)
    log_path = row_dir / 'scan.log'

    try:
        verify_identity(row, python_executable, environment)
        command = build_scan_command(row, launcher, work_directory)
        # A resumed account keeps its earlier log and appends the new attempt.
        log_flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if row.get('resume') else os.O_TRUNC)
        descriptor = os.open(str(log_path), log_flags, 0o600)
        child_environment = dict(environment if environment is not None else os.environ)
        child_environment['SERVICE_SCREENER_EXPECTED_ACCOUNT'] = row['account_id']
        child_environment['SERVICE_SCREENER_EXPECTED_PARTITION'] = row['partition']
        with os.fdopen(descriptor, 'w', encoding='utf-8') as log:
            # Manifest values are validated and passed as argv without shell expansion.
            completed = subprocess.run(  # nosec B603
                command,
                cwd=str(root),
                stdout=log,
                stderr=subprocess.STDOUT,
                env=child_environment,
            )
        os.chmod(str(log_path), 0o600)
        if completed.returncode != 0:
            raise RuntimeError('scanner exited with code {}'.format(completed.returncode))

        account_dir = work_directory / 'adminlte' / 'aws' / row['account_id']
        summary_source = account_dir / 'summary-report.json'
        markdown_source = account_dir / 'summary-report.md'
        archive_source = work_directory / 'output.zip'
        validate_scan_summary(summary_source, row)
        if not markdown_source.is_file():
            raise RuntimeError('scanner completed without summary-report.md')
        if not archive_source.is_file():
            raise RuntimeError('scanner completed without output.zip')

        report_ui = read_report_ui(account_dir, row)

        archive = row_dir / 'report.zip'
        summary_copy = row_dir / 'summary-report.json'
        markdown_copy = row_dir / 'summary-report.md'
        secure_copy(archive_source, archive)
        secure_copy(summary_source, summary_copy)
        secure_copy(markdown_source, markdown_copy)
        chinese_source = account_dir / 'summary-report.zh-CN.md'
        chinese_copy = row_dir / 'summary-report.zh-CN.md'
        if chinese_source.is_file():
            secure_copy(chinese_source, chinese_copy)
        remediation_copies = {}
        for name in ('remediation-report.md', 'remediation-report.zh-CN.md', 'remediation-report.json'):
            if (account_dir / name).is_file():
                secure_copy(account_dir / name, row_dir / name)
                remediation_copies[name] = str(row_dir / name)
        result.update({
            'status': 'SUCCEEDED',
            'archive': str(archive),
            'summary_report': str(summary_copy),
            'summary_markdown': str(markdown_copy),
            'summary_markdown_zh_cn': str(chinese_copy) if chinese_copy.is_file() else None,
            'remediation_reports': remediation_copies,
            'log': str(log_path),
            'report_ui': report_ui,
        })
        if row.get('beta') and not report_ui.get('cloudscape'):
            result['warnings'] = [
                'Cloudscape UI was requested but not generated; index.html is the AdminLTE dashboard. '
                'See scan.log for the npm/Node error.'
            ]
    except Exception as error:
        result['error'] = str(error)
        result['log'] = str(log_path) if log_path.exists() else None
        result['workspace'] = str(work_directory)
    finally:
        if result['status'] == 'SUCCEEDED':
            shutil.rmtree(str(work_directory), ignore_errors=True)

    return result


def skipped_result(row):
    result = initial_result(row)
    result.update({
        'status': 'SKIPPED',
        'error': 'not started because an earlier account failed',
        'log': None,
    })
    return result


def run_accounts(rows, max_concurrent, continue_on_error, worker):
    """Bound account concurrency and stop scheduling after a failure if asked."""
    results = [None] * len(rows)
    next_index = 0
    stop_scheduling = False

    with ThreadPoolExecutor(max_workers=max_concurrent) as executor:
        pending = {}

        def submit_available():
            nonlocal next_index
            while (
                not stop_scheduling
                and next_index < len(rows)
                and len(pending) < max_concurrent
            ):
                future = executor.submit(worker, rows[next_index])
                pending[future] = next_index
                next_index += 1

        submit_available()
        while pending:
            completed, _ = wait(tuple(pending), return_when=FIRST_COMPLETED)
            for future in completed:
                index = pending.pop(future)
                try:
                    result = future.result()
                except Exception as error:
                    result = initial_result(rows[index])
                    result['error'] = 'batch worker failed: {}'.format(error)
                    result['log'] = None
                results[index] = result
                print('{}: {}'.format(rows[index]['output_name'], result['status']))
                if result['status'] != 'SUCCEEDED' and not continue_on_error:
                    stop_scheduling = True
            submit_available()

    for index, result in enumerate(results):
        if result is None:
            results[index] = skipped_result(rows[index])
            print('{}: SKIPPED'.format(rows[index]['output_name']))
    return results


def main():
    parser = argparse.ArgumentParser(description='Run isolated multi-account Service Screener scans in parallel')
    parser.add_argument('--manifest', required=True, help='CSV account manifest')
    parser.add_argument('--output-dir', help='Batch output directory')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--continue-on-error', action='store_true')
    parser.add_argument(
        '--max-concurrent-accounts',
        type=int,
        default=2,
        help='Maximum account scans to run at once (default: 2; use 1 for sequential execution)',
    )
    parser.add_argument('--acknowledge-empty-marker-stack', action='store_true')
    args = parser.parse_args()

    if args.max_concurrent_accounts < 1:
        parser.error('--max-concurrent-accounts must be at least 1')
    if not args.dry_run and not args.acknowledge_empty_marker_stack:
        parser.error('--acknowledge-empty-marker-stack is required to run batch scans')

    root = find_repository_root(__file__)
    manifest = Path(args.manifest).expanduser().resolve()
    rows = load_manifest(manifest)
    max_concurrent = min(args.max_concurrent_accounts, len(rows))
    batch_id = '{}-{}'.format(
        datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'),
        uuid.uuid4().hex[:8],
    )
    output_dir = Path(args.output_dir).expanduser().resolve() if args.output_dir else root / 'batch-runs' / batch_id
    launcher = Path(__file__).resolve().with_name('run_scan.py')
    python_executable = select_python(root)

    mode = 'parallel' if max_concurrent > 1 else 'sequential'
    print('Validated {} enabled account rows. Execution: {} (maximum {} concurrent).'.format(
        len(rows), mode, max_concurrent
    ))
    for row in rows:
        print('{} {} {} {}'.format(
            row['profile'], row['account_id'], row['partition'], ','.join(row['regions'])
        ))
    if args.dry_run:
        return 0

    create_batch_directory(output_dir)
    started_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    worker = lambda row: run_account(  # noqa: E731 - compact bound worker for the executor
        row, root, launcher, python_executable, output_dir
    )
    results = run_accounts(rows, max_concurrent, args.continue_on_error, worker)

    completed_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    batch = {
        'schema_version': 'service-screener.batch-summary.v2',
        'batch_id': batch_id,
        'started_at': started_at,
        'completed_at': completed_at,
        'manifest': str(manifest),
        'sequential_execution': max_concurrent == 1,
        'execution': {
            'mode': mode,
            'max_concurrent_accounts': max_concurrent,
            'workspaces_isolated': True,
        },
        'results': results,
    }
    secure_write_json(output_dir / 'batch-summary.json', batch)
    secure_write_text(output_dir / 'batch-summary.md', render_summary(batch))
    return 0 if all(result['status'] == 'SUCCEEDED' for result in results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
