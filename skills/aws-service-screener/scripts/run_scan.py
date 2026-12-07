#!/usr/bin/env python3
"""Portable foreground launcher for this repository's Service Screener.

Without --work-dir, a scan is published like a one-account batch:
reports/<run-id>/<account>-<profile>/ receives the extracted HTML report
(html/index.html), report.zip, the summary and remediation reports,
api-full.json, and scan.log, and reports/latest points at the run. Earlier
runs are never overwritten. --work-dir is the internal mode used by the batch
and organization runners: it runs the scanner inside that directory only.
"""

import argparse
import os
import platform
import re
import shutil
# subprocess receives argv only; shell mode is never used.
import subprocess  # nosec B404
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from _repository import find_repository_root


def select_python(repository, requested=None):
    if requested:
        return requested
    candidates = [
        repository / '.venv' / 'bin' / 'python',
        repository / '.venv' / 'Scripts' / 'python.exe',
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def _copy_tree(source, destination, ignore=None):
    shutil.copytree(str(source), str(destination), dirs_exist_ok=True, ignore=ignore)


def prepare_work_directory(repository, work_directory, cloudscape=False):
    """Create private mutable scanner paths under an isolated work directory."""
    repository = Path(repository).resolve()
    work_directory = Path(work_directory).resolve()
    if work_directory == repository:
        return work_directory

    work_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(str(work_directory), 0o700)

    # constants.py resolves these static inputs from the process working
    # directory. Symlinks keep account workspaces small and read-only in use.
    for name in ('services', 'frameworks', 'templates'):
        source = repository / name
        destination = work_directory / name
        if destination.exists() or destination.is_symlink():
            continue
        destination.symlink_to(source, target_is_directory=True)

    for name in ('info.json', 'crossAccounts.json'):
        source = repository / name
        destination = work_directory / name
        if source.is_file() and not destination.exists() and not destination.is_symlink():
            destination.symlink_to(source)

    # Each scanner needs a private report tree because main.py removes old
    # account directories before writing the current account.
    report_assets = repository / 'adminlte' / 'aws' / 'res'
    _copy_tree(report_assets, work_directory / 'adminlte' / 'aws' / 'res')

    if cloudscape:
        source_ui = repository / 'cloudscape-ui'
        destination_ui = work_directory / 'cloudscape-ui'
        ignore = shutil.ignore_patterns('node_modules', 'dist')
        _copy_tree(source_ui, destination_ui, ignore=ignore)
        source_modules = source_ui / 'node_modules'
        destination_modules = destination_ui / 'node_modules'
        if source_modules.is_dir() and not destination_modules.exists():
            destination_modules.symlink_to(source_modules, target_is_directory=True)

    return work_directory


def _split(value):
    return [item.strip() for item in str(value or '').split(',') if item.strip()]


def run_published_scan(args, repository, python_executable):
    """Scan one account in a private workspace and publish it under reports/."""
    import run_batch as batch

    regions = _split(args.regions)
    if not regions or any(batch.REGION_PATTERN.fullmatch(region) is None for region in regions):
        raise SystemExit('error: invalid --regions')
    try:
        partition = batch.derive_partition(regions)
    except ValueError as error:
        raise SystemExit('error: {}'.format(error))
    identity = batch.resolve_identity(args.profile, regions[0], python_executable)
    if identity['arn_partition'] != partition:
        raise SystemExit('error: credentials belong to partition {}, but --regions are in {}'.format(
            identity['arn_partition'] or 'unknown', partition))
    account_id = identity['account_id']
    label = args.profile or 'default'
    output_name = '{}-{}'.format(account_id, re.sub(r'[^A-Za-z0-9._-]+', '-', label))
    row = {
        'row': 0, 'profile': args.profile or '', 'account_id': account_id,
        'partition': partition, 'regions': regions,
        'services': _split(args.services), 'frameworks': _split(args.frameworks),
        'beta': args.beta, 'cloudscape': not args.no_cloudscape,
        'disable_custom_pages': args.disable_custom_pages,
        'worker_counts': args.worker_counts, 'parallel': args.parallel,
        'output_name': output_name, 'organization_id': '', 'organizational_unit': '', 'notes': '',
        'suppress_file': getattr(args, 'suppress_file', None) or '',
    }
    run_id = batch.new_run_id()
    run_dir = batch.run_directory(repository, run_id, args.output_dir)
    batch.create_batch_directory(run_dir)
    print('Account {} ({}), Regions {}'.format(account_id, partition, ','.join(regions)))
    print('Run directory: {}'.format(run_dir))
    started_at = batch.datetime.now(batch.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    result = batch.run_account(row, repository, Path(__file__).resolve(), python_executable, run_dir)
    completed_at = batch.datetime.now(batch.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    record = {
        'schema_version': batch.RUN_SUMMARY_SCHEMA,
        'batch_id': run_id,
        'started_at': started_at,
        'completed_at': completed_at,
        'manifest': None,
        'output_dir': str(run_dir),
        'sequential_execution': True,
        'execution': {'mode': 'sequential', 'source': 'single', 'max_concurrent_accounts': 1,
                      'workspaces_isolated': True},
        'results': [result],
    }
    batch.write_run_summary(run_dir, record, batch.render_summary(record))
    if result['status'] != 'SUCCEEDED':
        print('Scan failed: {}. Log: {}'.format(result.get('error'), result.get('log')))
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description='Run Service Screener and generate standalone summary reports')
    parser.add_argument('--profile', help='AWS shared-config profile name')
    parser.add_argument('--regions', required=True, help='Comma-separated AWS Regions')
    parser.add_argument('--services', help='Comma-separated service identifiers; defaults to the scanner full set')
    parser.add_argument('--frameworks', help='Comma-separated framework identifiers; defaults to the scanner configured set')
    parser.add_argument('--worker-counts', type=int, help='Scanner worker process count')
    parser.add_argument('--beta', action='store_true',
                        help='Enable beta features: GenAI buttons on AdminLTE pages and content enrichment')
    parser.add_argument('--no-cloudscape', action='store_true',
                        help='Generate only the AdminLTE UI (Cloudscape is generated by default)')
    parser.add_argument('--disable-custom-pages', action='store_true')
    parser.add_argument('--parallel', action='store_true', help='Use worker processes even on macOS')
    parser.add_argument('--resume', choices=('0', '1'), default='0')
    parser.add_argument('--suppress-file',
                        help='Suppressions JSON passed to main.py --suppress_file (same format and rules)')
    parser.add_argument('--python', dest='python_executable')
    parser.add_argument(
        '--work-dir',
        help='Private scanner working directory; isolates reports, checkpoints, caches, logs, and output.zip',
    )
    parser.add_argument('--output-dir', help='Run directory (default: reports/<run-id>)')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument(
        '--acknowledge-empty-marker-stack',
        action='store_true',
        help='Confirm that the scan may create and delete an empty ssv2-* CloudFormation stack',
    )
    args = parser.parse_args()

    if args.suppress_file:
        args.suppress_file = str(Path(args.suppress_file).expanduser().resolve())
        if not args.dry_run and not Path(args.suppress_file).is_file():
            parser.error('--suppress-file not found: {}'.format(args.suppress_file))
    if not args.dry_run and not args.acknowledge_empty_marker_stack:
        parser.error('--acknowledge-empty-marker-stack is required to run a scan')

    repository = find_repository_root(__file__)
    python_executable = select_python(repository, args.python_executable)
    if args.worker_counts is not None and args.worker_counts < 1:
        parser.error('--worker-counts must be at least 1')
    if args.work_dir is None and not args.dry_run:
        if args.resume == '1':
            parser.error('--resume 1 needs the retained workspace of the failed run: '
                         'pass --work-dir reports/<run-id>/<account>/.scanner-work')
        return run_published_scan(args, repository, python_executable)
    work_directory = (
        Path(args.work_dir).expanduser().resolve()
        if args.work_dir else repository
    )
    if not args.dry_run:
        prepare_work_directory(repository, work_directory, cloudscape=not args.no_cloudscape)
    command = [
        python_executable,
        '-u',
        str(repository / 'main.py'),
        '--regions',
        args.regions,
        '--resume',
        args.resume,
    ]
    if args.profile:
        command.extend(['--profile', args.profile])
    if args.services:
        command.extend(['--services', args.services])
    if args.frameworks:
        command.extend(['--frameworks', args.frameworks])
    if args.worker_counts is not None:
        command.extend(['--workerCounts', str(args.worker_counts)])
    if args.beta:
        command.extend(['--beta', '1'])
    command.extend(['--cloudscape', '0' if args.no_cloudscape else '1'])
    if args.disable_custom_pages:
        command.extend(['--disable-custom-pages', '1'])
    if args.suppress_file:
        command.extend(['--suppress_file', args.suppress_file])
    if platform.system() == 'Darwin' and not args.parallel:
        command.extend(['--sequential', '1'])

    print('Repository: {}'.format(repository))
    print('Work directory: {}'.format(work_directory))
    print('Command: {}'.format(' '.join(command)))
    if args.dry_run:
        return 0

    # Scanner options remain distinct argv values and are never shell-expanded.
    completed = subprocess.run(  # nosec B603
        command, cwd=str(work_directory), env=os.environ.copy()
    )
    if completed.returncode != 0:
        return completed.returncode

    print('Scan complete. Output archive: {}'.format(work_directory / 'output.zip'))
    print('Per-account summaries are under: {}'.format(work_directory / 'adminlte' / 'aws'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
