#!/usr/bin/env python3
"""Portable foreground launcher for this repository's Service Screener."""

import argparse
import os
import platform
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


def main():
    parser = argparse.ArgumentParser(description='Run Service Screener and generate standalone summary reports')
    parser.add_argument('--profile', help='AWS shared-config profile name')
    parser.add_argument('--regions', required=True, help='Comma-separated AWS Regions')
    parser.add_argument('--services', help='Comma-separated service identifiers; defaults to the scanner full set')
    parser.add_argument('--frameworks', help='Comma-separated framework identifiers; defaults to the scanner configured set')
    parser.add_argument('--worker-counts', type=int, help='Scanner worker process count')
    parser.add_argument('--beta', action='store_true', help='Also generate the Cloudscape UI')
    parser.add_argument('--disable-custom-pages', action='store_true')
    parser.add_argument('--parallel', action='store_true', help='Use worker processes even on macOS')
    parser.add_argument('--resume', choices=('0', '1'), default='0')
    parser.add_argument('--python', dest='python_executable')
    parser.add_argument(
        '--work-dir',
        help='Private scanner working directory; isolates reports, checkpoints, caches, logs, and output.zip',
    )
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument(
        '--acknowledge-empty-marker-stack',
        action='store_true',
        help='Confirm that the scan may create and delete an empty ssv2-* CloudFormation stack',
    )
    args = parser.parse_args()

    if not args.dry_run and not args.acknowledge_empty_marker_stack:
        parser.error('--acknowledge-empty-marker-stack is required to run a scan')

    repository = find_repository_root(__file__)
    python_executable = select_python(repository, args.python_executable)
    work_directory = (
        Path(args.work_dir).expanduser().resolve()
        if args.work_dir else repository
    )
    if not args.dry_run:
        prepare_work_directory(repository, work_directory, cloudscape=args.beta)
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
        if args.worker_counts < 1:
            parser.error('--worker-counts must be at least 1')
        command.extend(['--workerCounts', str(args.worker_counts)])
    if args.beta:
        command.extend(['--beta', '1'])
    if args.disable_custom_pages:
        command.extend(['--disable-custom-pages', '1'])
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
