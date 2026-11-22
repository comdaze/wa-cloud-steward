#!/usr/bin/env python3
"""Portable foreground launcher for this repository's Service Screener."""

import argparse
import os
import platform
import subprocess
import sys
from pathlib import Path


def find_repository_root():
    current = Path(__file__).resolve()
    for parent in current.parents:
        if (parent / 'main.py').is_file() and (parent / 'frameworks' / 'WA' / 'catalog.json').is_file():
            return parent
    raise RuntimeError('Unable to locate the Service Screener repository root')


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
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument(
        '--acknowledge-empty-marker-stack',
        action='store_true',
        help='Confirm that the scan may create and delete an empty ssv2-* CloudFormation stack',
    )
    args = parser.parse_args()

    if not args.dry_run and not args.acknowledge_empty_marker_stack:
        parser.error('--acknowledge-empty-marker-stack is required to run a scan')

    repository = find_repository_root()
    python_executable = select_python(repository, args.python_executable)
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
    print('Command: {}'.format(' '.join(command)))
    if args.dry_run:
        return 0

    completed = subprocess.run(command, cwd=str(repository), env=os.environ.copy())
    if completed.returncode != 0:
        return completed.returncode

    print('Scan complete. Output archive: {}'.format(repository / 'output.zip'))
    print('Per-account summaries are under: {}'.format(repository / 'adminlte' / 'aws'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
