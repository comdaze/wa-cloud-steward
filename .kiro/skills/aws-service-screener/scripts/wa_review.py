#!/usr/bin/env python3
"""Run the repository WA review packet, validator, and renderer CLI."""

import subprocess
import sys
from pathlib import Path


def repository_root():
    for parent in Path(__file__).resolve().parents:
        if (parent / 'main.py').is_file() and (parent / 'utils' / 'WAReview.py').is_file():
            return parent
    raise RuntimeError('Unable to locate the Service Screener repository root')


def python_executable(root):
    for candidate in (
        root / '.venv' / 'bin' / 'python',
        root / '.venv' / 'Scripts' / 'python.exe',
    ):
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def main():
    root = repository_root()
    command = [python_executable(root), '-m', 'utils.WAReview'] + sys.argv[1:]
    return subprocess.run(command, cwd=str(root)).returncode


if __name__ == '__main__':
    raise SystemExit(main())
