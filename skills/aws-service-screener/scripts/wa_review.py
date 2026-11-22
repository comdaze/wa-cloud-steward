#!/usr/bin/env python3
"""Run the repository WA review packet, validator, and renderer CLI."""

import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from _repository import find_repository_root


def python_executable(root):
    for candidate in (
        root / '.venv' / 'bin' / 'python',
        root / '.venv' / 'Scripts' / 'python.exe',
    ):
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def main():
    root = find_repository_root(__file__)
    command = [python_executable(root), '-m', 'utils.WAReview'] + sys.argv[1:]
    return subprocess.run(command, cwd=str(root)).returncode


if __name__ == '__main__':
    raise SystemExit(main())
