#!/usr/bin/env python3
"""Install the canonical Agent Skill into a harness discovery directory."""

import argparse
import json
import os
import re
import shutil
import tempfile
from pathlib import Path


SKILL_NAME = 'aws-service-screener'
PROJECT_DESTINATIONS = {
    'kiro': Path('.kiro/skills'),
    'claude': Path('.claude/skills'),
    'codex': Path('.agents/skills'),
    'workbuddy': Path('workbuddy/skills'),
}
USER_DESTINATIONS = {
    'kiro': Path('~/.kiro/skills'),
    'claude': Path('~/.claude/skills'),
    'codex': Path('~/.agents/skills'),
    'workbuddy': Path('~/.workbuddy/skills'),
}


def repository_root():
    root = Path(__file__).resolve().parent.parent
    if not (root / 'skills' / SKILL_NAME / 'SKILL.md').is_file():
        raise RuntimeError('Canonical Skill package is missing')
    return root


def destination_root(target, scope, custom_destination, root):
    if custom_destination:
        return Path(custom_destination).expanduser().resolve()
    if target == 'custom':
        raise ValueError('--destination is required for target custom')
    table = PROJECT_DESTINATIONS if scope == 'project' else USER_DESTINATIONS
    base = table[target].expanduser()
    return (root / base).resolve() if scope == 'project' else base.resolve()


def _is_expected_skill(path):
    if not path.is_dir() or not (path / 'SKILL.md').is_file():
        return False
    try:
        text = (path / 'SKILL.md').read_text(encoding='utf-8')
    except (OSError, UnicodeError):
        return False
    return re.search(r'^name:\s*aws-service-screener\s*$', text, re.MULTILINE) is not None


def install_skill(source, destination, repository, replace=False):
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination_exists = destination.exists() or destination.is_symlink()
    if destination_exists:
        if not replace:
            raise RuntimeError(
                'Skill destination already exists: {}. Re-run with --replace to update it.'.format(destination)
            )
        if destination.is_symlink():
            raise RuntimeError('Refusing to replace a symbolic-link destination: {}'.format(destination))
        if not _is_expected_skill(destination):
            raise RuntimeError('Refusing to replace a destination that is not the expected Skill: {}'.format(destination))

    temporary_parent = Path(tempfile.mkdtemp(prefix='.skill-install-', dir=str(destination.parent)))
    staged = temporary_parent / SKILL_NAME
    backup = temporary_parent / 'previous-installation'
    moved_existing = False
    installed_new = False
    try:
        shutil.copytree(str(source), str(staged))
        metadata = {
            'schema_version': 'service-screener.skill-install.v1',
            'repository_path': str(repository),
            'canonical_skill_path': str(source),
        }
        (staged / '_install.json').write_text(
            json.dumps(metadata, ensure_ascii=False, indent=2) + '\n', encoding='utf-8'
        )
        if destination_exists:
            os.replace(str(destination), str(backup))
            moved_existing = True
        os.replace(str(staged), str(destination))
        installed_new = True
    except Exception:
        if moved_existing:
            if destination.exists() and installed_new:
                shutil.rmtree(str(destination), ignore_errors=True)
            if backup.exists() and not destination.exists():
                os.replace(str(backup), str(destination))
        raise
    finally:
        shutil.rmtree(str(temporary_parent), ignore_errors=True)
    return destination


def main():
    parser = argparse.ArgumentParser(description='Install the aws-service-screener Agent Skill')
    parser.add_argument('--target', choices=sorted(PROJECT_DESTINATIONS) + ['custom'], required=True)
    parser.add_argument('--scope', choices=('project', 'user'), default='project')
    parser.add_argument('--destination', help='Override the harness skills directory')
    parser.add_argument('--replace', action='store_true', help='Replace an existing installed copy')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()

    root = repository_root()
    source = root / 'skills' / SKILL_NAME
    parent = destination_root(args.target, args.scope, args.destination, root)
    destination = parent / SKILL_NAME
    print('Canonical Skill: {}'.format(source))
    print('Install target:  {}'.format(destination))
    print('Repository:      {}'.format(root))
    if args.dry_run:
        return 0
    installed = install_skill(source, destination, root, replace=args.replace)
    print('Installed: {}'.format(installed))
    print('Restart or open a new {} session to discover the Skill.'.format(args.target))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
