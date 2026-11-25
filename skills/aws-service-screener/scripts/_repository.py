"""Locate the complete Service Screener repository from an installed Skill."""

import json
import os
from pathlib import Path


def _is_repository(path):
    return (
        path.is_dir()
        and (path / 'main.py').is_file()
        and (path / 'utils' / 'WAReview.py').is_file()
        and (path / 'frameworks' / 'WA' / 'catalog.json').is_file()
    )


def _parents_including(path):
    path = path.resolve()
    yield path
    yield from path.parents


def find_repository_root(script_file):
    configured = os.environ.get('SERVICE_SCREENER_REPOSITORY')
    if configured:
        candidate = Path(configured).expanduser().resolve()
        if _is_repository(candidate):
            return candidate
        raise RuntimeError('SERVICE_SCREENER_REPOSITORY is not a valid repository: {}'.format(candidate))

    skill_root = Path(script_file).resolve().parent.parent
    metadata_path = skill_root / '_install.json'
    if metadata_path.is_file():
        try:
            metadata = json.loads(metadata_path.read_text(encoding='utf-8'))
            candidate = Path(metadata['repository_path']).expanduser().resolve()
        except (KeyError, OSError, UnicodeError, json.JSONDecodeError) as error:
            raise RuntimeError('Installed Skill metadata is invalid: {}'.format(metadata_path)) from error
        if _is_repository(candidate):
            return candidate
        raise RuntimeError('Installed Skill repository is unavailable: {}'.format(candidate))

    # Only the launcher's own location is trusted. The current directory is not searched:
    # a main.py there would run with the operator's AWS credentials.
    for candidate in _parents_including(Path(script_file).resolve()):
        if _is_repository(candidate):
            return candidate
    raise RuntimeError(
        'Unable to locate the Service Screener repository. Set SERVICE_SCREENER_REPOSITORY or reinstall the Skill.'
    )
