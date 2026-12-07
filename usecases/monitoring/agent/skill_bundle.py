"""Build-time Skill copy and cold-start digest check (design 4.2).

The agent package carries a copy of ``skills/aws-service-screener`` taken at the same commit as the MCP server build.
At runtime nothing is fetched through ``skills/list`` or ``skills/get``. On cold start the agent reads the one file
``skill://aws-service-screener/references/monitoring-mcp.md`` through ``resources/read`` and compares its digest with
the one recorded at build time: a mismatch only logs a warning, the bundled prompt text is kept.

CLI: ``python skill_bundle.py REPO_ROOT OUT_DIR`` writes ``OUT_DIR/skill/...`` and ``OUT_DIR/skill-bundle.json``.
"""

import hashlib
import json
import logging
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable, Optional

logger = logging.getLogger(__name__)

SKILL_NAME = 'aws-service-screener'
PROMPT_FILE = 'references/monitoring-mcp.md'
PROMPT_URI = 'skill://{}/{}'.format(SKILL_NAME, PROMPT_FILE)
BUNDLE_FILE = 'skill-bundle.json'
ALLOWED_SUFFIXES = {'.md', '.txt', '.csv', '.yaml', '.yml', '.toml'}  # prompt material only: no scripts are copied
MAX_PROMPT_BYTES = 24 * 1024


def digest_of(data: bytes) -> str:
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def build_bundle(repo_root: Path, out_dir: Path, git_ref: Optional[str] = None) -> dict:
    source = Path(repo_root) / 'skills' / SKILL_NAME
    if not (source / 'SKILL.md').is_file():
        raise FileNotFoundError('skill not found: {}'.format(source))
    target = Path(out_dir) / 'skill' / SKILL_NAME
    if target.exists():
        shutil.rmtree(target)
    files = {}
    for path in sorted(source.rglob('*')):
        relative = path.relative_to(source)
        if (path.is_symlink() or not path.is_file() or path.suffix not in ALLOWED_SUFFIXES
                or any(part.startswith('.') or part == '__pycache__' for part in relative.parts)
                or path.stat().st_size > 1024 * 1024):
            continue
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
        files[relative.as_posix()] = digest_of(path.read_bytes())
    if git_ref is None:
        try:
            git_ref = subprocess.run(['git', '-C', str(repo_root), 'rev-parse', 'HEAD'], capture_output=True, text=True,
                                     check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            git_ref = 'unknown'
    manifest = {'skill': SKILL_NAME, 'source_git_ref': git_ref, 'files': files,
                'prompt_file': PROMPT_FILE, 'prompt_digest': files.get(PROMPT_FILE)}
    (Path(out_dir) / BUNDLE_FILE).write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    return manifest


def load_bundle(bundle_dir: Path) -> dict:
    """Return {'prompt': text or '', 'digest': str or None, 'git_ref': str}. Missing bundle gives an empty prompt."""
    bundle_dir = Path(bundle_dir)
    try:
        manifest = json.loads((bundle_dir / BUNDLE_FILE).read_text())
        text = (bundle_dir / 'skill' / SKILL_NAME / PROMPT_FILE).read_text()
    except (OSError, ValueError):
        return {'prompt': '', 'digest': None, 'git_ref': 'unknown'}
    if digest_of(text.encode('utf-8')) != manifest.get('prompt_digest'):
        raise ValueError('bundled prompt file does not match its recorded digest')
    return {'prompt': text[:MAX_PROMPT_BYTES], 'digest': manifest['prompt_digest'], 'git_ref': manifest['source_git_ref']}


def check_digest(bundle: dict, read_resource: Callable[[str], str]) -> str:
    """Cold-start check. Returns 'match', 'mismatch', 'unavailable' or 'skipped'. Never changes the prompt."""
    if not bundle.get('digest'):
        return 'skipped'
    try:
        live = digest_of(read_resource(PROMPT_URI).encode('utf-8'))
    except Exception as exc:  # noqa: BLE001 - a failed check must not stop the agent
        logger.warning('skill digest check unavailable: %s', type(exc).__name__)
        return 'unavailable'
    if live != bundle['digest']:
        logger.warning('agent and MCP server are not the same release: %s bundled=%s live=%s', PROMPT_FILE,
                       bundle['digest'], live)
        return 'mismatch'
    return 'match'


if __name__ == '__main__':
    result = build_bundle(Path(sys.argv[1]), Path(sys.argv[2]))
    print(json.dumps({k: v for k, v in result.items() if k != 'files'}, indent=2))
