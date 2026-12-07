"""Skills over MCP (design 5): serve the build-time skill package through FastMCP's skills extension.

``mcp/build.py`` writes ``skills/manifest.json`` (static list, SHA-256 per file, no ``"dynamic"``) next to the
skill files. At start-up this module checks every file against the manifest (size and digest) and refuses to
serve a package that does not match; FastMCP then answers ``skills/list``, ``skills/get`` and
``resources/read`` for ``skill://`` URIs, with ``resultType``, ``ttlMs`` and ``cacheScope`` (design 5.2 asks for
3600000 and ``public``; FastMCP 4.2.7 answers 0 and ``private``, accepted for the first release).
Clients that negotiate ``2025-11-25`` get ``-32601`` for ``skills/*`` from FastMCP itself.
"""

import hashlib
import json
from pathlib import Path

SKILL_NAME = 'aws-service-screener'


class SkillPackageError(RuntimeError):
    pass


def load_manifest(skills_dir):
    path = Path(skills_dir) / 'manifest.json'
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise SkillPackageError('skill manifest unreadable: {}'.format(type(error).__name__))


def verify_package(skills_dir):
    """Check the files under ``skills_dir/<name>/`` against ``manifest.json``; returns the manifest."""
    manifest = load_manifest(skills_dir)
    root = Path(skills_dir) / manifest['name']
    expected = {entry['path']: entry for entry in manifest['files']}
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    if actual != set(expected):
        raise SkillPackageError('skill files differ from the manifest: {}'.format(sorted(actual ^ set(expected))[:5]))
    for path, entry in expected.items():
        data = (root / path).read_bytes()
        if len(data) != entry['size'] or 'sha256:' + hashlib.sha256(data).hexdigest() != entry['digest']:
            raise SkillPackageError('skill file does not match its digest: ' + path)
    return manifest


def skill_provider(skills_dir):
    """A FastMCP provider serving the verified package."""
    from fastmcp.skills import Skill
    from fastmcp.skills.provider import SkillCatalogProvider
    manifest = verify_package(skills_dir)
    return SkillCatalogProvider([Skill.from_directory(Path(skills_dir) / manifest['name'])]), manifest
