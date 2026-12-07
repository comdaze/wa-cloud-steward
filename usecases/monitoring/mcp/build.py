#!/usr/bin/env python3
"""Build the AgentCore Runtime code package (design 5.1, 10).

  build.py --out <dir> [--git-ref SHA] [--skip-deps] [--record-release]

Produces ``<dir>/service-screener-monitor-mcp.zip`` (arm64, Python 3.12): server code, the ``monitor`` shared
package, dependencies from ``requirements.lock`` (``--skip-deps`` omits them, for tests), the skill package
``skills/aws-service-screener`` with ``skills/manifest.json``, and ``data/check-index.json`` (reporter.json
and WA catalog index for ``explain_check``). The build is deterministic: sorted entries, fixed timestamps.

Every check of 5.1 fails the build instead of dropping a file silently.
"""

import argparse
import fnmatch
import hashlib
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MONITORING = HERE.parent
REPOSITORY = MONITORING.parent.parent
SKILL_NAME = 'aws-service-screener'

SKILL_PARTS = ('SKILL.md', 'references', 'assets', 'scripts')
ALLOWED_SUFFIXES = ('.md', '.txt', '.csv', '.py', '.sh', '.js', '.yaml', '.yml', '.toml')
MIME = {'.md': 'text/markdown', '.csv': 'text/csv', '.py': 'text/x-python'}
EXCLUDED_DIRS = ('__pycache__', 'reports')
EXCLUDED_NAMES = ('_install.json',)
EXCLUDED_PATTERNS = ('*-report.json', 'summary-report*', 'remediation-report*', 'trend-summary*', '*.pyc')
MAX_FILE_BYTES = 1024 * 1024
MAX_RESOURCES = 512
MAX_TOTAL_BYTES = 16 * 1024 * 1024
FRONTMATTER_LIMITS = {'name': 64, 'description': 1024, 'compatibility': 500, 'license': 512}
PATH_PATTERNS = (re.compile(r'/Users/'), re.compile(r'/home/'), re.compile(r'[A-Za-z]:\\'))
CREDENTIAL_PATTERNS = (re.compile(r'\b(AKIA|ASIA)[A-Z0-9]{16}\b'), re.compile(r'aws_secret_access_key["\']?\s*[=:]\s*["\']?[A-Za-z0-9/+=]{16,}', re.I))
# shortcut: the secret-key pattern needs an assigned value; run_batch.py lists the bare name as a rejected column.
ALLOW_MARKER = '<!-- build:allow-path -->'
ZIP_TIME = (1980, 1, 1, 0, 0, 0)
RUNTIME_FILES = ('server.py', 'common.py', 'cursor.py', 'audit.py', 'skills.py')


class BuildError(Exception):
    pass


def mime_type(path):
    return MIME.get(Path(path).suffix, 'text/plain')


def read_allowlist(path=None):
    path = Path(path or HERE / 'skill-allowlist.txt')
    if not path.is_file():
        return set()
    return {line.strip() for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.startswith('#')}


def _excluded(relative):
    parts = relative.parts
    name = parts[-1]
    return (any(part in EXCLUDED_DIRS for part in parts[:-1]) or name in EXCLUDED_NAMES or name.startswith('.')
            or any(fnmatch.fnmatch(name, pattern) for pattern in EXCLUDED_PATTERNS))


def collect_skill_files(skill_dir, allowlist=()):
    """Sorted ``[(relative posix path, absolute Path)]`` of the files to ship, or BuildError."""
    skill_dir = Path(skill_dir)
    files, problems = [], []
    for part in SKILL_PARTS:
        base = skill_dir / part
        if not base.exists():
            continue
        for path in sorted([base] if base.is_file() else base.rglob('*')):
            relative = path.relative_to(skill_dir)
            if _excluded(relative):
                continue
            if path.is_symlink():
                continue  # symlinks never ship
            if path.is_dir():
                continue
            posix = relative.as_posix()
            if path.suffix not in ALLOWED_SUFFIXES and posix not in allowlist:
                problems.append('{}: extension {} is not allowed; add the path to mcp/skill-allowlist.txt'.format(
                    posix, path.suffix or '(none)'))
                continue
            if path.stat().st_size > MAX_FILE_BYTES:
                problems.append('{}: larger than 1 MB'.format(posix))
                continue
            files.append((posix, path))
    if problems:
        raise BuildError('; '.join(problems))
    return files


def scan_text(posix, text):
    """Findings of the path and credential scan for one file; honors ``<!-- build:allow-path -->``."""
    problems, skip_line, in_fence, fence_allowed = [], False, False, False
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        for pattern in CREDENTIAL_PATTERNS:  # never excepted
            if pattern.search(line):
                problems.append('{}:{}: looks like a credential'.format(posix, number))
        stripped = line.strip()
        if stripped.startswith('```'):
            if in_fence:
                in_fence, fence_allowed = False, False
                continue
            in_fence, skip_line = True, False
            fence_allowed = number >= 2 and lines[number - 2].strip() == ALLOW_MARKER
            continue
        if stripped == ALLOW_MARKER:
            skip_line = True
            continue
        allowed = fence_allowed if in_fence else skip_line
        if not in_fence:
            skip_line = False
        if not allowed and any(pattern.search(line) for pattern in PATH_PATTERNS):
            problems.append('{}:{}: contains a local absolute path'.format(posix, number))
    return problems


def parse_frontmatter(text):
    match = re.match(r'^---\n(.*?)\n---\n', text, re.S)
    if not match:
        raise BuildError('SKILL.md has no frontmatter')
    import yaml
    return yaml.safe_load(match.group(1))


def check_frontmatter(frontmatter):
    problems = []
    for field, limit in FRONTMATTER_LIMITS.items():
        value = frontmatter.get(field)
        if isinstance(value, str) and len(value) > limit:
            problems.append('frontmatter {} has {} characters (limit {})'.format(field, len(value), limit))
    if frontmatter.get('name') != SKILL_NAME:
        problems.append('frontmatter name must be ' + SKILL_NAME)
    if problems:
        raise BuildError('; '.join(problems))


def build_manifest(skill_dir, git_ref, allowlist=()):
    """Validate the skill and return ``(manifest, files)`` where files is ``[(posix, bytes)]``."""
    files = collect_skill_files(skill_dir, allowlist)
    problems = []
    contents = []
    for posix, path in files:
        data = path.read_bytes()
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError:
            problems.append(posix + ': not UTF-8 text')
            continue
        problems.extend(scan_text(posix, text))
        contents.append((posix, data))
    if problems:
        raise BuildError('; '.join(problems))
    if len(contents) > MAX_RESOURCES:
        raise BuildError('{} resources exceed the limit of {}'.format(len(contents), MAX_RESOURCES))
    if sum(len(data) for _, data in contents) > MAX_TOTAL_BYTES:
        raise BuildError('skill larger than 16 MiB')
    skill_md = dict(contents).get('SKILL.md')
    if skill_md is None:
        raise BuildError('SKILL.md is missing')
    frontmatter = parse_frontmatter(skill_md.decode('utf-8'))
    check_frontmatter(frontmatter)
    entries = [{'path': posix, 'uri': 'skill://{}/{}'.format(SKILL_NAME, posix), 'size': len(data),
                'digest': 'sha256:' + hashlib.sha256(data).hexdigest(), 'mimeType': mime_type(posix)}
               for posix, data in contents]
    package_digest = hashlib.sha256(''.join('{}={}\n'.format(e['path'], e['digest']) for e in entries)
                                    .encode('utf-8')).hexdigest()
    manifest = {'schema': 'service-screener.skill-package.v1', 'name': SKILL_NAME,
                'version': str((frontmatter.get('metadata') or {}).get('version', '')),
                'source_git_ref': git_ref, 'package_digest': 'sha256:' + package_digest, 'files': entries}
    return manifest, contents


def check_release(manifest, release_path, record=False):
    """Same ``metadata.version`` must mean the same content (design 5.1).

    ``mcp/skills-release.json`` maps version to package digest; a changed digest under a known version fails."""
    release_path = Path(release_path)
    releases = json.loads(release_path.read_text(encoding='utf-8')) if release_path.is_file() else {}
    known = releases.get(manifest['version'])
    if known and known != manifest['package_digest']:
        raise BuildError('skill content changed but metadata.version {} was not bumped'.format(manifest['version']))
    if record and not known:
        releases[manifest['version']] = manifest['package_digest']
        release_path.write_text(json.dumps(releases, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def build_check_index(repository):
    """Index of every ``<service>.reporter.json`` check with its Well-Architected mapping."""
    repository = Path(repository)
    catalog = json.loads((repository / 'frameworks' / 'WA' / 'catalog.json').read_text(encoding='utf-8'))
    mappings = json.loads((repository / 'frameworks' / 'WA' / 'check-mappings.json').read_text(encoding='utf-8'))
    bps = {bp['bp_id']: bp for bp in catalog.get('best_practices', [])}
    check_bps = {}
    for bp_id, checks in mappings.items():
        for check in checks:
            if bp_id in bps:
                check_bps.setdefault(check, []).append(bp_id)
    risk_order = {'High': 0, 'Medium': 1, 'Low': 2}
    checks, used = {}, set()
    for path in sorted((repository / 'services').glob('*/*.reporter.json')):
        service = path.name[:-len('.reporter.json')]
        for check_id, card in json.loads(path.read_text(encoding='utf-8')).items():
            if not isinstance(card, dict):
                continue
            key = '{}.{}'.format(service, check_id)
            ids = sorted(check_bps.get(key, []), key=lambda b: (risk_order.get(bps[b].get('risk_level'), 3), b))
            used.update(ids)
            checks[key] = {
                'title': card.get('shortDesc') or check_id, 'description': card.get('^description'),
                'severity': card.get('criticality'), 'category': card.get('category'), 'bp_ids': ids,
                'change_impact': {name: card.get(field) for name, field in (
                    ('downtime', 'downtime'), ('slowness', 'slowness'), ('additional_cost', 'additionalCost'),
                    ('needs_full_test', 'needFullTest'))},
                'documentation': card.get('ref') or [], 'remediation_template': card.get('remediation'),
                'remediation_risk': card.get('remediation_risk'), 'remediation_doc': card.get('remediation_doc')}
    return {'schema': 'service-screener.check-index.v1',
            'catalog_sha256': (catalog.get('source') or {}).get('sha256'), 'checks': checks,
            'best_practices': {bp_id: {'title': bps[bp_id].get('bp_title'), 'risk_level': bps[bp_id].get('risk_level'),
                                       'url': bps[bp_id].get('bp_url'), 'area_id': bps[bp_id].get('area_id')}
                               for bp_id in sorted(used)}}


def _git_ref(repository):
    try:
        return subprocess.run(['git', '-C', str(repository), 'rev-parse', 'HEAD'], capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return 'unknown'


def install_dependencies(target):
    subprocess.run(['uv', 'pip', 'install', '--quiet', '--target', str(target), '--python-platform',
                    'aarch64-manylinux2014', '--python-version', '3.12', '--only-binary', ':all:',
                    '-r', str(HERE / 'requirements.lock')], check=True)


def stage(out_dir, repository=REPOSITORY, git_ref=None, skip_deps=False, record_release=False):
    """Assemble the package tree under ``out_dir/stage``; returns its path."""
    out_dir, repository = Path(out_dir), Path(repository)
    staging = out_dir / 'stage'
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    git_ref = git_ref or _git_ref(repository)
    skill_dir = repository / 'skills' / SKILL_NAME
    manifest, contents = build_manifest(skill_dir, git_ref, read_allowlist())
    check_release(manifest, HERE / 'skills-release.json', record_release)
    if not skip_deps:
        install_dependencies(staging)
    for name in RUNTIME_FILES:
        shutil.copy2(HERE / name, staging / name)
    shutil.copytree(HERE / 'tools', staging / 'tools', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    shutil.copytree(MONITORING / 'src' / 'shared' / 'monitor', staging / 'monitor',
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    root = staging / 'skills'
    for posix, data in contents:
        target = root / SKILL_NAME / posix
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (root / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    (staging / 'data').mkdir()
    (staging / 'data' / 'check-index.json').write_text(
        json.dumps(build_check_index(repository), sort_keys=True, separators=(',', ':')), encoding='utf-8')
    return staging


def make_zip(staging, zip_path):
    """Deterministic zip: sorted names, fixed timestamps and permissions."""
    staging, zip_path = Path(staging), Path(zip_path)
    names = sorted(p for p in staging.rglob('*') if p.is_file() and '__pycache__' not in p.parts)
    with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for path in names:
            info = zipfile.ZipInfo(path.relative_to(staging).as_posix(), ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, path.read_bytes())
    return zip_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out', required=True)
    parser.add_argument('--git-ref')
    parser.add_argument('--skip-deps', action='store_true')
    parser.add_argument('--record-release', action='store_true')
    args = parser.parse_args(argv)
    try:
        staging = stage(args.out, git_ref=args.git_ref, skip_deps=args.skip_deps,
                        record_release=args.record_release)
    except BuildError as error:
        print('build failed: {}'.format(error), file=sys.stderr)
        return 1
    zip_path = make_zip(staging, Path(args.out) / 'service-screener-monitor-mcp.zip')
    print('{} ({} bytes)'.format(zip_path, zip_path.stat().st_size))
    return 0


if __name__ == '__main__':
    sys.exit(main())
