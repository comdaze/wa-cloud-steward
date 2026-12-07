"""Design 11.1 "skill package" and "frontmatter"."""

import hashlib
import json
import shutil
import zipfile

import pytest
from mcp_helpers import REPOSITORY

import build

REAL_SKILL = REPOSITORY / 'skills' / 'aws-service-screener'


@pytest.fixture
def skill(tmp_path):
    """A copy of the real skill that a test can damage."""
    target = tmp_path / 'repo' / 'skills' / 'aws-service-screener'
    shutil.copytree(REAL_SKILL, target, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    return target


def manifest_of(skill, allowlist=()):
    return build.build_manifest(skill, 'deadbee', allowlist)


def test_manifest_lists_each_file_once_with_correct_digest_and_size():
    manifest, contents = manifest_of(REAL_SKILL)
    paths = [e['path'] for e in manifest['files']]
    assert len(paths) == len(set(paths)) and paths[0] == 'SKILL.md' or 'SKILL.md' in paths
    assert 'references/monitoring-mcp.md' in paths
    by_path = dict(contents)
    for entry in manifest['files']:
        data = by_path[entry['path']]
        assert entry['size'] == len(data) and entry['digest'] == 'sha256:' + hashlib.sha256(data).hexdigest()
        assert entry['uri'] == 'skill://aws-service-screener/' + entry['path']
    mime = {e['path']: e['mimeType'] for e in manifest['files']}
    assert mime['SKILL.md'] == 'text/markdown' and mime['assets/accounts.example.csv'] == 'text/csv'
    assert mime['scripts/run_scan.py'] == 'text/x-python'
    assert manifest['source_git_ref'] == 'deadbee' and manifest['package_digest'].startswith('sha256:')
    assert manifest['version'] == '4.5'


def test_real_skill_frontmatter_fits_the_spec():
    text = (REAL_SKILL / 'SKILL.md').read_text(encoding='utf-8')
    frontmatter = build.parse_frontmatter(text)
    assert len(frontmatter['compatibility']) <= 500
    build.check_frontmatter(frontmatter)


def test_frontmatter_too_long_fails(skill):
    path = skill / 'SKILL.md'
    text = path.read_text(encoding='utf-8')
    start = text.index('compatibility: ')
    end = text.index('\nmetadata:')
    path.write_text(text[:start] + 'compatibility: ' + 'x' * 501 + text[end:], encoding='utf-8')
    with pytest.raises(build.BuildError, match='compatibility has 501'):
        manifest_of(skill)


def test_build_is_deterministic(tmp_path):
    first = build.make_zip(build.stage(tmp_path / 'a', skip_deps=True, git_ref='deadbee'), tmp_path / 'a.zip')
    second = build.make_zip(build.stage(tmp_path / 'b', skip_deps=True, git_ref='deadbee'), tmp_path / 'b.zip')
    assert first.read_bytes() == second.read_bytes()
    names = zipfile.ZipFile(first).namelist()
    assert names == sorted(names, key=lambda n: n.split('/')) and 'server.py' in names and 'data/check-index.json' in names
    assert 'skills/manifest.json' in names and not any('tests/' in n or 'smoke/' in n for n in names)


def test_too_many_resources_and_too_large(skill, monkeypatch):
    monkeypatch.setattr(build, 'MAX_RESOURCES', 5)
    with pytest.raises(build.BuildError, match='exceed the limit'):
        manifest_of(skill)
    monkeypatch.setattr(build, 'MAX_RESOURCES', 512)
    monkeypatch.setattr(build, 'MAX_TOTAL_BYTES', 1000)
    with pytest.raises(build.BuildError, match='16 MiB'):
        manifest_of(skill)


def test_absolute_path_and_credentials_fail(skill):
    doc = skill / 'references' / 'security.md'
    original = doc.read_text(encoding='utf-8')
    doc.write_text(original + '\nsee /home/someone/x\n', encoding='utf-8')
    with pytest.raises(build.BuildError, match='security.md:.*absolute path'):
        manifest_of(skill)
    doc.write_text(original + '\nkey AKIAABCDEFGHIJKLMNOP\n', encoding='utf-8')
    with pytest.raises(build.BuildError, match='credential'):
        manifest_of(skill)
    doc.write_text(original + '\naws_secret_access_key = abcdefghijklmnopqrstuvwxyz0123456789ABCD\n', encoding='utf-8')
    with pytest.raises(build.BuildError, match='credential'):
        manifest_of(skill)


def test_allow_path_marker_passes_paths_but_never_credentials(skill):
    doc = skill / 'references' / 'security.md'
    original = doc.read_text(encoding='utf-8')
    doc.write_text(original + '\n<!-- build:allow-path -->\nexample /home/user/.aws/config\n', encoding='utf-8')
    manifest_of(skill)
    doc.write_text(original + '\n<!-- build:allow-path -->\n```\n/Users/me/x\n/home/me/y\n```\nafter /home/z\n',
                   encoding='utf-8')
    with pytest.raises(build.BuildError, match=r':\d+: contains a local absolute path'):  # only the line after
        manifest_of(skill)
    doc.write_text(original + '\n<!-- build:allow-path -->\n```\n/Users/me/x\n/home/me/y\n```\n', encoding='utf-8')
    manifest_of(skill)
    doc.write_text(original + '\n<!-- build:allow-path -->\nAKIAABCDEFGHIJKLMNOP /home/x\n', encoding='utf-8')
    with pytest.raises(build.BuildError, match='credential'):
        manifest_of(skill)


def test_json_needs_the_allowlist_and_reports_never_ship(skill):
    (skill / 'assets' / 'schema.json').write_text('{}', encoding='utf-8')
    with pytest.raises(build.BuildError, match='schema.json: extension .json'):
        manifest_of(skill)
    manifest, _ = manifest_of(skill, {'assets/schema.json'})
    assert 'assets/schema.json' in [e['path'] for e in manifest['files']]
    (skill / 'assets' / 'schema.json').unlink()
    for name in ('x-report.json', 'summary-report.md', 'remediation-report.json', 'trend-summary.md',
                 '_install.json', '.hidden.md', 'junk.pyc'):
        (skill / 'assets' / name).write_text('x', encoding='utf-8')
    (skill / 'reports').mkdir()
    (skill / 'reports' / 'run.md').write_text('x', encoding='utf-8')
    (skill / 'scripts' / '__pycache__').mkdir()
    (skill / 'scripts' / '__pycache__' / 'a.cpython-312.pyc').write_bytes(b'x')
    (skill / 'assets' / 'link.md').symlink_to(skill / 'SKILL.md')
    manifest, _ = manifest_of(skill)
    paths = {e['path'] for e in manifest['files']}
    assert paths == {e['path'] for e in manifest_of(REAL_SKILL)[0]['files']}


def test_oversize_file_fails(skill):
    (skill / 'references' / 'big.md').write_text('x' * (build.MAX_FILE_BYTES + 1), encoding='utf-8')
    with pytest.raises(build.BuildError, match='larger than 1 MB'):
        manifest_of(skill)


def test_changed_content_needs_a_new_version(skill, tmp_path):
    releases = tmp_path / 'releases.json'
    manifest, _ = manifest_of(skill)
    build.check_release(manifest, releases, record=True)
    build.check_release(manifest, releases)  # same content, same version
    (skill / 'references' / 'security.md').write_text('changed\n', encoding='utf-8')
    changed, _ = manifest_of(skill)
    with pytest.raises(build.BuildError, match='was not bumped'):
        build.check_release(changed, releases)
    text = (skill / 'SKILL.md').read_text(encoding='utf-8').replace('version: "4.5"', 'version: "4.6"')
    (skill / 'SKILL.md').write_text(text, encoding='utf-8')
    bumped, _ = manifest_of(skill)
    build.check_release(bumped, releases, record=True)
    assert set(json.loads(releases.read_text())) == {'4.5', '4.6'}


def test_committed_release_matches_the_skill():
    """Editing the skill without bumping metadata.version (and re-recording) fails here and in the build."""
    manifest, _ = manifest_of(REAL_SKILL)
    build.check_release(manifest, build.HERE / 'skills-release.json')
    assert manifest['version'] in json.loads((build.HERE / 'skills-release.json').read_text())


def test_check_index_covers_the_reporters():
    index = build.build_check_index(REPOSITORY)
    check = index['checks']['ec2.EC2NewGen']
    assert check['severity'] == 'L' and check['title'] and check['description']
    assert any(bp_id in index['best_practices'] for check in index['checks'].values() for bp_id in check['bp_ids'])
    assert len(index['checks']) > 500 and index['catalog_sha256']
