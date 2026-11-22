import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parent.parent
INSTALLER_PATH = ROOT / 'scripts' / 'install_skill.py'
SPEC = importlib.util.spec_from_file_location('service_screener_skill_installer', INSTALLER_PATH)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


def _load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_canonical_skill_is_vendor_neutral():
    canonical = ROOT / 'skills' / 'aws-service-screener'

    assert (canonical / 'SKILL.md').is_file()
    assert not (ROOT / '.kiro' / 'skills' / 'aws-service-screener').exists()
    text = (canonical / 'SKILL.md').read_text(encoding='utf-8')
    assert 'name: aws-service-screener' in text


def test_installer_copies_skill_and_binds_repository(tmp_path):
    source = ROOT / 'skills' / 'aws-service-screener'
    destination = tmp_path / 'harness' / 'skills' / 'aws-service-screener'

    installed = installer.install_skill(source, destination, ROOT)

    assert installed == destination
    assert (destination / 'SKILL.md').is_file()
    metadata = json.loads((destination / '_install.json').read_text())
    assert metadata['repository_path'] == str(ROOT)
    locator = _load_module(destination / 'scripts' / '_repository.py', 'installed_skill_locator')
    assert locator.find_repository_root(destination / 'scripts' / 'run_scan.py') == ROOT


def test_installer_refuses_existing_destination_without_replace(tmp_path):
    source = ROOT / 'skills' / 'aws-service-screener'
    destination = tmp_path / 'skills' / 'aws-service-screener'
    installer.install_skill(source, destination, ROOT)

    with pytest.raises(RuntimeError, match='already exists'):
        installer.install_skill(source, destination, ROOT)


def test_installer_replaces_only_when_explicit(tmp_path):
    source = ROOT / 'skills' / 'aws-service-screener'
    destination = tmp_path / 'skills' / 'aws-service-screener'
    installer.install_skill(source, destination, ROOT)
    (destination / 'old-file').write_text('old')

    installer.install_skill(source, destination, ROOT, replace=True)

    assert not (destination / 'old-file').exists()
    assert (destination / 'SKILL.md').is_file()


def test_installer_preserves_unrelated_sibling_backup(tmp_path):
    source = ROOT / 'skills' / 'aws-service-screener'
    destination = tmp_path / 'skills' / 'aws-service-screener'
    installer.install_skill(source, destination, ROOT)
    unrelated = destination.with_name('.aws-service-screener.backup')
    unrelated.mkdir()
    (unrelated / 'keep').write_text('unrelated')

    installer.install_skill(source, destination, ROOT, replace=True)

    assert (unrelated / 'keep').read_text() == 'unrelated'


def test_installer_rejects_non_skill_destination(tmp_path):
    source = ROOT / 'skills' / 'aws-service-screener'
    destination = tmp_path / 'skills' / 'aws-service-screener'
    destination.parent.mkdir(parents=True)
    destination.write_text('unrelated file')

    with pytest.raises(RuntimeError, match='not the expected Skill'):
        installer.install_skill(source, destination, ROOT, replace=True)


def test_replace_installs_when_destination_is_missing(tmp_path):
    source = ROOT / 'skills' / 'aws-service-screener'
    destination = tmp_path / 'skills' / 'aws-service-screener'

    installer.install_skill(source, destination, ROOT, replace=True)

    assert (destination / 'SKILL.md').is_file()


def test_failed_replacement_restores_previous_skill(tmp_path, monkeypatch):
    source = ROOT / 'skills' / 'aws-service-screener'
    destination = tmp_path / 'skills' / 'aws-service-screener'
    installer.install_skill(source, destination, ROOT)
    marker = destination / 'old-marker'
    marker.write_text('preserve')
    real_replace = installer.os.replace

    def fail_staged_install(source_path, destination_path):
        source_value = Path(source_path)
        if source_value.name == 'aws-service-screener' and source_value.parent.name.startswith('.skill-install-'):
            raise OSError('simulated staged install failure')
        return real_replace(source_path, destination_path)

    monkeypatch.setattr(installer.os, 'replace', fail_staged_install)
    with pytest.raises(OSError, match='simulated'):
        installer.install_skill(source, destination, ROOT, replace=True)

    assert marker.read_text() == 'preserve'


def test_harness_destination_defaults():
    assert installer.PROJECT_DESTINATIONS['kiro'] == Path('.kiro/skills')
    assert installer.PROJECT_DESTINATIONS['claude'] == Path('.claude/skills')
    assert installer.PROJECT_DESTINATIONS['codex'] == Path('.agents/skills')
    assert installer.PROJECT_DESTINATIONS['workbuddy'] == Path('workbuddy/skills')
    assert installer.USER_DESTINATIONS['workbuddy'] == Path('~/.workbuddy/skills')
