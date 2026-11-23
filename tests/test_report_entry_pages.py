"""Regression tests for the AdminLTE/Cloudscape entry pages.

A beta run used to rename the AdminLTE dashboard to index-legacy.html before
the Cloudscape build. When the build failed, the report had no index.html
while every AdminLTE Home link still pointed to it.
"""

import json
import os

import pytest

from services.PageBuilder import PageBuilder
from utils.Config import Config
from utils.OutputGenerator import OutputGenerator


@pytest.fixture
def account_folder(tmp_path, monkeypatch):
    folder = tmp_path / 'aws' / '111122223333'
    folder.mkdir(parents=True)
    Config.set('stsInfo', {'Account': '111122223333'})
    Config.set('HTML_ACCOUNT_FOLDER_FULLPATH', str(folder))
    yield folder
    Config.set('ADMINLTE_HOME_PAGE', 'index.html')


def _fake_legacy(generator):
    def build():
        with open(os.path.join(generator.html_folder, 'index.html'), 'w', encoding='utf-8') as page:
            page.write('<html>AdminLTE dashboard</html>')
        generator._preserve_legacy_index()
    return build


def test_failed_cloudscape_build_keeps_adminlte_index(account_folder, monkeypatch):
    generator = OutputGenerator(beta_mode=True)
    monkeypatch.setattr(generator, '_generate_legacy', _fake_legacy(generator))
    monkeypatch.setattr(generator, '_build_react_app', lambda: False)

    outcome = generator.generate({}, ['cn-north-1'])

    assert outcome['cloudscape'] is False
    assert (account_folder / 'index.html').read_text(encoding='utf-8') == '<html>AdminLTE dashboard</html>'
    assert (account_folder / 'index-legacy.html').is_file()
    assert Config.get('ADMINLTE_HOME_PAGE') == 'index-legacy.html'
    recorded = json.loads((account_folder / 'report-ui.json').read_text(encoding='utf-8'))
    assert recorded['cloudscape_requested'] is True and recorded['cloudscape'] is False


def test_embed_failure_does_not_replace_index(account_folder, monkeypatch):
    generator = OutputGenerator(beta_mode=True)
    monkeypatch.setattr(generator, '_generate_legacy', _fake_legacy(generator))
    monkeypatch.setattr(generator, '_build_react_app', lambda: True)

    def broken_embed():
        raise FileNotFoundError('dist/index.html missing')

    monkeypatch.setattr(generator, '_embed_data', broken_embed)
    outcome = generator.generate({}, ['cn-north-1'])

    assert outcome['cloudscape'] is False
    assert 'AdminLTE dashboard' in (account_folder / 'index.html').read_text(encoding='utf-8')


def test_successful_cloudscape_build_replaces_index_and_keeps_legacy(account_folder, monkeypatch):
    generator = OutputGenerator(beta_mode=True)
    monkeypatch.setattr(generator, '_generate_legacy', _fake_legacy(generator))
    monkeypatch.setattr(generator, '_build_react_app', lambda: True)

    def embed():
        with open(os.path.join(generator.html_folder, 'index.html'), 'w', encoding='utf-8') as page:
            page.write('<html>Cloudscape</html>')

    monkeypatch.setattr(generator, '_embed_data', embed)
    outcome = generator.generate({}, ['cn-north-1'])

    assert outcome['cloudscape'] is True
    assert (account_folder / 'index.html').read_text(encoding='utf-8') == '<html>Cloudscape</html>'
    assert 'AdminLTE dashboard' in (account_folder / 'index-legacy.html').read_text(encoding='utf-8')


def test_non_beta_run_links_home_to_index(account_folder, monkeypatch):
    generator = OutputGenerator(beta_mode=False)
    monkeypatch.setattr(generator, '_generate_legacy', _fake_legacy(generator))
    outcome = generator.generate({}, ['cn-north-1'])
    assert outcome['cloudscape_requested'] is False
    assert not (account_folder / 'index-legacy.html').exists()
    assert Config.get('ADMINLTE_HOME_PAGE') == 'index.html'


@pytest.mark.parametrize('home_page', ['index.html', 'index-legacy.html'])
def test_sidebar_home_link_follows_configured_entry(account_folder, home_page):
    Config.set('ADMINLTE_HOME_PAGE', home_page)
    builder = PageBuilder.__new__(PageBuilder)
    builder.service = 'ec2'
    builder.isHome = False
    builder.services = {}
    builder.frameworks = []
    Config.set('CustomPage::Pages', None)
    sidebar = '\n'.join(builder.buildNav())
    assert '<a href="{}" class="nav-link'.format(home_page) in sidebar
    assert '{$HOME_PAGE}' not in sidebar
