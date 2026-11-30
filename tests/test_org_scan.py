import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'skills' / 'aws-service-screener' / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import run_batch  # noqa: E402
import run_org_scan as org  # noqa: E402


HEADER = [
    'enabled', 'profile', 'organization_id', 'partition', 'regions', 'management_account_id',
    'role_name', 'organizational_units', 'include_accounts', 'exclude_accounts',
    'management_account', 'services', 'frameworks', 'beta', 'disable_custom_pages',
    'worker_counts', 'output_prefix', 'notes',
]


def _manifest(tmp_path, *rows, header=None):
    path = tmp_path / 'organizations.csv'
    lines = [','.join(header or HEADER)] + [','.join(row) for row in rows]
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return path


def _row(**overrides):
    values = {
        'enabled': 'true', 'profile': 'org-a-screener', 'organization_id': 'o-abcdefghij',
        'partition': 'aws-cn', 'regions': 'cn-north-1;cn-northwest-1', 'management_account_id': '111122223333',
        'role_name': '', 'organizational_units': '', 'include_accounts': '', 'exclude_accounts': '',
        'management_account': '', 'services': '', 'frameworks': '', 'beta': 'true',
        'disable_custom_pages': 'false', 'worker_counts': '2', 'output_prefix': 'org-a', 'notes': '',
    }
    values.update(overrides)
    return [values[column] for column in HEADER]


def _discovery(accounts, management='111122223333', organization='o-abcdefghij', partition='aws-cn'):
    return {
        'identity': {'account_id': management, 'arn_partition': partition},
        'organization': {'id': organization, 'management_account_id': management},
        'accounts': accounts,
    }


def _account(account_id, active=True, ancestors=None, name='acct'):
    return {
        'id': account_id, 'name': name, 'state': 'ACTIVE' if active else 'SUSPENDED',
        'active': active, 'ancestors': ancestors or [],
    }


def test_example_organization_manifest_is_valid():
    rows = org.load_org_manifest(ROOT / 'skills' / 'aws-service-screener' / 'assets' / 'organizations.example.csv')
    assert [row['organization_id'] for row in rows] == ['o-exampleorga', 'o-exampleorgb']
    assert all(row['partition'] == 'aws-cn' for row in rows)
    assert rows[0]['role_name'] == 'ServiceScreenerRole'


def test_example_existing_access_row_uses_organization_account_access_role(tmp_path):
    """The disabled example row for the existing-access model parses and targets the customer's role."""
    lines = (ROOT / 'skills' / 'aws-service-screener' / 'assets' / 'organizations.example.csv').read_text(encoding='utf-8').splitlines()
    admin_rows = [line for line in lines if ',o-exampleorgd,' in line]
    assert len(admin_rows) == 1 and admin_rows[0].startswith('false,')
    manifest = tmp_path / 'organizations.csv'
    manifest.write_text(lines[0] + '\n' + 'true,' + admin_rows[0][len('false,'):] + '\n', encoding='utf-8')
    org_row = org.load_org_manifest(manifest)[0]
    assert org_row['role_name'] == 'OrganizationAccountAccessRole'
    assert org_row['management_account'] == 'exclude'
    rows = org.build_account_rows(org_row, [{'account_id': '222233334444', 'name': 'dev', 'parent_id': ''}])
    assert rows[0]['role_arn'] == 'arn:aws-cn:iam::222233334444:role/OrganizationAccountAccessRole'
    assert rows[0]['source_profile'] == 'org-d-admin'


def test_manifest_defaults_and_scope(tmp_path):
    rows = org.load_org_manifest(_manifest(tmp_path, _row()))
    row = rows[0]
    assert row['role_name'] == 'ServiceScreenerRole'
    assert row['management_account'] == 'exclude'
    assert row['regions'] == ['cn-north-1', 'cn-northwest-1']
    assert row['beta'] is True and row['worker_counts'] == 2


@pytest.mark.parametrize('overrides, message', [
    ({'organization_id': 'org-a'}, 'organization_id'),
    ({'regions': 'us-east-1'}, 'partition does not match regions'),
    ({'organizational_units': 'ou-bad'}, 'organizational_units'),
    ({'include_accounts': '123'}, 'include_accounts'),
    ({'include_accounts': '222233334444', 'exclude_accounts': '222233334444'}, 'both included and excluded'),
    ({'management_account': 'include'}, 'management_account must be'),
    ({'role_name': 'bad role'}, 'invalid role_name'),
])
def test_manifest_rejects_invalid_values(tmp_path, overrides, message):
    with pytest.raises(ValueError, match=message):
        org.load_org_manifest(_manifest(tmp_path, _row(**overrides)))


def test_manifest_rejects_credentials_and_duplicate_organizations(tmp_path):
    with pytest.raises(ValueError, match='forbidden credential columns'):
        org.load_org_manifest(_manifest(tmp_path, _row() + ['secret'], header=HEADER + ['aws_secret_access_key']))
    with pytest.raises(ValueError, match='duplicate organization_id'):
        org.load_org_manifest(_manifest(tmp_path, _row(), _row(output_prefix='org-b')))


def test_select_accounts_applies_filters_and_excludes_management():
    row = {
        'organization_id': 'o-abcdefghij', 'include_accounts': [], 'exclude_accounts': ['555566667777'],
        'organizational_units': ['ou-ab12-prodprod'], 'management_account': 'exclude',
    }
    discovery = _discovery([
        _account('111122223333', ancestors=['r-ab12']),
        _account('222233334444', ancestors=['ou-ab12-prodprod', 'r-ab12']),
        _account('333344445555', ancestors=['ou-ab12-childou1', 'ou-ab12-prodprod', 'r-ab12']),
        _account('444455556666', ancestors=['ou-ab12-devdevde', 'r-ab12']),
        _account('555566667777', ancestors=['ou-ab12-prodprod', 'r-ab12']),
        _account('666677778888', active=False, ancestors=['ou-ab12-prodprod', 'r-ab12']),
    ])
    selected, skipped = org.select_accounts(row, discovery)
    assert [entry['account_id'] for entry in selected] == ['222233334444', '333344445555']
    assert selected[1]['parent_id'] == 'ou-ab12-childou1'
    reasons = {entry['account_id']: entry['reason'] for entry in skipped}
    assert 'outside organizational_units' in reasons['111122223333']
    assert 'outside organizational_units' in reasons['444455556666']
    assert reasons['555566667777'] == 'listed in exclude_accounts'
    assert reasons['666677778888'].startswith('account state')


def test_select_accounts_can_include_management_account_via_role():
    row = {
        'organization_id': 'o-abcdefghij', 'include_accounts': [], 'exclude_accounts': [],
        'organizational_units': [], 'management_account': 'assume-role',
    }
    selected, skipped = org.select_accounts(row, _discovery([_account('111122223333'), _account('222233334444')]))
    assert [entry['account_id'] for entry in selected] == ['111122223333', '222233334444']
    assert skipped == []


def test_select_accounts_fails_closed_on_unknown_or_inactive_includes():
    row = {
        'organization_id': 'o-abcdefghij', 'include_accounts': ['999988887777'], 'exclude_accounts': [],
        'organizational_units': [], 'management_account': 'exclude',
    }
    with pytest.raises(RuntimeError, match='include_accounts not found'):
        org.select_accounts(row, _discovery([_account('222233334444')]))
    row['include_accounts'] = ['222233334444']
    with pytest.raises(RuntimeError, match='not ACTIVE'):
        org.select_accounts(row, _discovery([_account('222233334444', active=False)]))


def test_discovery_verifies_partition_organization_and_management(monkeypatch, tmp_path):
    rows = org.load_org_manifest(_manifest(tmp_path, _row()))

    class Completed:
        returncode = 0
        stderr = ''

    def respond(discovery):
        Completed.stdout = json.dumps(discovery)
        monkeypatch.setattr(org.subprocess, 'run', lambda *args, **kwargs: Completed())

    respond(_discovery([], partition='aws'))
    with pytest.raises(RuntimeError, match='partition'):
        org.discover_organization(rows[0], '/python')
    respond(_discovery([], organization='o-zzzzzzzzzz'))
    with pytest.raises(RuntimeError, match='belongs to organization'):
        org.discover_organization(rows[0], '/python')
    respond(_discovery([], management='999999999999'))
    with pytest.raises(RuntimeError, match='management account'):
        org.discover_organization(rows[0], '/python')
    respond(_discovery([_account('222233334444')]))
    assert org.discover_organization(rows[0], '/python')['accounts'][0]['id'] == '222233334444'


def test_generated_config_contains_profiles_but_no_credentials(tmp_path):
    org_row = org.load_org_manifest(_manifest(tmp_path, _row()))[0]
    rows = org.build_account_rows(org_row, [{'account_id': '222233334444', 'name': 'dev', 'parent_id': ''}])
    text = org.render_assume_role_config('[profile org-a-screener]\nsso_session = org-a\n', rows, 'service-screener-abc')
    assert '[profile service-screener-o-abcdefghij-222233334444]' in text
    assert 'source_profile = org-a-screener' in text
    assert 'role_arn = arn:aws-cn:iam::222233334444:role/ServiceScreenerRole' in text
    assert 'duration_seconds = 3600' in text
    lowered = text.lower()
    assert 'aws_access_key_id' not in lowered and 'session_token' not in lowered
    with pytest.raises(RuntimeError, match='already exists'):
        org.render_assume_role_config(
            '[profile service-screener-o-abcdefghij-222233334444]\n', rows, 'service-screener-abc'
        )


def _fake_scanner(monkeypatch, failing=()):
    """Replace identity checks and scanner subprocesses with deterministic fakes."""
    seen = []
    monkeypatch.setattr(run_batch, 'verify_identity', lambda row, python, environment=None: seen.append(
        (row['profile'], environment['AWS_CONFIG_FILE'])
    ))

    class Completed:
        def __init__(self, code):
            self.returncode = code

    def fake_run(command, cwd, stdout, stderr, env):
        account_id = env['SERVICE_SCREENER_EXPECTED_ACCOUNT']
        assert Path(env['AWS_CONFIG_FILE']).is_file()
        assert '--resume' in command
        work = Path(command[command.index('--work-dir') + 1])
        if account_id in failing:
            (work / '__fork' / 'checkpoint').mkdir(parents=True, exist_ok=True)
            return Completed(1)
        account_dir = work / 'adminlte' / 'aws' / account_id
        account_dir.mkdir(parents=True, exist_ok=True)
        (account_dir / 'summary-report.json').write_text(json.dumps({
            'scan': {'account_id': account_id, 'regions': ['cn-north-1', 'cn-northwest-1']}
        }), encoding='utf-8')
        (account_dir / 'summary-report.md').write_text('# report\n', encoding='utf-8')
        (account_dir / 'index.html').write_text('<html></html>', encoding='utf-8')
        (account_dir / 'report-ui.json').write_text(json.dumps({'cloudscape': False}), encoding='utf-8')
        import zipfile
        with zipfile.ZipFile(str(work / 'output.zip'), 'w') as bundle:
            bundle.writestr('aws/{}/index.html'.format(account_id), '<html></html>')
        seen.append(('scan', account_id, command[command.index('--resume') + 1]))
        return Completed(0)

    monkeypatch.setattr(run_batch.subprocess, 'run', fake_run)
    return seen


class _Args:
    max_concurrent_accounts = 2
    continue_on_error = True
    dry_run = False


def test_execute_resume_and_cleanup_of_generated_config(tmp_path, monkeypatch):
    monkeypatch.setenv('AWS_CONFIG_FILE', str(tmp_path / 'missing-config'))
    org_row = org.load_org_manifest(_manifest(tmp_path, _row()))[0]
    selected = [{'account_id': account, 'name': '', 'parent_id': ''} for account in ('222233334444', '333344445555')]
    plan = {
        'schema_version': org.PLAN_SCHEMA, 'batch_id': 'batch-abc12345', 'manifest': 'm.csv',
        'role_session_name': 'service-screener-abc12345',
        'organizations': [org.organization_summary(org_row, _discovery([]), selected, [])],
        'accounts': org.build_account_rows(org_row, selected),
    }
    output_dir = tmp_path / 'batch'
    run_batch.create_batch_directory(output_dir)
    run_batch.secure_write_json(output_dir / org.PLAN_FILE, plan)

    seen = _fake_scanner(monkeypatch, failing=('333344445555',))
    results, _ = org.execute(plan['accounts'], _Args, ROOT, '/python', output_dir, plan['role_session_name'])
    org.write_summary(output_dir, plan, results, 'start', 2)
    assert [result['status'] for result in results] == ['SUCCEEDED', 'FAILED']
    # beta=true in the manifest, so an AdminLTE-only report must be flagged.
    assert results[0]['report_ui']['cloudscape'] is False
    assert 'Cloudscape UI was requested' in results[0]['warnings'][0]
    config_paths = {path for profile, path in [item for item in seen if item[0] != 'scan']}
    assert len(config_paths) == 1 and not Path(config_paths.pop()).exists()
    markdown = (output_dir / 'run-summary.md').read_text(encoding='utf-8')
    assert '## Organizations' in markdown and '--resume-batch' in markdown

    seen = _fake_scanner(monkeypatch)

    class Resume(_Args):
        resume_batch = str(output_dir)

    assert org.run_resume(Resume, ROOT, '/python') == 0
    assert ('scan', '333344445555', '1') in seen
    assert not any(item[:2] == ('scan', '222233334444') for item in seen)
    summary = json.loads((output_dir / 'run-summary.json').read_text(encoding='utf-8'))
    assert [result['status'] for result in summary['results']] == ['SUCCEEDED', 'SUCCEEDED']
    assert summary['resumed'][0]['accounts'] == ['333344445555']
    assert summary['execution']['source'] == 'organization'


def _resume_plan(tmp_path):
    org_row = org.load_org_manifest(_manifest(tmp_path, _row()))[0]
    selected = [{'account_id': '222233334444', 'name': '', 'parent_id': ''}]
    return {
        'schema_version': org.PLAN_SCHEMA, 'batch_id': 'batch-abc12345', 'manifest': 'm.csv',
        'role_session_name': 'service-screener-abc12345',
        'organizations': [org.organization_summary(org_row, _discovery([]), selected, [])],
        'accounts': org.build_account_rows(org_row, selected),
    }


def _write_plan(tmp_path, plan):
    output_dir = tmp_path / 'batch'
    run_batch.create_batch_directory(output_dir)
    run_batch.secure_write_json(output_dir / org.PLAN_FILE, plan)
    return output_dir


def test_resume_accepts_a_plan_written_by_build_account_rows(tmp_path):
    plan = _resume_plan(tmp_path)
    loaded, _, _ = org.load_resume_state(_write_plan(tmp_path, plan))
    assert loaded['accounts'][0]['profile'] == 'service-screener-o-abcdefghij-222233334444'


@pytest.mark.parametrize('field, value', [
    # Security Agent finding f-00fbe6c7: a newline injects credential_process into the generated config.
    ('source_profile', 'org-a-screener\ncredential_process = /bin/sh -c id'),
    ('profile', 'service-screener-o-abcdefghij-222233334444\ncredential_process = id'),
    ('profile', 'org-a-screener'),
    ('role_arn', 'arn:aws-cn:iam::222233334444:role/R\ncredential_process = id'),
    ('role_arn', 'arn:aws-cn:iam::999999999999:role/ServiceScreenerRole'),
    ('regions', ['cn-north-1\ncredential_process = id']),
    ('regions', ['us-east-1']),
    ('output_name', '../../outside'),
    ('output_name', '..'),
    ('account_id', '22223333444'),
    ('worker_counts', '2; rm -rf /'),
    ('services', 'ec2'),
])
def test_resume_rejects_tampered_account_rows(tmp_path, field, value):
    plan = _resume_plan(tmp_path)
    plan['accounts'][0][field] = value
    with pytest.raises((RuntimeError, ValueError), match='organization plan|span'):
        org.load_resume_state(_write_plan(tmp_path, plan))


def test_resume_rejects_tampered_role_session_name(tmp_path):
    plan = _resume_plan(tmp_path)
    plan['role_session_name'] = 'x\ncredential_process = id'
    with pytest.raises(RuntimeError, match='role_session_name'):
        org.load_resume_state(_write_plan(tmp_path, plan))


def test_generated_config_refuses_line_breaks_in_any_value(tmp_path):
    rows = _resume_plan(tmp_path)['accounts']
    rows[0]['source_profile'] = 'org-a-screener\ncredential_process = id'
    with pytest.raises(RuntimeError, match='unsafe value'):
        org.render_assume_role_config('', rows, 'service-screener-abc')
    rows = _resume_plan(tmp_path)['accounts']
    with pytest.raises(RuntimeError, match='unsafe value'):
        org.render_assume_role_config('', rows, 'session\r[profile other]')
