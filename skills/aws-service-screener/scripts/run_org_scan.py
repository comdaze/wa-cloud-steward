#!/usr/bin/env python3
"""Discover AWS Organizations accounts and scan them through one source profile.

Each manifest row names one organization and one source profile, normally an
IAM Identity Center permission set in the management or delegated-administrator
account. The runner:

1. verifies the source identity, partition, and organization with read-only
   STS and Organizations calls;
2. lists ACTIVE accounts and applies OU, include, exclude, and
   management-account filters;
3. scans every selected account in an isolated batch worker through a generated
   shared-config assume-role profile.

The generated profile looks like this:

    [profile service-screener-o-example-111122223333]
    source_profile = org-a-screener
    role_arn = arn:aws-cn:iam::111122223333:role/ServiceScreenerRole
    duration_seconds = 3600

Botocore turns it into a refreshable AssumeRole provider. Each account gets its
role session only when its worker starts and renews it before the one-hour
role-chaining limit, so neither the batch nor a single long account scan is
bounded by one hour while the source session is valid. No STS credentials are
written to disk, logs, manifests, or reports. The generated config contains
profile definitions only and is deleted when the run ends.
"""

import argparse
import json
import os
import re
import shutil
# subprocess runs fixed argv lists only; shell mode is never used.
import subprocess  # nosec B404
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import run_batch as batch  # noqa: E402
from _repository import find_repository_root  # noqa: E402


REQUIRED_COLUMNS = ('profile', 'organization_id', 'partition', 'regions')
OPTIONAL_COLUMNS = {
    'enabled', 'management_account_id', 'role_name', 'organizational_units',
    'include_accounts', 'exclude_accounts', 'management_account', 'services',
    'frameworks', 'beta', 'cloudscape', 'disable_custom_pages', 'worker_counts',
    'output_prefix', 'notes',
}
ALLOWED_COLUMNS = set(REQUIRED_COLUMNS) | OPTIONAL_COLUMNS
ORGANIZATION_PATTERN = re.compile(r'^o-[a-z0-9]{10,32}$')
PARENT_PATTERN = re.compile(r'^(?:r-[0-9a-z]{4,32}|ou-[0-9a-z]{4,32}-[a-z0-9]{8,32})$')
ROLE_NAME_PATTERN = re.compile(r'^[A-Za-z0-9_+=,.@-]{1,64}$')
MANAGEMENT_MODES = ('exclude', 'assume-role')
DEFAULT_ROLE_NAME = 'ServiceScreenerRole'
ROLE_SESSION_SECONDS = 3600
PLAN_SCHEMA = 'service-screener.organization-plan.v1'
PLAN_FILE = 'organization-plan.json'
GENERATED_PROFILE_PREFIX = 'service-screener-'
ROLE_SESSION_NAME_PATTERN = re.compile(r'^[A-Za-z0-9_+=,.@-]{2,64}$')
ROLE_ARN_PATTERN = re.compile(r'^arn:(aws|aws-cn):iam::(\d{12}):role/([A-Za-z0-9_+=,.@-]{1,64})$')
# Control characters (including CR/LF) and section brackets never belong in a generated INI value.
INI_UNSAFE_PATTERN = re.compile(r'[\x00-\x1f\x7f\[\]]')


def load_org_manifest(path):
    """Validate an organization manifest without calling AWS."""
    rows = []
    for row_number, raw in batch.read_manifest_rows(path, REQUIRED_COLUMNS, ALLOWED_COLUMNS):
        profile = str(raw.get('profile') or '').strip()
        organization_id = str(raw.get('organization_id') or '').strip()
        partition = str(raw.get('partition') or '').strip()
        if batch.PROFILE_PATTERN.fullmatch(profile) is None:
            raise ValueError('row {}: invalid profile name'.format(row_number))
        if ORGANIZATION_PATTERN.fullmatch(organization_id) is None:
            raise ValueError('row {}: organization_id must look like o-xxxxxxxxxx'.format(row_number))
        regions = batch.parse_regions(raw, partition, row_number)

        management_account_id = str(raw.get('management_account_id') or '').strip()
        if management_account_id and batch.ACCOUNT_PATTERN.fullmatch(management_account_id) is None:
            raise ValueError('row {}: management_account_id must be 12 digits'.format(row_number))
        role_name = str(raw.get('role_name') or DEFAULT_ROLE_NAME).strip()
        if ROLE_NAME_PATTERN.fullmatch(role_name) is None:
            raise ValueError('row {}: invalid role_name'.format(row_number))
        parents = batch.split_values(raw.get('organizational_units'))
        if any(PARENT_PATTERN.fullmatch(parent) is None for parent in parents):
            raise ValueError('row {}: organizational_units must contain root or OU IDs'.format(row_number))
        include_accounts = batch.split_values(raw.get('include_accounts'))
        exclude_accounts = batch.split_values(raw.get('exclude_accounts'))
        for field, values in (('include_accounts', include_accounts), ('exclude_accounts', exclude_accounts)):
            if any(batch.ACCOUNT_PATTERN.fullmatch(value) is None for value in values):
                raise ValueError('row {}: {} must contain 12-digit account IDs'.format(row_number, field))
        overlap = sorted(set(include_accounts) & set(exclude_accounts))
        if overlap:
            raise ValueError('row {}: accounts both included and excluded: {}'.format(row_number, ', '.join(overlap)))
        management_mode = str(raw.get('management_account') or 'exclude').strip().lower()
        if management_mode not in MANAGEMENT_MODES:
            raise ValueError('row {}: management_account must be exclude or assume-role'.format(row_number))
        output_prefix = str(raw.get('output_prefix') or organization_id).strip()
        if batch.NAME_PATTERN.fullmatch(output_prefix) is None:
            raise ValueError('row {}: invalid output_prefix'.format(row_number))

        row = {
            'row': row_number,
            'profile': profile,
            'organization_id': organization_id,
            'partition': partition,
            'regions': regions,
            'management_account_id': management_account_id,
            'role_name': role_name,
            'organizational_units': parents,
            'include_accounts': include_accounts,
            'exclude_accounts': exclude_accounts,
            'management_account': management_mode,
            'output_prefix': output_prefix,
            'notes': str(raw.get('notes') or '').strip(),
        }
        row.update(batch.parse_scan_options(raw, row_number))
        rows.append(row)

    if not rows:
        raise ValueError('manifest has no enabled organization rows')
    for field in ('organization_id', 'output_prefix'):
        values = [row[field] for row in rows]
        duplicates = sorted({value for value in values if values.count(value) > 1})
        if duplicates:
            raise ValueError('duplicate {} values: {}'.format(field, ', '.join(duplicates)))
    return rows


def discover_organization(org_row, python_executable, environment=None):
    """Run the read-only discovery helper and verify the source identity."""
    command = [
        python_executable, str(SCRIPT_DIR / '_org_discovery.py'),
        '--profile', org_row['profile'], '--region', org_row['regions'][0],
    ]
    if org_row['organizational_units']:
        command.append('--resolve-ancestors')
    # Every argument was validated by load_org_manifest; no shell is involved.
    completed = subprocess.run(  # nosec B603
        command, capture_output=True, text=True, timeout=600, env=environment
    )
    if completed.returncode != 0:
        detail = batch._error_tail(completed.stderr)
        raise RuntimeError('organization discovery failed for profile {}{}'.format(
            org_row['profile'], ': {}'.format(detail) if detail else ''
        ))
    try:
        discovery = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError('organization discovery returned invalid output') from error

    identity = discovery.get('identity') or {}
    organization = discovery.get('organization') or {}
    if identity.get('arn_partition') != org_row['partition']:
        raise RuntimeError('profile {} resolved to partition {}, expected {}'.format(
            org_row['profile'], identity.get('arn_partition') or 'unknown', org_row['partition']
        ))
    if organization.get('id') != org_row['organization_id']:
        raise RuntimeError('profile {} belongs to organization {}, expected {}'.format(
            org_row['profile'], organization.get('id') or 'unknown', org_row['organization_id']
        ))
    expected_management = org_row['management_account_id']
    if expected_management and organization.get('management_account_id') != expected_management:
        raise RuntimeError('organization {} management account is {}, expected {}'.format(
            org_row['organization_id'], organization.get('management_account_id') or 'unknown',
            expected_management,
        ))
    return discovery


def select_accounts(org_row, discovery):
    """Apply manifest filters to discovered accounts. Fail closed on unknown includes."""
    accounts = {account['id']: account for account in discovery.get('accounts') or []}
    management_id = (discovery.get('organization') or {}).get('management_account_id', '')
    include = set(org_row['include_accounts'])
    exclude = set(org_row['exclude_accounts'])
    parents = set(org_row['organizational_units'])

    unknown = sorted(account_id for account_id in include if account_id not in accounts)
    if unknown:
        raise RuntimeError('organization {}: include_accounts not found: {}'.format(
            org_row['organization_id'], ', '.join(unknown)
        ))

    selected, skipped = [], []
    for account_id in sorted(accounts):
        account = accounts[account_id]
        ancestors = account.get('ancestors') or []
        reason = None
        if not account.get('active'):
            reason = 'account state is {}'.format(account.get('state') or 'unknown')
        elif include and account_id not in include:
            reason = 'not listed in include_accounts'
        elif account_id in exclude:
            reason = 'listed in exclude_accounts'
        elif parents and not parents.intersection(ancestors):
            reason = 'outside organizational_units'
        elif account_id == management_id and org_row['management_account'] == 'exclude':
            reason = 'management account excluded (StackSets do not deploy the role there)'
        entry = {
            'account_id': account_id,
            'name': account.get('name', ''),
            'parent_id': ancestors[0] if ancestors else '',
        }
        if reason:
            entry['reason'] = reason
            skipped.append(entry)
        else:
            selected.append(entry)

    inactive_includes = sorted(
        entry['account_id'] for entry in skipped
        if entry['account_id'] in include and entry['reason'].startswith('account state')
    )
    if inactive_includes:
        raise RuntimeError('organization {}: include_accounts are not ACTIVE: {}'.format(
            org_row['organization_id'], ', '.join(inactive_includes)
        ))
    return selected, skipped


def generated_profile_name(organization_id, account_id):
    return '{}{}-{}'.format(GENERATED_PROFILE_PREFIX, organization_id, account_id)


def build_account_rows(org_row, selected):
    """Translate selected accounts into rows accepted by run_batch.run_account."""
    rows = []
    for entry in selected:
        account_id = entry['account_id']
        rows.append({
            'row': org_row['row'],
            'profile': generated_profile_name(org_row['organization_id'], account_id),
            'source_profile': org_row['profile'],
            'role_arn': 'arn:{}:iam::{}:role/{}'.format(
                org_row['partition'], account_id, org_row['role_name']
            ),
            'account_id': account_id,
            'account_name': entry.get('name', ''),
            'partition': org_row['partition'],
            'regions': list(org_row['regions']),
            'services': list(org_row['services']),
            'frameworks': list(org_row['frameworks']),
            'beta': org_row['beta'],
            'cloudscape': org_row['cloudscape'],
            'disable_custom_pages': org_row['disable_custom_pages'],
            'worker_counts': org_row['worker_counts'],
            'output_name': '{}-{}'.format(org_row['output_prefix'], account_id),
            'organization_id': org_row['organization_id'],
            'organizational_unit': entry.get('parent_id', ''),
            'notes': org_row['notes'],
        })
    return rows


def base_config_path():
    return Path(os.environ.get('AWS_CONFIG_FILE') or '~/.aws/config').expanduser()


def _ini_value(value):
    """Return value for one INI line; refuse anything that could start a new line or key."""
    text = str(value)
    if not text or INI_UNSAFE_PATTERN.search(text):
        raise RuntimeError('refusing to write an unsafe value into the generated AWS config')
    return text


def render_assume_role_config(base_text, rows, role_session_name):
    """Append one assume-role profile per account to a copy of the user's config.

    The copy keeps sso-session and source profile definitions resolvable. Only
    profile names and role ARNs are added; no credential material is written.
    """
    existing = set(re.findall(r'^\s*\[\s*profile\s+([^\]\s]+)\s*\]', base_text, flags=re.MULTILINE))
    lines = [base_text.rstrip('\n'), '', '# Generated by run_org_scan.py; contains no credentials.']
    for row in rows:
        if row['profile'] in existing:
            raise RuntimeError('generated profile name already exists in AWS config: {}'.format(row['profile']))
        lines.extend([
            '',
            '[profile {}]'.format(_ini_value(row['profile'])),
            'source_profile = {}'.format(_ini_value(row['source_profile'])),
            'role_arn = {}'.format(_ini_value(row['role_arn'])),
            'role_session_name = {}'.format(_ini_value(role_session_name)),
            'duration_seconds = {}'.format(ROLE_SESSION_SECONDS),
            'region = {}'.format(_ini_value(row['regions'][0])),
        ])
    return '\n'.join(lines).lstrip('\n') + '\n'


def write_generated_config(rows, role_session_name):
    """Write the generated config into a private temporary directory."""
    source = base_config_path()
    base_text = source.read_text(encoding='utf-8') if source.is_file() else ''
    text = render_assume_role_config(base_text, rows, role_session_name)
    directory = Path(tempfile.mkdtemp(prefix='service-screener-org-'))
    os.chmod(str(directory), 0o700)
    path = directory / 'config'
    batch.secure_write_text(path, text)
    return directory, path


def child_environment(config_path):
    environment = os.environ.copy()
    environment['AWS_CONFIG_FILE'] = str(config_path)
    # An ambient profile must never redirect the explicit generated profiles.
    environment.pop('AWS_PROFILE', None)
    environment.pop('AWS_DEFAULT_PROFILE', None)
    return environment


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def organization_summary(org_row, discovery, selected, skipped):
    identity = discovery.get('identity') or {}
    organization = discovery.get('organization') or {}
    return {
        'organization_id': org_row['organization_id'],
        'source_profile': org_row['profile'],
        'source_account_id': identity.get('account_id', ''),
        'management_account_id': organization.get('management_account_id', ''),
        'management_account_mode': org_row['management_account'],
        'role_name': org_row['role_name'],
        'partition': org_row['partition'],
        'regions': org_row['regions'],
        'organizational_units': org_row['organizational_units'],
        'selected_accounts': selected,
        'skipped_accounts': skipped,
    }


def build_plan(org_rows, python_executable, manifest_path, batch_id):
    organizations, account_rows = [], []
    for org_row in org_rows:
        discovery = discover_organization(org_row, python_executable)
        selected, skipped = select_accounts(org_row, discovery)
        organizations.append(organization_summary(org_row, discovery, selected, skipped))
        account_rows.extend(build_account_rows(org_row, selected))
    if not account_rows:
        raise RuntimeError('no accounts selected for scanning')
    names = [row['output_name'] for row in account_rows]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise RuntimeError('duplicate account output names: {}'.format(', '.join(duplicates)))
    return {
        'schema_version': PLAN_SCHEMA,
        'batch_id': batch_id,
        'created_at': utc_now(),
        'manifest': str(manifest_path),
        'role_session_name': 'service-screener-{}'.format(batch_id.rsplit('-', 1)[-1]),
        'organizations': organizations,
        'accounts': account_rows,
    }


def print_plan(plan):
    for organization in plan['organizations']:
        print('Organization {} via {} (source account {}, role {}): {} selected, {} skipped'.format(
            organization['organization_id'], organization['source_profile'],
            organization['source_account_id'], organization['role_name'],
            len(organization['selected_accounts']), len(organization['skipped_accounts']),
        ))
        for entry in organization['skipped_accounts']:
            print('  skip {} {}'.format(entry['account_id'], entry['reason']))
    for row in plan['accounts']:
        print('  scan {} {} {} -> {}'.format(
            row['account_id'], row['partition'], ','.join(row['regions']), row['output_name']
        ))


def render_org_summary(batch_record, plan):
    lines = [batch.render_summary(batch_record).rstrip('\n'), '', '## Organizations', '',
             '| Organization | Source profile | Role | Selected | Skipped |', '|---|---|---|---|---|']
    for organization in plan['organizations']:
        lines.append('| `{}` | `{}` | `{}` | {} | {} |'.format(
            organization['organization_id'], organization['source_profile'], organization['role_name'],
            len(organization['selected_accounts']), len(organization['skipped_accounts']),
        ))
    skipped = [
        (organization['organization_id'], entry)
        for organization in plan['organizations'] for entry in organization['skipped_accounts']
    ]
    if skipped:
        lines.extend(['', '### Skipped accounts', '', '| Organization | Account | Reason |', '|---|---|---|'])
        for organization_id, entry in skipped:
            lines.append('| `{}` | `{}` | {} |'.format(organization_id, entry['account_id'], entry['reason']))
    failed = [result for result in batch_record['results'] if result['status'] != 'SUCCEEDED']
    if failed:
        lines.extend(['', '### Accounts to retry', '',
                      'After fixing the cause (for example `aws sso login`), rerun only these accounts with:', '',
                      '```bash', 'python3 scripts/run_org_scan.py --resume-batch {} --acknowledge-empty-marker-stack'.format(
                          batch_record.get('output_dir', '<batch-dir>')), '```', ''])
        for result in failed:
            lines.append('- `{}` {}: {}'.format(result['account_id'], result['status'], result.get('error', '')))
    lines.append('')
    return '\n'.join(lines)


def annotate_results(results, rows):
    for result, row in zip(results, rows):
        result['source_profile'] = row['source_profile']
        result['role_arn'] = row['role_arn']
        result['output_name'] = row['output_name']
    return results


def resumable(row, output_dir):
    checkpoint = output_dir / row['output_name'] / '.scanner-work' / '__fork' / 'checkpoint'
    return checkpoint.is_dir()


def _is_string_list(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def validate_plan(plan):
    """Re-check every plan value that reaches the generated AWS config, argv, or a path.

    A resumed run reads organization-plan.json from disk, so it gets the same
    checks load_org_manifest and build_account_rows apply to a new run.
    """
    role_session_name = plan.get('role_session_name')
    if not isinstance(role_session_name, str) or ROLE_SESSION_NAME_PATTERN.fullmatch(role_session_name) is None:
        raise RuntimeError('organization plan: invalid role_session_name')
    accounts = plan.get('accounts')
    if not isinstance(accounts, list) or not accounts:
        raise RuntimeError('organization plan: accounts must be a non-empty list')
    names = set()
    for index, row in enumerate(accounts, 1):
        def fail(field):
            raise RuntimeError('organization plan: account row {} has an invalid {}'.format(index, field))
        if not isinstance(row, dict):
            fail('row')
        strings = ('account_id', 'organization_id', 'partition', 'profile', 'source_profile', 'role_arn', 'output_name')
        for field in strings:
            if not isinstance(row.get(field), str):
                fail(field)
        account_id, partition = row['account_id'], row['partition']
        if batch.ACCOUNT_PATTERN.fullmatch(account_id) is None:
            fail('account_id')
        if ORGANIZATION_PATTERN.fullmatch(row['organization_id']) is None:
            fail('organization_id')
        if partition not in ('aws', 'aws-cn'):
            fail('partition')
        if row['profile'] != generated_profile_name(row['organization_id'], account_id):
            fail('profile')
        if batch.PROFILE_PATTERN.fullmatch(row['source_profile']) is None:
            fail('source_profile')
        arn = ROLE_ARN_PATTERN.fullmatch(row['role_arn'])
        if arn is None or arn.group(1) != partition or arn.group(2) != account_id:
            fail('role_arn')
        regions = row.get('regions')
        if (not _is_string_list(regions) or not regions
                or any(batch.REGION_PATTERN.fullmatch(region) is None for region in regions)
                or batch.derive_partition(regions) != partition):
            fail('regions')
        name = row['output_name']
        if batch.NAME_PATTERN.fullmatch(name) is None or name.startswith('.') or name in names:
            fail('output_name')
        names.add(name)
        for field in ('services', 'frameworks'):
            if not _is_string_list(row.get(field)):
                fail(field)
        for field in ('beta', 'cloudscape', 'disable_custom_pages'):
            if not isinstance(row.get(field), bool):
                fail(field)
        workers = row.get('worker_counts')
        if workers is not None and (type(workers) is not int or workers < 1):
            fail('worker_counts')
    return plan


def load_resume_state(batch_dir):
    plan_path = batch_dir / PLAN_FILE
    summary_path = batch_dir / batch.RUN_SUMMARY_JSON
    try:
        plan = json.loads(plan_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError('cannot read {}'.format(plan_path)) from error
    if not isinstance(plan, dict) or plan.get('schema_version') != PLAN_SCHEMA:
        raise RuntimeError('{} is not an organization scan plan'.format(plan_path))
    validate_plan(plan)
    summary = {}
    if summary_path.is_file():
        try:
            summary = json.loads(summary_path.read_text(encoding='utf-8'))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise RuntimeError('cannot read {}'.format(summary_path)) from error
    previous = {result.get('output_name'): result for result in summary.get('results') or []}
    return plan, previous, list(summary.get('resumed') or [])


def execute(rows, args, root, python_executable, output_dir, role_session_name):
    launcher = SCRIPT_DIR / 'run_scan.py'
    max_concurrent = min(args.max_concurrent_accounts, len(rows))
    config_directory, config_path = write_generated_config(rows, role_session_name)
    environment = child_environment(config_path)
    try:
        worker = lambda row: batch.run_account(  # noqa: E731 - compact bound worker
            row, root, launcher, python_executable, output_dir, environment=environment
        )
        results = batch.run_accounts(rows, max_concurrent, args.continue_on_error, worker)
    finally:
        shutil.rmtree(str(config_directory), ignore_errors=True)
    return annotate_results(results, rows), max_concurrent


def write_summary(output_dir, plan, results, started_at, max_concurrent, resumed=None):
    record = {
        'schema_version': batch.RUN_SUMMARY_SCHEMA,
        'batch_id': plan['batch_id'],
        'started_at': started_at,
        'completed_at': utc_now(),
        'manifest': plan['manifest'],
        'output_dir': str(output_dir),
        'sequential_execution': max_concurrent == 1,
        'execution': {
            'mode': 'parallel' if max_concurrent > 1 else 'sequential',
            'source': 'organization',
            'max_concurrent_accounts': max_concurrent,
            'workspaces_isolated': True,
            'credentials': 'refreshable shared-config assume-role profiles; no STS credentials persisted',
        },
        'organizations': [
            {key: value for key, value in organization.items() if key not in ('selected_accounts', 'skipped_accounts')}
            for organization in plan['organizations']
        ],
        'results': results,
    }
    if resumed:
        record['resumed'] = resumed
    batch.write_run_summary(output_dir, record, render_org_summary(record, plan))
    return record


def run_new(args, root, python_executable):
    manifest = Path(args.manifest).expanduser().resolve()
    org_rows = load_org_manifest(manifest)
    print('Validated {} organization rows.'.format(len(org_rows)))
    for org_row in org_rows:
        print('{} {} {} {} role={} management_account={}'.format(
            org_row['profile'], org_row['organization_id'], org_row['partition'],
            ','.join(org_row['regions']), org_row['role_name'], org_row['management_account'],
        ))
    if args.dry_run:
        return 0

    batch_id = batch.new_run_id()
    plan = build_plan(org_rows, python_executable, manifest, batch_id)
    print_plan(plan)
    if args.discover_only:
        return 0

    output_dir = batch.run_directory(root, batch_id, args.output_dir)
    batch.create_batch_directory(output_dir)
    batch.secure_write_json(output_dir / PLAN_FILE, plan)
    started_at = utc_now()
    results, max_concurrent = execute(
        plan['accounts'], args, root, python_executable, output_dir, plan['role_session_name']
    )
    write_summary(output_dir, plan, results, started_at, max_concurrent)
    return 0 if all(result['status'] == 'SUCCEEDED' for result in results) else 1


def run_resume(args, root, python_executable):
    output_dir = Path(args.resume_batch).expanduser().resolve()
    plan, previous, history = load_resume_state(output_dir)
    pending = []
    for row in plan['accounts']:
        if (previous.get(row['output_name']) or {}).get('status') == 'SUCCEEDED':
            continue
        retry = dict(row)
        retry['resume'] = resumable(retry, output_dir)
        pending.append(retry)
    if not pending:
        print('All accounts in {} already succeeded.'.format(output_dir))
        return 0
    print('Retrying {} account(s): {}'.format(len(pending), ', '.join(
        '{}{}'.format(row['account_id'], ' (checkpoint resume)' if row['resume'] else '') for row in pending
    )))
    if args.dry_run:
        return 0

    started_at = utc_now()
    retried, max_concurrent = execute(
        pending, args, root, python_executable, output_dir, plan['role_session_name']
    )
    retried_by_name = {result['output_name']: result for result in retried}
    results = []
    for row in plan['accounts']:
        name = row['output_name']
        results.append(retried_by_name.get(name) or previous.get(name))
    history.append({'at': started_at, 'accounts': [row['account_id'] for row in pending]})
    write_summary(output_dir, plan, results, started_at, max_concurrent, resumed=history)
    return 0 if all(result and result['status'] == 'SUCCEEDED' for result in results) else 1


def main():
    parser = argparse.ArgumentParser(
        description='Discover AWS Organizations accounts and scan them with one source profile per organization'
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--manifest', help='CSV organization manifest')
    source.add_argument('--resume-batch', help='Retry failed or skipped accounts of an earlier organization batch')
    parser.add_argument('--output-dir', help='Run directory for a new run (default: reports/<run-id>)')
    parser.add_argument('--dry-run', action='store_true', help='Validate inputs without calling AWS')
    parser.add_argument('--discover-only', action='store_true',
                        help='Call STS and Organizations read-only APIs, print the account plan, and stop')
    parser.add_argument('--continue-on-error', action='store_true')
    parser.add_argument('--max-concurrent-accounts', type=int, default=2,
                        help='Maximum account scans at once across all organizations (default: 2)')
    parser.add_argument('--acknowledge-empty-marker-stack', action='store_true')
    args = parser.parse_args()

    if args.max_concurrent_accounts < 1:
        parser.error('--max-concurrent-accounts must be at least 1')
    if args.resume_batch and (args.discover_only or args.output_dir):
        parser.error('--resume-batch cannot be combined with --discover-only or --output-dir')
    scanning = not (args.dry_run or args.discover_only)
    if scanning and not args.acknowledge_empty_marker_stack:
        parser.error('--acknowledge-empty-marker-stack is required to scan accounts')

    root = find_repository_root(__file__)
    python_executable = batch.select_python(root)
    try:
        if args.resume_batch:
            return run_resume(args, root, python_executable)
        return run_new(args, root, python_executable)
    except (RuntimeError, ValueError) as error:
        print('error: {}'.format(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
