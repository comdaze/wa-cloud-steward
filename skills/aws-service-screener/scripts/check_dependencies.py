#!/usr/bin/env python3
"""Check the prerequisites for scanning, reporting, and Cloudscape builds.

Runs with any Python 3.8+ and the standard library only. Python package checks
run inside the project interpreter (.venv when present), the same interpreter
the launchers use. Nothing is installed or changed.

    python3 scripts/check_dependencies.py                 # local checks
    python3 scripts/check_dependencies.py --no-cloudscape # Node.js becomes optional
    python3 scripts/check_dependencies.py --profile bjs --region cn-north-1 --network
    python3 scripts/check_dependencies.py --json          # machine-readable

Exit status is 1 when a required check fails, otherwise 0.
"""

import argparse
import json
import re
import shutil
# subprocess runs fixed argv lists only; shell mode is never used.
import subprocess  # nosec B404
import sys
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from _repository import find_repository_root  # noqa: E402

MINIMUM_PYTHON = (3, 9)
RECOMMENDED_PYTHON = (3, 10)
# Test-only requirements; missing ones do not block scans.
DEVELOPMENT_PACKAGES = {'pytest', 'hypothesis'}
NETWORK_TARGETS = (
    ('docs.aws.amazon.com', 'https://docs.aws.amazon.com/wellarchitected/latest/framework/toc-contents.json',
     'WA catalog refresh and live WA reviews'),
    ('registry.npmjs.org', 'https://registry.npmjs.org/react',
     'first Cloudscape build (npm install); in mainland China consider `npm config set registry https://registry.npmmirror.com`'),
)
STATUS_ORDER = ('FAIL', 'WARN', 'OK', 'INFO')

# Runs inside the project interpreter; prints JSON. packaging is a declared
# requirement, and pip vendors a copy, so one of the two is always present.
PACKAGE_PROBE = r'''
import json, os, re, sys
try:
    from packaging.requirements import Requirement
except Exception:
    from pip._vendor.packaging.requirements import Requirement
from importlib import metadata
results = []
for raw in open(sys.argv[1], encoding="utf-8"):
    line = raw.split("#", 1)[0].strip()
    if not line or line.startswith("-"):
        continue
    req = Requirement(line)
    try:
        version = metadata.version(req.name)
    except metadata.PackageNotFoundError:
        version = None
    ok = version is not None and (not req.specifier or req.specifier.contains(version, prereleases=True))
    results.append({"name": req.name, "spec": str(req.specifier), "installed": version, "ok": ok})
lambda_model = None
try:
    import botocore
    lambda_model = os.path.isfile(os.path.join(os.path.dirname(botocore.__file__),
                                  "data", "lambda", "2015-03-31", "service-2.json"))
except Exception:
    pass
print(json.dumps({"python": list(sys.version_info[:3]), "executable": sys.executable,
                  "packages": results, "lambda_model": lambda_model}))
'''


class Report:
    def __init__(self):
        self.items = []

    def add(self, group, name, status, detail, fix=None):
        self.items.append({'group': group, 'name': name, 'status': status, 'detail': detail, 'fix': fix})

    def failed(self):
        return any(item['status'] == 'FAIL' for item in self.items)


def run(command, cwd=None, timeout=60):
    """Run a fixed argv command; return (exit code, combined output)."""
    try:
        # Commands are fixed argv lists built in this file.
        completed = subprocess.run(  # nosec B603
            command, cwd=cwd, capture_output=True, text=True, timeout=timeout
        )
    except FileNotFoundError:
        return None, ''
    except subprocess.TimeoutExpired:
        return -1, 'timed out after {}s'.format(timeout)
    return completed.returncode, (completed.stdout or '') + (completed.stderr or '')


def version_tuple(text):
    match = re.search(r'(\d+)\.(\d+)(?:\.(\d+))?', text or '')
    return tuple(int(part or 0) for part in match.groups()) if match else None


def satisfies_node_range(version, expression):
    """Evaluate npm engine ranges of the form '^a.b.c || >=x.y.z'."""
    for alternative in expression.split('||'):
        alternative = alternative.strip()
        bound = version_tuple(alternative)
        if bound is None:
            continue
        if alternative.startswith('^'):
            if version[0] == bound[0] and version >= bound:
                return True
        elif alternative.startswith('>='):
            if version >= bound:
                return True
        elif version == bound:
            return True
    return False


def check_python(report, repository):
    launcher = sys.version_info[:3]
    report.add('core', 'Launcher Python', 'OK' if launcher >= (3, 8) else 'FAIL',
               '{} ({})'.format('.'.join(map(str, launcher)), sys.executable),
               None if launcher >= (3, 8) else 'Run the launchers with Python 3.8 or later')

    venv_python = next((path for path in (repository / '.venv' / 'bin' / 'python',
                                          repository / '.venv' / 'Scripts' / 'python.exe') if path.is_file()), None)
    interpreter = str(venv_python) if venv_python else sys.executable
    if venv_python is None:
        report.add('core', 'Project virtualenv', 'WARN', 'no .venv; launchers fall back to {}'.format(sys.executable),
                   'python3.12 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt')

    code, output = run([interpreter, '-c', PACKAGE_PROBE, str(repository / 'requirements.txt')], cwd=str(repository))
    if code != 0:
        report.add('core', 'Project Python packages', 'FAIL',
                   'cannot inspect packages with {}: {}'.format(interpreter, (output.strip().splitlines() or ['no output'])[-1][:200]),
                   '{} -m pip install -r requirements.txt'.format(interpreter))
        return interpreter
    probe = json.loads(output.strip().splitlines()[-1])
    version = tuple(probe['python'])
    label = '{} ({})'.format('.'.join(map(str, version)), probe['executable'])
    if version < MINIMUM_PYTHON:
        report.add('core', 'Project Python', 'FAIL', label, 'Recreate .venv with Python 3.10 or later')
    elif version < RECOMMENDED_PYTHON:
        report.add('core', 'Project Python', 'WARN',
                   label + '; boto3 ended support for Python 3.9 on 2026-04-29, so new boto3 releases will not install',
                   'Recreate .venv with Python 3.10+: python3.12 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt')
    else:
        report.add('core', 'Project Python', 'OK', label)

    missing = [p for p in probe['packages'] if not p['ok'] and p['name'].lower() not in DEVELOPMENT_PACKAGES]
    dev_missing = [p for p in probe['packages'] if not p['ok'] and p['name'].lower() in DEVELOPMENT_PACKAGES]
    fix = '{} -m pip install -r requirements.txt'.format(interpreter)
    if missing:
        report.add('core', 'Python packages', 'FAIL', ', '.join(
            '{}{} (installed: {})'.format(p['name'], p['spec'], p['installed'] or 'missing') for p in missing), fix)
    else:
        report.add('core', 'Python packages', 'OK', '{} requirements satisfied'.format(
            sum(1 for p in probe['packages'] if p['ok'])))
    if dev_missing:
        report.add('optional', 'Test packages', 'WARN', ', '.join(p['name'] for p in dev_missing) + ' missing (tests only)', fix)
    if probe.get('lambda_model') is False:
        report.add('core', 'botocore Lambda model', 'FAIL', 'botocore lambda service-2.json is still compressed',
                   '{} scripts/unzip_botocore_lambda_runtime.py'.format(interpreter))
    elif probe.get('lambda_model'):
        report.add('core', 'botocore Lambda model', 'OK', 'service-2.json present')

    code, output = run([interpreter, '-m', 'pip', 'check'], cwd=str(repository))
    if code == 0:
        report.add('core', 'pip check', 'OK', 'no broken requirements')
    elif code is not None:
        report.add('core', 'pip check', 'WARN', (output.strip().splitlines() or ['conflicts'])[0][:200], fix)
    return interpreter


def check_cloudscape(report, repository, required, build):
    group = 'cloudscape' if required else 'optional'
    missing_status = 'FAIL' if required else 'INFO'
    ui = repository / 'cloudscape-ui'
    try:
        engines = json.loads((ui / 'package.json').read_text(encoding='utf-8')).get('engines', {}).get('node', '')
    except (OSError, ValueError):
        report.add(group, 'Cloudscape sources', 'FAIL', 'cloudscape-ui/package.json is missing or invalid')
        return
    node = shutil.which('node')
    if node is None:
        report.add(group, 'Node.js', missing_status, 'not found; Cloudscape needs node {}'.format(engines),
                   'Install Node.js 22 LTS (for example `nvm install 22`), or scan with --no-cloudscape')
        return
    _, output = run([node, '--version'])
    version = version_tuple(output)
    if version and satisfies_node_range(version, engines):
        report.add(group, 'Node.js', 'OK', '{} satisfies {}'.format(output.strip(), engines))
    else:
        report.add(group, 'Node.js', missing_status, '{} does not satisfy {}'.format(output.strip() or 'unknown', engines),
                   'Install Node.js 20.19+ or 22.12+ (see cloudscape-ui/.nvmrc), or scan with --no-cloudscape')
        return
    npm = shutil.which('npm')
    if npm is None:
        report.add(group, 'npm', missing_status, 'not found', 'Install npm with Node.js')
        return
    _, output = run([npm, '--version'])
    report.add(group, 'npm', 'OK', output.strip())
    if not (ui / 'node_modules').is_dir():
        report.add(group, 'Cloudscape packages', 'WARN',
                   'cloudscape-ui/node_modules missing; the first scan runs npm install and needs the npm registry',
                   'cd cloudscape-ui && npm ci')
    else:
        code, output = run([npm, 'ls', '--depth=0', '--silent'], cwd=str(ui), timeout=120)
        if code == 0:
            report.add(group, 'Cloudscape packages', 'OK', 'node_modules matches package-lock.json')
        else:
            report.add(group, 'Cloudscape packages', 'WARN', (output.strip().splitlines() or ['npm ls failed'])[0][:200],
                       'cd cloudscape-ui && npm ci')
    if build:
        code, output = run([npm, 'run', 'build'], cwd=str(ui), timeout=300)
        report.add(group, 'Cloudscape build', 'OK' if code == 0 else missing_status,
                   'npm run build succeeded' if code == 0 else (output.strip().splitlines() or ['build failed'])[-1][:200],
                   None if code == 0 else 'cd cloudscape-ui && npm ci && npm run build')


def check_tools(report):
    aws = shutil.which('aws')
    if aws is None:
        report.add('optional', 'AWS CLI v2', 'WARN', 'not found; needed for `aws sso login` and the StackSet deployment script',
                   'Install AWS CLI v2')
    else:
        _, output = run([aws, '--version'])
        status = 'OK' if output.startswith('aws-cli/2.') else 'WARN'
        report.add('optional', 'AWS CLI v2', status, output.strip().split(' ')[0] if output else 'unknown',
                   None if status == 'OK' else 'Install AWS CLI v2')
    for name, purpose in (('git', 'clone and update the repository'),
                          ('cfn-lint', 'validate the organization StackSet template'),
                          ('cfn-guard', 'check the StackSet template security rules')):
        path = shutil.which(name)
        if path is None:
            report.add('optional', name, 'INFO', 'not found ({})'.format(purpose))
        else:
            _, output = run([path, '--version'])
            report.add('optional', name, 'OK', (output.strip().splitlines() or [''])[0][:80] or path)


def check_profile(report, interpreter, profile, region):
    import run_batch
    try:
        identity = run_batch.resolve_identity(profile, region, interpreter)
    except RuntimeError as error:
        report.add('aws', 'AWS credentials', 'FAIL', str(error)[:300],
                   'Refresh the credentials (for example `aws sso login`) and retry')
        return
    expected = run_batch.derive_partition([region])
    status = 'OK' if identity['arn_partition'] == expected else 'FAIL'
    report.add('aws', 'AWS credentials', status, 'profile {} -> account {} in {}'.format(
        profile or 'default', identity['account_id'], identity['arn_partition']),
        None if status == 'OK' else 'Region {} is in {}; use a profile from that partition'.format(region, expected))


def check_network(report):
    for host, url, purpose in NETWORK_TARGETS:
        request = urllib.request.Request(url, headers={'User-Agent': 'service-screener-check/1.0'})
        try:
            # Fixed HTTPS URLs defined above.
            with urllib.request.urlopen(request, timeout=10) as response:  # nosec B310
                report.add('network', host, 'OK', 'HTTP {} ({})'.format(response.status, purpose.split(';')[0]))
        except (urllib.error.URLError, OSError) as error:
            report.add('network', host, 'WARN', 'unreachable: {}'.format(getattr(error, 'reason', error)), purpose)


def render(report):
    lines = []
    for group in ('core', 'cloudscape', 'aws', 'network', 'optional'):
        items = [item for item in report.items if item['group'] == group]
        if not items:
            continue
        lines.append('[{}]'.format(group))
        for item in items:
            lines.append('  {:<4} {:<24} {}'.format(item['status'], item['name'], item['detail']))
            if item['fix'] and item['status'] in ('FAIL', 'WARN'):
                lines.append('       {:<24} fix: {}'.format('', item['fix']))
    counts = {status: sum(item['status'] == status for item in report.items) for status in STATUS_ORDER}
    lines.append('')
    lines.append('Result: {} ({} failed, {} warnings)'.format(
        'NOT READY' if report.failed() else 'READY', counts['FAIL'], counts['WARN']))
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description='Check Service Screener prerequisites without changing anything')
    parser.add_argument('--no-cloudscape', action='store_true', help='Treat Node.js/Cloudscape checks as optional')
    parser.add_argument('--build-cloudscape', action='store_true', help='Also run `npm run build` in cloudscape-ui')
    parser.add_argument('--profile', help='Verify these AWS credentials with STS GetCallerIdentity')
    parser.add_argument('--region', default='cn-north-1', help='Region for the credential check (default: cn-north-1)')
    parser.add_argument('--network', action='store_true', help='Check HTTPS access to AWS docs and the npm registry')
    parser.add_argument('--json', action='store_true', help='Print JSON instead of text')
    args = parser.parse_args()

    report = Report()
    try:
        repository = find_repository_root(__file__)
    except RuntimeError as error:
        report.add('core', 'Repository', 'FAIL', str(error), 'Clone the full repository or set SERVICE_SCREENER_REPOSITORY')
        repository = None
    if repository is not None:
        report.add('core', 'Repository', 'OK', str(repository))
        interpreter = check_python(report, repository)
        check_cloudscape(report, repository, required=not args.no_cloudscape, build=args.build_cloudscape)
        if args.profile is not None or '--region' in sys.argv:
            check_profile(report, interpreter, args.profile, args.region)
    check_tools(report)
    if args.network:
        check_network(report)

    if args.json:
        print(json.dumps({'ready': not report.failed(), 'checks': report.items}, ensure_ascii=False, indent=2))
    else:
        print(render(report))
    return 1 if report.failed() else 0


if __name__ == '__main__':
    raise SystemExit(main())
