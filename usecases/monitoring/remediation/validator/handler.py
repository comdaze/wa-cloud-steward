"""Validator Lambda (design 6.3): cfn-lint plus cfn-guard on one CloudFormation template.

Input:  {"template": "<text>", "type": "cloudformation", "region": "us-east-1"}
Output: {"status": "passed" | "failed" | "unchecked", "cfn_lint": {...}, "cfn_guard": {...}}

CDK and Terraform artifacts are not checked here (status "unchecked", design 6.3). The portal backend calls this
function itself and never trusts a "validated" claim from the agent. A missing cfn-guard binary reports
"unchecked", never "passed".
"""

import os
import re
import subprocess
import tempfile

MAX_TEMPLATE_BYTES = 400 * 1024
GUARD_BIN = os.environ.get('CFN_GUARD_BIN', '/opt/cfn-guard/cfn-guard')
RULES_FILE = os.environ.get('GUARD_RULES', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rules.guard'))
REGION = re.compile(r'^[a-z]{2}(?:-[a-z]+)+-\d+$')
FAILED_RULE = re.compile(r'^\S*?/?([A-Za-z0-9_]+)\s+FAIL\s*$')


def run_lint(text: str, region: str) -> dict:
    try:
        from cfnlint.api import ManualArgs, lint
        matches = lint(text, config=ManualArgs(regions=[region]))
    except Exception as exc:  # noqa: BLE001 - report as unchecked, not as a crash
        return {'status': 'unchecked', 'error': type(exc).__name__, 'findings': []}
    errors = [m for m in matches if str(m.rule.id).startswith('E')]
    findings = [{'rule': m.rule.id, 'message': str(m.message)[:300], 'line': m.linenumber} for m in matches][:50]
    return {'status': 'failed' if errors else 'passed', 'findings': findings}


def run_guard(text: str) -> dict:
    if not os.path.isfile(GUARD_BIN) or not os.path.isfile(RULES_FILE):
        return {'status': 'unchecked', 'error': 'cfn-guard or rules not present', 'failed_rules': []}
    with tempfile.NamedTemporaryFile('w', suffix='.yml', delete=True) as handle:
        handle.write(text)
        handle.flush()
        try:
            done = subprocess.run([GUARD_BIN, 'validate', '-d', handle.name, '-r', RULES_FILE, '--show-summary', 'fail'],
                                  capture_output=True, text=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {'status': 'unchecked', 'error': type(exc).__name__, 'failed_rules': []}
    if done.returncode == 0:
        return {'status': 'passed', 'failed_rules': []}
    failed = sorted({m.group(1) for line in done.stdout.splitlines() if (m := FAILED_RULE.match(line.strip()))})
    # exit code 19 is a rule failure; anything else is an evaluation problem and must not read as "passed"
    return {'status': 'failed' if done.returncode == 19 else 'unchecked', 'failed_rules': failed,
            'error': '' if done.returncode == 19 else 'cfn-guard exit {}'.format(done.returncode)}


def handler(event, context=None):
    template = event.get('template')
    kind = event.get('type', 'cloudformation')
    region = event.get('region', 'us-east-1')
    if not isinstance(template, str) or not template.strip() or len(template.encode('utf-8')) > MAX_TEMPLATE_BYTES:
        return {'status': 'unchecked', 'error': 'template missing or too large'}
    if not isinstance(region, str) or not REGION.fullmatch(region):
        return {'status': 'unchecked', 'error': 'bad region'}
    if kind != 'cloudformation':
        return {'status': 'unchecked', 'error': 'only CloudFormation is validated; {} is unchecked'.format(str(kind)[:20])}
    lint_result, guard_result = run_lint(template, region), run_guard(template)
    statuses = {lint_result['status'], guard_result['status']}
    status = 'failed' if 'failed' in statuses else ('unchecked' if 'unchecked' in statuses else 'passed')
    return {'status': status, 'cfn_lint': lint_result, 'cfn_guard': guard_result}
