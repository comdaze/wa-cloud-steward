"""Prepare, validate, and render deterministic Well-Architected reviews.

The packet deliberately contains inventory metadata rather than scanner resource
records. Detailed scan data stays in ``api-full.json`` and is bound to the packet
by its SHA-256 digest.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import tempfile
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union


SCHEMA_VERSION = 'service-screener.wa-review.v1'
PACKET_SCHEMA_VERSION = 'service-screener.wa-review-packet.v1'
STATUSES = (
    'Implemented',
    'Partially Implemented',
    'Not Implemented',
    'Not Applicable',
    'Cannot Determine',
)
EVIDENCE_PROVENANCE = (
    'Verified live',
    'Observed in code/IaC',
    'User stated',
    'Not observed within declared scope',
    'Cannot determine',
)
RISK_LEVELS = ('Critical', 'High', 'Medium', 'Low')
RISK_RANK = {'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
IMPACTS = ('Severe', 'Moderate', 'Minor')
LIKELIHOODS = ('High', 'Medium', 'Low')
RISK_MATRIX = {
    ('Severe', 'High'): 'Critical',
    ('Severe', 'Medium'): 'High',
    ('Severe', 'Low'): 'High',
    ('Moderate', 'High'): 'High',
    ('Moderate', 'Medium'): 'Medium',
    ('Moderate', 'Low'): 'Medium',
    ('Minor', 'High'): 'Medium',
    ('Minor', 'Medium'): 'Low',
    ('Minor', 'Low'): 'Low',
}
MODES = ('full', 'quick', 'pillar', 'lens')
REVIEW_REPORT_KEYS = (
    'executive_summary',
    'architecture',
    'tradeoffs',
    'eisenhower_priorities',
    'remediation_plan',
    'next_steps',
)
EISENHOWER_KEYS = ('do_first', 'plan', 'delegate', 'defer')
EVIDENCE_SUFFIXES = (
    '.tf', '.tf.json', '.tfvars', '.tfvars.json', '.yaml', '.yml', '.json',
    '.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.go', '.cs', '.rb',
    '.sh', '.ps1', '.md', '.toml', '.ini', '.cfg', '.conf', '.properties',
)
EVIDENCE_FILENAMES = {
    'cdk.json', 'samconfig.toml', 'serverless.yml', 'serverless.yaml',
    'template.yml', 'template.yaml', 'template.json', 'dockerfile',
    'makefile', 'buildspec.yml', 'buildspec.yaml', 'appspec.yml', 'appspec.yaml',
}
SKIPPED_DIRECTORIES = {
    '.git', '.hg', '.svn', '.tox', '.venv', 'venv', '__pycache__',
    '.hypothesis', 'node_modules', 'dist', 'build', 'adminlte',
    'semantic-review',
}
CANONICAL_BP_PATTERN = re.compile(r'^[A-Z]{2,5}\d{2}-BP\d{2}$')
INTERVIEW_DOMAINS = ('Architecture', 'Process', 'Business')
REMEDIATION_PHASES = ('quick_win', 'foundation', 'strategic', 'delegate', 'deferred')
PARTITION_APPLICABILITY = (
    'Verified in target partition',
    'Partition-neutral',
    'Unavailable in target partition',
    'Requires verification',
)
# Remediation-report entry IDs (R-001, ...) cited in review text. The look-arounds
# skip appendix IDs (A-R-001), existing links, and URL fragments.
REMEDIATION_ID_PATTERN = re.compile(r'(?<![\w\-\[#/])R-\d{3,}(?![\w-])')
REMEDIATION_REPORT_JSON = 'remediation-report.json'

PathLike = Union[str, os.PathLike]
JsonValue = Union[Mapping[str, Any], PathLike]


class ReviewValidationError(ValueError):
    """Raised when a review fails closed-world validation."""

    def __init__(self, errors: Sequence[str]):
        self.errors = list(errors)
        super().__init__('Review validation failed:\n- ' + '\n- '.join(self.errors))


def _semantic_sha256(value: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(',', ':')
    ).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def _read_json(source: JsonValue, label: str) -> Tuple[Dict[str, Any], Optional[Path], Optional[str]]:
    if isinstance(source, Mapping):
        payload = dict(source)
        return payload, None, _semantic_sha256(payload)
    path = Path(source).expanduser().resolve()
    try:
        raw = path.read_bytes()
        payload = json.loads(raw.decode('utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError('Unable to load {} from {}: {}'.format(label, path, error)) from error
    if not isinstance(payload, dict):
        raise ValueError('{} must contain a JSON object'.format(label))
    return payload, path, hashlib.sha256(raw).hexdigest()


def _secure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(str(path.parent), 0o700)


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    _secure_parent(path)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix='.{}.'.format(path.name), suffix='.tmp', dir=str(path.parent), text=True
    )
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as output:
            json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
            output.write('\n')
        os.replace(temporary_name, str(path))
        os.chmod(str(path), 0o600)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def _write_text(path: Path, value: str) -> None:
    _secure_parent(path)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix='.{}.'.format(path.name), suffix='.tmp', dir=str(path.parent), text=True
    )
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as output:
            output.write(value)
        os.replace(temporary_name, str(path))
        os.chmod(str(path), 0o600)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def _input_record(path: Optional[Path], digest: str, source: Optional[str] = None) -> Dict[str, Any]:
    record = {'path': str(path) if path is not None else None, 'sha256': digest}
    if source:
        record['source'] = source
    return record


def _duplicates(values: Iterable[str]) -> List[str]:
    seen = set()
    duplicate = set()
    for value in values:
        if value in seen:
            duplicate.add(value)
        seen.add(value)
    return sorted(duplicate)


def _catalog_corpus(catalog: Mapping[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    if catalog.get('valid') is not True:
        raise ValueError('WA catalog must carry valid=true and a completed validation result')
    if catalog.get('validation_errors') != []:
        raise ValueError('WA catalog must carry an empty validation_errors list')
    provenance = catalog.get('source')
    if not isinstance(provenance, dict):
        raise ValueError('WA catalog requires source provenance')
    source_url = provenance.get('url')
    parsed_url = urllib.parse.urlparse(str(source_url or ''))
    if parsed_url.scheme != 'https' or parsed_url.hostname != 'docs.aws.amazon.com':
        raise ValueError('WA catalog source must be an HTTPS docs.aws.amazon.com URL')
    if not provenance.get('retrieved_at'):
        raise ValueError('WA catalog provenance requires retrieved_at')
    source_digest = provenance.get('sha256')
    if not isinstance(source_digest, str) or re.fullmatch(r'[0-9a-fA-F]{64}', source_digest) is None:
        raise ValueError('WA catalog provenance requires a SHA-256 digest')
    source = catalog.get('corpus') if isinstance(catalog.get('corpus'), dict) else catalog
    raw_areas = source.get('areas') or source.get('pillars') or []
    raw_questions = source.get('questions') or []
    raw_bps = source.get('best_practices') or source.get('bps') or []
    if not isinstance(raw_areas, list) or not isinstance(raw_questions, list) or not isinstance(raw_bps, list):
        raise ValueError('WA catalog areas, questions, and best practices must be arrays')

    areas = []
    for item in raw_areas:
        if not isinstance(item, dict):
            raise ValueError('Every catalog area must be an object')
        area_id = item.get('area_id') or item.get('pillar_id')
        area_name = item.get('area_name') or item.get('pillar_name')
        if not area_id or not area_name:
            raise ValueError('Every catalog area requires area_id and area_name')
        areas.append({
            'area_id': str(area_id),
            'area_name': str(area_name),
            'area_type': str(item.get('area_type') or 'lens'),
        })

    questions = []
    for item in raw_questions:
        if not isinstance(item, dict) or not item.get('question_id'):
            raise ValueError('Every catalog question requires question_id')
        questions.append({
            'question_id': str(item['question_id']),
            'question_title': str(item.get('question_title') or item.get('title') or item['question_id']),
            'question_url': item.get('question_url') or item.get('url'),
            'area_id': str(item.get('area_id') or item.get('pillar_id') or ''),
            'interview_domains': list(item.get('interview_domains') or []),
        })

    best_practices = []
    for item in raw_bps:
        bp_id = item.get('bp_id') if isinstance(item, dict) else None
        if not bp_id and isinstance(item, dict):
            bp_id = item.get('best_practice_id')
        if not isinstance(item, dict) or not bp_id:
            raise ValueError('Every catalog best practice requires bp_id')
        best_practices.append({
            'bp_id': str(bp_id),
            'bp_title': str(item.get('bp_title') or item.get('title') or bp_id),
            'bp_url': item.get('bp_url') or item.get('url'),
            'question_id': str(item.get('question_id') or ''),
            'area_id': str(item.get('area_id') or item.get('pillar_id') or ''),
            'interview_domains': list(item.get('interview_domains') or []),
        })

    area_duplicates = _duplicates(item['area_id'] for item in areas)
    question_duplicates = _duplicates(item['question_id'] for item in questions)
    bp_duplicates = _duplicates(item['bp_id'] for item in best_practices)
    if area_duplicates or question_duplicates or bp_duplicates:
        problems = []
        if area_duplicates:
            problems.append('duplicate area IDs: {}'.format(', '.join(area_duplicates)))
        if question_duplicates:
            problems.append('duplicate question IDs: {}'.format(', '.join(question_duplicates)))
        if bp_duplicates:
            problems.append('duplicate BP IDs: {}'.format(', '.join(bp_duplicates)))
        raise ValueError('Invalid WA catalog: ' + '; '.join(problems))
    invalid_bp_ids = sorted(
        item['bp_id'] for item in best_practices
        if CANONICAL_BP_PATTERN.fullmatch(item['bp_id']) is None
    )
    if invalid_bp_ids:
        raise ValueError('Invalid canonical BP IDs: {}'.format(', '.join(invalid_bp_ids)))
    if not areas or not questions or not best_practices:
        raise ValueError('WA catalog must contain at least one area, question, and best practice')

    area_ids = {item['area_id'] for item in areas}
    question_ids = {item['question_id'] for item in questions}
    if any(not item['area_id'] or item['area_id'] not in area_ids for item in questions):
        raise ValueError('A catalog question references an unknown area')
    if any(
        not item['area_id'] or item['area_id'] not in area_ids
        or not item['question_id'] or item['question_id'] not in question_ids
        for item in best_practices
    ):
        raise ValueError('A catalog best practice references an unknown area or question')
    declared_counts = catalog.get('counts') or source.get('counts')
    if not isinstance(declared_counts, dict):
        raise ValueError('WA catalog requires declared completeness counts')
    expected_counts = {
        'areas': len(areas),
        'questions': len(questions),
        'best_practices': len(best_practices),
    }
    for key, actual in expected_counts.items():
        declared_key = key
        if key == 'areas' and 'areas' not in declared_counts:
            declared = declared_counts.get('pillars', 0) + declared_counts.get('foundation_areas', 0)
        else:
            declared = declared_counts.get(declared_key)
        if declared != actual:
            raise ValueError('WA catalog completeness count for {} is {}, parsed {}'.format(
                key, declared, actual
            ))
    questions.sort(key=lambda item: item['question_id'])
    best_practices.sort(key=lambda item: item['bp_id'])
    areas.sort(key=lambda item: item['area_id'])
    return areas, questions, best_practices


def _scan_identity(summary: Mapping[str, Any], api: Mapping[str, Any]) -> Tuple[str, List[str], str]:
    summary_scan = summary.get('scan') or {}
    api_metadata = api.get('__metadata') or {}
    summary_account = summary_scan.get('account_id')
    api_account = api_metadata.get('accountId') or api_metadata.get('account_id')
    summary_regions = summary_scan.get('regions')
    api_regions = api_metadata.get('regions')
    if not summary_account or not api_account:
        raise ValueError('Both summary-report.json and api-full.json must identify the scanned account')
    if summary_regions is None or api_regions is None:
        raise ValueError('Both summary-report.json and api-full.json must identify scanned regions')
    normalized_summary_regions = sorted({str(region) for region in summary_regions})
    normalized_api_regions = sorted({str(region) for region in api_regions})
    if str(summary_account) != str(api_account):
        raise ValueError('Scan account mismatch between summary-report.json and api-full.json')
    if normalized_summary_regions != normalized_api_regions:
        raise ValueError('Scan region mismatch between summary-report.json and api-full.json')
    partitions = {'aws-cn' if region.startswith('cn-') else 'aws' for region in normalized_summary_regions}
    if len(partitions) != 1:
        raise ValueError('A review packet cannot mix AWS partitions')
    return str(summary_account), normalized_summary_regions, partitions.pop()


def _evidence_index(summary: Mapping[str, Any], api: Mapping[str, Any]) -> Dict[str, Any]:
    scanner_checks = []
    for service, section in api.items():
        if not isinstance(section, dict) or service.startswith(('framework_', 'customPage_')):
            continue
        for check_id in (section.get('summary') or {}):
            scanner_checks.append('{}/{}'.format(service, check_id))
    summary_bps = [
        item.get('bp_id')
        for item in ((summary.get('well_architected') or {}).get('human_review_ledger') or [])
        if isinstance(item, dict) and item.get('bp_id')
    ]
    return {
        'scanner_checks': sorted(set(scanner_checks)),
        'summary_bp_ids': sorted(set(summary_bps)),
    }


def _within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _is_evidence_file(path: Path) -> bool:
    name = path.name.lower()
    return name in EVIDENCE_FILENAMES or any(name.endswith(suffix) for suffix in EVIDENCE_SUFFIXES)


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def inventory_iac(repository: Optional[PathLike]) -> Optional[Dict[str, Any]]:
    """Inventory code, IaC, runbooks, and deployment evidence without escaping the repository."""
    if repository is None:
        return None
    root = Path(repository).expanduser().resolve()
    if not root.is_dir():
        raise ValueError('Declared repository is not a directory: {}'.format(root))
    files = []
    skipped_outside_symlinks = []
    for current, directories, filenames in os.walk(str(root), topdown=True, followlinks=False):
        current_path = Path(current)
        kept_directories = []
        for name in sorted(directories):
            candidate = current_path / name
            if name in SKIPPED_DIRECTORIES:
                continue
            if candidate.is_symlink():
                try:
                    resolved = candidate.resolve(strict=True)
                except OSError:
                    continue
                if not _within(resolved, root):
                    skipped_outside_symlinks.append(candidate.relative_to(root).as_posix())
                # Do not descend through directory symlinks, including internal ones.
                continue
            kept_directories.append(name)
        directories[:] = kept_directories
        for name in sorted(filenames):
            candidate = current_path / name
            if not _is_evidence_file(candidate):
                continue
            try:
                resolved = candidate.resolve(strict=True)
            except OSError:
                continue
            relative = candidate.relative_to(root).as_posix()
            if not _within(resolved, root):
                if candidate.is_symlink():
                    skipped_outside_symlinks.append(relative)
                continue
            if not resolved.is_file():
                continue
            raw = resolved.read_bytes()
            files.append({
                'path': relative,
                'sha256': hashlib.sha256(raw).hexdigest(),
                'size_bytes': len(raw),
                'line_count': raw.count(b'\n') + (1 if raw and not raw.endswith(b'\n') else 0),
            })
    files.sort(key=lambda item: item['path'])
    return {
        'repository_path': str(root),
        'files': files,
        'file_count': len(files),
        'skipped_outside_symlinks': sorted(set(skipped_outside_symlinks)),
    }


def _select_corpus(
    mode: str,
    catalog: Mapping[str, Any],
    pillars: Optional[Sequence[str]],
    lens_manifest: Optional[Mapping[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], Optional[str]]:
    if mode == 'lens' and lens_manifest is None:
        raise ValueError('Lens mode requires an external validated lens manifest')
    corpus_source = lens_manifest if mode == 'lens' else catalog
    areas, questions, best_practices = _catalog_corpus(corpus_source)
    lens_name = None
    if mode == 'lens':
        lens_name = str((lens_manifest or {}).get('lens_name') or (lens_manifest or {}).get('name') or 'Catalog lens')
    if mode == 'pillar':
        if isinstance(pillars, str):
            selectors = [pillars]
        else:
            selectors = list(pillars or [])
        if not selectors:
            raise ValueError('Pillar mode requires at least one exact area ID or area name')
        allowed = [area for area in areas if area['area_type'] == 'pillar']
        matched_ids = set()
        for selector in selectors:
            matches = [
                area['area_id'] for area in allowed
                if selector == area['area_id'] or selector == area['area_name']
            ]
            if not matches:
                raise ValueError('Unknown pillar selector {!r}; use an exact area ID or name'.format(selector))
            matched_ids.update(matches)
        areas = [area for area in areas if area['area_id'] in matched_ids]
        questions = [question for question in questions if question['area_id'] in matched_ids]
        question_ids = {question['question_id'] for question in questions}
        best_practices = [bp for bp in best_practices if bp['question_id'] in question_ids]
    if mode == 'quick':
        best_practices = []
    return areas, questions, best_practices, lens_name


def _attach_interview_domains(
    summary: Mapping[str, Any],
    questions: List[Dict[str, Any]],
    best_practices: List[Dict[str, Any]],
) -> None:
    """Attach explicit architecture/process/business owners to frozen corpus rows."""
    from utils.SummaryReport import QUESTION_INTERVIEW_DOMAINS

    summary_rows = (
        (summary.get('well_architected') or {}).get('human_review_ledger') or []
    )
    summary_domains = {
        item.get('bp_id'): item.get('interview_domains')
        for item in summary_rows if isinstance(item, dict)
    }
    by_question = {}
    for bp in best_practices:
        domains = (
            bp.get('interview_domains')
            or summary_domains.get(bp['bp_id'])
            or QUESTION_INTERVIEW_DOMAINS.get(bp['question_id'])
            or list(INTERVIEW_DOMAINS)
        )
        invalid = sorted(set(domains) - set(INTERVIEW_DOMAINS))
        if invalid:
            raise ValueError('Invalid interview domains for {}: {}'.format(
                bp['bp_id'], ', '.join(invalid)
            ))
        bp['interview_domains'] = [
            domain for domain in INTERVIEW_DOMAINS if domain in domains
        ]
        by_question.setdefault(bp['question_id'], set()).update(bp['interview_domains'])
    for question in questions:
        domains = (
            question.get('interview_domains')
            or QUESTION_INTERVIEW_DOMAINS.get(question['question_id'])
            or by_question.get(question['question_id'])
            or set(INTERVIEW_DOMAINS)
        )
        question['interview_domains'] = [
            domain for domain in INTERVIEW_DOMAINS if domain in domains
        ]


def _questionnaire(packet: Mapping[str, Any]) -> str:
    lines = [
        '# Well-Architected Review Interview Questionnaire',
        '',
        '> **Classification: CONFIDENTIAL** — Restrict distribution to authorized personnel.',
        '',
        '- Workload: {}'.format(packet['workload']['name']),
        '- Mode: `{}`'.format(packet['mode']),
        '- Account: `{}`'.format(packet['scope']['account_id']),
        '- Regions: {}'.format(', '.join('`{}`'.format(item) for item in packet['scope']['regions'])),
        '',
        'For every answer, identify the evidence provenance and cite a file, system record, interview statement, or mechanical check. Absence from the declared scope is not proof that a practice is not implemented.',
        '',
    ]
    bps_by_question = {}
    for bp in packet['corpus']['best_practices']:
        bps_by_question.setdefault(bp['question_id'], []).append(bp)
    for question in packet['corpus']['questions']:
        domains = question.get('interview_domains') or list(INTERVIEW_DOMAINS)
        lines.extend([
            '## {} — {}'.format(question['question_id'], question['question_title']),
            '',
            '- Interview domains: **{}**'.format(', '.join(domains)),
            '',
        ])
        prompts = []
        if 'Architecture' in domains:
            prompts.append('**Architecture:** Describe components, dependencies, trust boundaries, failure modes, and the IaC or diagrams that prove the design.')
        if 'Process' in domains:
            prompts.append('**Process:** Identify the owner, runbook, review cadence, control evidence, exception process, tests, and recent execution records.')
        if 'Business' in domains:
            prompts.append('**Business:** State criticality, customer outcome, data classification, constraints, risk acceptance, cost target, and RTO/RPO where relevant.')
        prompts.append('Cite evidence and select one provenance value from the packet vocabulary; identify gaps and planned improvements.')
        lines.extend('{}. {}'.format(index, prompt) for index, prompt in enumerate(prompts, 1))
        if bps_by_question.get(question['question_id']):
            lines.extend(['', 'Best practices in scope:'])
            for bp in bps_by_question[question['question_id']]:
                lines.append('- `{}` {}'.format(bp['bp_id'], bp['bp_title']))
        lines.append('')
    return '\n'.join(lines).rstrip() + '\n'


def _evidence_placeholder() -> List[Dict[str, Any]]:
    return [{
        'provenance': 'Cannot determine',
        'detail': 'Replace with review evidence before validation.',
        'explicit_negative': False,
    }]


def _review_template(packet: Mapping[str, Any]) -> Dict[str, Any]:
    scorecard = []
    for area in packet['corpus']['areas']:
        count = sum(question['area_id'] == area['area_id'] for question in packet['corpus']['questions'])
        scorecard.append({
            'area_id': area['area_id'],
            'area_name': area['area_name'],
            'score': None,
            'questions_assessed': count,
            'key_strength': '',
            'key_gap': '',
        })
    question_assessments = [{
        'question_id': question['question_id'],
        'interview_domains': question.get('interview_domains', []),
        'status': 'Cannot Determine',
        'risk': None,
        'evidence': _evidence_placeholder(),
        'rationale': '',
    } for question in packet['corpus']['questions']]
    bp_assessments = [{
        'bp_id': bp['bp_id'],
        'interview_domains': bp.get('interview_domains', []),
        'status': 'Cannot Determine',
        'risk': None,
        'evidence': _evidence_placeholder(),
        'rationale': '',
        'recommendation': '',
    } for bp in packet['corpus']['best_practices']]
    return {
        'schema_version': SCHEMA_VERSION,
        'review_date': '',
        'packet_sha256': _semantic_sha256(packet),
        'workload': dict(packet['workload']),
        'mode': packet['mode'],
        'scorecard': scorecard,
        'questions': question_assessments,
        'best_practices': bp_assessments,
        'findings': [],
        'report': {
            'executive_summary': {'summary': '', 'overall_maturity': None},
            'architecture': {
                'summary': '',
                'mermaid': 'flowchart TB\n  %% Replace with the workload architecture\n  workload["Workload"]',
            },
            'tradeoffs': [],
            'eisenhower_priorities': {key: [] for key in EISENHOWER_KEYS},
            'remediation_plan': [],
            'next_steps': [],
        },
    }


def _answers_template(packet: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        'schema_version': 'service-screener.wa-interview-answers.v1',
        'workload': packet['workload']['name'],
        'answers': [{
            'question_id': question['question_id'],
            'interview_domains': question.get('interview_domains', []),
            'answer': '',
            'evidence': _evidence_placeholder(),
        } for question in packet['corpus']['questions']],
    }


def prepare_review(
    summary_report: JsonValue,
    api_full: JsonValue,
    catalog_path: Optional[JsonValue] = None,
    output_dir: PathLike = '.',
    mode: str = 'full',
    pillars: Optional[Sequence[str]] = None,
    lens_manifest: Optional[JsonValue] = None,
    repository: Optional[PathLike] = None,
    account_id: Optional[str] = None,
    regions: Optional[Sequence[str]] = None,
    workload_name: str = 'AWS workload',
    business_criticality: str = 'standard',
    workload_description: str = '',
    scope_notes: str = '',
    interview_answers: Optional[JsonValue] = None,
    catalog: Optional[Mapping[str, Any]] = None,
    offline: bool = False,
    remediation_report: Optional[JsonValue] = None,
) -> Dict[str, Any]:
    """Freeze scan inputs and the selected review corpus into a review packet.

    The remediation report defaults to ``remediation-report.json`` beside the
    summary report. Binding it lets validation reject R-IDs that it does not
    contain, and lets the renderer link them.
    """
    if mode not in MODES:
        raise ValueError('Mode must be one of {}'.format(', '.join(MODES)))
    if catalog_path is not None and catalog is not None:
        raise ValueError('Provide catalog_path or catalog, not both')
    if mode != 'lens' and catalog_path is None and catalog is None:
        catalog_path = Path(__file__).resolve().parent.parent / 'frameworks' / 'WA' / 'catalog.json'

    summary, summary_file, summary_digest = _read_json(summary_report, 'summary-report.json')
    api, api_file, api_digest = _read_json(api_full, 'api-full.json')
    catalog_value = None
    catalog_file = None
    catalog_digest = None
    if mode != 'lens':
        catalog_value, catalog_file, catalog_digest = _read_json(
            catalog if catalog is not None else catalog_path, 'WA catalog'
        )
    lens_value = None
    lens_file = None
    lens_digest = None
    if lens_manifest is not None:
        lens_value, lens_file, lens_digest = _read_json(lens_manifest, 'lens manifest')
    if mode != 'lens' and lens_manifest is not None:
        raise ValueError('A lens manifest is only valid in lens mode')

    interview_file = None
    interview_digest = None
    if interview_answers is not None:
        _, interview_file, interview_digest = _read_json(
            interview_answers, 'interview answers'
        )

    if remediation_report is None and summary_file is not None:
        sibling = summary_file.parent / REMEDIATION_REPORT_JSON
        if sibling.is_file():
            remediation_report = sibling
    remediation_file = None
    remediation_digest = None
    if remediation_report is not None:
        remediation_value, remediation_file, remediation_digest = _read_json(
            remediation_report, REMEDIATION_REPORT_JSON
        )
        if not isinstance(remediation_value.get('entries'), list):
            raise ValueError('The remediation report has no entries list')

    if mode != 'lens':
        from frameworks.WA.catalog import TOC_URL, build_catalog
        bundled_path = (Path(__file__).resolve().parent.parent / 'frameworks' / 'WA' / 'catalog.json').resolve()
        if offline:
            if catalog_file != bundled_path:
                raise ValueError('Offline base reviews require the trusted bundled WA catalog')
            source_snapshot_payload = {
                'snapshot_type': 'bundled_catalog',
                'catalog': catalog_value,
            }
        else:
            request = urllib.request.Request(
                TOC_URL, headers={'User-Agent': 'service-screener-wa-review/1.0'}
            )
            from frameworks.WA.catalog import open_docs_url
            with open_docs_url(request, 30) as response:
                raw_toc = response.read()
            toc_digest = hashlib.sha256(raw_toc).hexdigest()
            toc = json.loads(raw_toc.decode('utf-8'))
            catalog_value = build_catalog(toc, source_sha256=toc_digest, source_url=TOC_URL)
            catalog_file = None
            catalog_digest = _semantic_sha256(catalog_value)
            source_snapshot_payload = {
                'snapshot_type': 'live_toc',
                'source': catalog_value['source'],
                'toc_base64': base64.b64encode(raw_toc).decode('ascii'),
            }
    else:
        source_snapshot_payload = {
            'snapshot_type': 'lens_manifest',
            'manifest': lens_value,
        }

    scanned_account, scanned_regions, partition = _scan_identity(summary, api)
    if account_id is not None and str(account_id) != scanned_account:
        raise ValueError('Declared account does not match the scan account')
    if remediation_digest is not None:
        remediation_account = str((remediation_value.get('scan') or {}).get('account_id') or '')
        if remediation_account and remediation_account != scanned_account:
            raise ValueError('The remediation report account does not match the scan account')
    declared_regions = [regions] if isinstance(regions, str) else regions
    if declared_regions is not None and sorted(set(str(item) for item in declared_regions)) != scanned_regions:
        raise ValueError('Declared regions do not match the scan regions')

    areas, questions, best_practices, lens_name = _select_corpus(
        mode, catalog_value, pillars, lens_value
    )
    _attach_interview_domains(summary, questions, best_practices)
    if not questions or (mode != 'quick' and not best_practices):
        raise ValueError('Filtered review corpus is empty')

    output = Path(output_dir).expanduser().resolve()
    source_snapshot_path = output / 'corpus-source.json'
    _write_json(source_snapshot_path, source_snapshot_payload)
    source_snapshot_digest = _sha256_path(source_snapshot_path)

    packet = {
        'schema_version': PACKET_SCHEMA_VERSION,
        'confidentiality': 'CONFIDENTIAL',
        'mode': mode,
        'workload': {
            'name': workload_name,
            'description': workload_description,
            'business_criticality': business_criticality,
            'scope_notes': scope_notes,
            'lens': lens_name,
        },
        'scope': {
            'account_id': scanned_account,
            'regions': scanned_regions,
            'partition': partition,
            'review_selection': {
                'pillars': ([pillars] if isinstance(pillars, str) else list(pillars or [])),
                'lens_manifest': bool(mode == 'lens'),
            },
            'evidence_index': _evidence_index(summary, api),
            'repository': inventory_iac(repository),
            'scanner_coverage': {
                'services': (summary.get('scan') or {}).get('services'),
                'resources': (summary.get('scan') or {}).get('resources'),
                'rules': (summary.get('scan') or {}).get('rules'),
                'exceptions': (summary.get('scan') or {}).get('exceptions'),
                'limitations': list(summary.get('limitations') or []),
                'partition_specific_recommendations_require_validation': True,
            },
        },
        'inputs': {
            'summary_report': _input_record(summary_file, summary_digest),
            'api_full': _input_record(api_file, api_digest),
            'catalog': (
                _input_record(
                    catalog_file,
                    catalog_digest,
                    (catalog_value.get('source') or {}).get('url')
                    if isinstance(catalog_value.get('source'), dict) else None,
                ) if catalog_digest is not None else None
            ),
            'lens_manifest': (
                _input_record(lens_file, lens_digest) if lens_digest is not None else None
            ),
            'interview_answers': (
                _input_record(interview_file, interview_digest)
                if interview_digest is not None else None
            ),
            'remediation_report': (
                _input_record(remediation_file, remediation_digest)
                if remediation_digest is not None else None
            ),
            'corpus_source': _input_record(
                source_snapshot_path,
                source_snapshot_digest,
                ((lens_value or {}).get('source') or {}).get('url')
                if mode == 'lens'
                else (catalog_value.get('source') or {}).get('url'),
            ),
        },
        'vocabulary': {
            'statuses': list(STATUSES),
            'evidence_provenance': list(EVIDENCE_PROVENANCE),
            'risk_levels': list(RISK_LEVELS),
            'impacts': list(IMPACTS),
            'likelihoods': list(LIKELIHOODS),
        },
        'corpus': {
            'provenance': {
                'source': (
                    (lens_value or {}).get('source')
                    if mode == 'lens'
                    else catalog_value.get('source')
                ),
                'retrieval_method': (
                    'external_lens_manifest' if mode == 'lens'
                    else 'live_https_toc' if catalog_file is None
                    else 'provided_or_bundled_catalog'
                ),
            },
            'areas': areas,
            'questions': questions,
            'best_practices': best_practices,
            'counts': {
                'areas': len(areas),
                'questions': len(questions),
                'best_practices': len(best_practices),
            },
        },
    }
    packet_path = output / 'review-packet.json'
    answers_path = output / 'interview-answers.template.json'
    review_path = output / 'wa-review.template.json'
    questionnaire_path = output / 'interview-questionnaire.md'
    _write_json(packet_path, packet)
    _write_text(questionnaire_path, _questionnaire(packet))
    _write_json(answers_path, _answers_template(packet))
    _write_json(review_path, _review_template(packet))
    return packet


def _require_keys(value: Any, keys: Sequence[str], location: str, errors: List[str]) -> bool:
    if not isinstance(value, dict):
        errors.append('{} must be an object'.format(location))
        return False
    missing = [key for key in keys if key not in value]
    if missing:
        errors.append('{} is missing {}'.format(location, ', '.join(missing)))
        return False
    return True


def _validate_evidence(
    value: Any,
    location: str,
    status: str,
    errors: List[str],
    evidence_context: Optional[Mapping[str, Any]] = None,
) -> None:
    context = evidence_context or {}
    code_lines = context.get('code_lines') or {}
    live_scanner_refs = set(context.get('scanner_checks') or [])
    live_summary_refs = set(context.get('summary_refs') or [])
    interview_refs = set(context.get('interview_refs') or [])
    if not isinstance(value, list) or not value:
        errors.append('{} must have at least one evidence entry'.format(location))
        return
    has_explicit_negative = False
    provenances = set()
    for index, item in enumerate(value):
        item_location = '{} evidence {}'.format(location, index + 1)
        if not isinstance(item, dict):
            errors.append('{} must be an object'.format(item_location))
            continue
        provenance = item.get('provenance')
        provenances.add(provenance)
        if provenance not in EVIDENCE_PROVENANCE:
            errors.append('{} has illegal provenance {!r}'.format(item_location, provenance))
        detail = item.get('detail')
        if not isinstance(detail, str) or not detail.strip():
            errors.append('{} is missing detail'.format(item_location))
        if provenance == 'Observed in code/IaC' and isinstance(detail, str):
            match = re.match(r'^(.+?):(\d+)(?:-(\d+))?(?:\s|$)', detail.strip())
            if match is None:
                errors.append('{} must cite a repository path and line'.format(item_location))
            elif match.group(1) not in code_lines:
                errors.append('{} cites a file outside the frozen repository inventory'.format(item_location))
            else:
                start_line = int(match.group(2))
                end_line = int(match.group(3) or match.group(2))
                if start_line < 1 or end_line < start_line or end_line > code_lines[match.group(1)]:
                    errors.append('{} cites a line range outside the frozen file'.format(item_location))
        if provenance == 'Verified live' and isinstance(detail, str):
            match = re.match(r'^(api-full|summary-report)\.json:\s*([^\s;,]+)', detail.strip())
            if match is None:
                errors.append('{} must cite api-full.json or summary-report.json and a frozen reference'.format(item_location))
            else:
                reference = match.group(2)
                allowed = live_scanner_refs if match.group(1) == 'api-full' else live_summary_refs
                if reference not in allowed:
                    errors.append('{} cites an unknown frozen live-evidence reference'.format(item_location))
        if provenance == 'User stated' and isinstance(detail, str):
            match = re.match(r'^interview-answers\.json:\s*([^\s;,]+)', detail.strip())
            if match is None or match.group(1) not in interview_refs:
                errors.append('{} does not resolve to a completed frozen interview answer'.format(item_location))
        if (
            (item.get('explicit_negative') is True or item.get('mechanical_check') == 'negative')
            and provenance in ('Verified live', 'Observed in code/IaC', 'User stated')
        ):
            has_explicit_negative = True
    substantive = provenances & {'Verified live', 'Observed in code/IaC', 'User stated'}
    uncertain = provenances & {'Not observed within declared scope', 'Cannot determine'}
    if status in ('Implemented', 'Partially Implemented', 'Not Implemented', 'Not Applicable') and not substantive:
        errors.append('{} status {} requires substantive evidence'.format(location, status))
    if status == 'Implemented' and uncertain:
        errors.append('{} cannot be Implemented with indeterminate evidence'.format(location))
    if status == 'Cannot Determine' and not uncertain:
        errors.append('{} must cite indeterminate or out-of-scope evidence'.format(location))
    if status == 'Not Implemented' and not has_explicit_negative:
        errors.append('{} is Not Implemented without explicit negative evidence'.format(location))


def _validate_assessments(
    records: Any,
    id_key: str,
    expected_ids: Sequence[str],
    location: str,
    errors: List[str],
    evidence_context: Optional[Mapping[str, Any]] = None,
) -> None:
    if not isinstance(records, list):
        errors.append('{} must be an array'.format(location))
        return
    ids = [item.get(id_key) for item in records if isinstance(item, dict)]
    malformed_count = sum(not isinstance(item, dict) for item in records)
    if malformed_count:
        errors.append('{} contains {} non-object entries'.format(location, malformed_count))
    duplicates = _duplicates(str(item) for item in ids if item is not None)
    expected = set(expected_ids)
    actual = {item for item in ids if isinstance(item, str)}
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if duplicates:
        errors.append('{} has duplicate IDs: {}'.format(location, ', '.join(duplicates)))
    if missing:
        errors.append('{} is missing IDs: {}'.format(location, ', '.join(missing)))
    if extra:
        errors.append('{} has extra IDs: {}'.format(location, ', '.join(extra)))
    if len(records) != len(expected_ids):
        errors.append('{} count {} does not match target {}'.format(location, len(records), len(expected_ids)))
    for item in records:
        if not isinstance(item, dict):
            continue
        identifier = item.get(id_key, '<missing>')
        item_location = '{} {}'.format(location, identifier)
        status = item.get('status')
        if status not in STATUSES:
            errors.append('{} has illegal status {!r}'.format(item_location, status))
        if 'risk' not in item:
            errors.append('{} is missing risk'.format(item_location))
        elif item.get('risk') not in (None, '') + RISK_LEVELS:
            errors.append('{} has illegal risk {!r}'.format(item_location, item.get('risk')))
        if status in ('Partially Implemented', 'Not Implemented') and item.get('risk') not in RISK_LEVELS:
            errors.append('{} requires a risk level'.format(item_location))
        if status in ('Implemented', 'Not Applicable', 'Cannot Determine') and item.get('risk') not in (None, ''):
            errors.append('{} must not assign risk for status {}'.format(item_location, status))
        _validate_evidence(item.get('evidence'), item_location, status, errors, evidence_context)
        if not isinstance(item.get('rationale'), str) or not item.get('rationale', '').strip():
            errors.append('{} is missing rationale'.format(item_location))


def _validate_packet_integrity(packet: Mapping[str, Any], errors: List[str]) -> None:
    scope = packet.get('scope') or {}
    if packet.get('mode') not in MODES:
        errors.append('Review packet has an unsupported mode')
    if scope.get('partition') not in ('aws', 'aws-cn'):
        errors.append('Review packet has an invalid or missing AWS partition')
    regions = scope.get('regions') or []
    derived_partitions = {
        'aws-cn' if str(region).startswith('cn-') else 'aws' for region in regions
    }
    if len(derived_partitions) != 1 or scope.get('partition') not in derived_partitions:
        errors.append('Review packet partition does not match its Regions')
    corpus = packet.get('corpus') or {}
    provenance = corpus.get('provenance') or {}
    source = provenance.get('source') or {}
    if not isinstance(source, dict):
        errors.append('Review packet corpus provenance source must be an object')
        source = {}
    parsed = urllib.parse.urlparse(str(source.get('url') or ''))
    if parsed.scheme != 'https' or parsed.hostname != 'docs.aws.amazon.com':
        errors.append('Review packet corpus source must use HTTPS docs.aws.amazon.com')
    if not source.get('retrieved_at'):
        errors.append('Review packet corpus provenance is missing retrieved_at')
    digest = source.get('sha256')
    if not isinstance(digest, str) or re.fullmatch(r'[0-9a-fA-F]{64}', digest) is None:
        errors.append('Review packet corpus provenance is missing a valid SHA-256')
    if provenance.get('retrieval_method') not in (
        'live_https_toc', 'provided_or_bundled_catalog', 'external_lens_manifest'
    ):
        errors.append('Review packet has an invalid retrieval method')

    areas = corpus.get('areas') or []
    questions = corpus.get('questions') or []
    bps = corpus.get('best_practices') or []
    counts = corpus.get('counts') or {}
    actual_counts = {
        'areas': len(areas), 'questions': len(questions), 'best_practices': len(bps)
    }
    for key, actual in actual_counts.items():
        if counts.get(key) != actual:
            errors.append('Review packet corpus count for {} does not match'.format(key))
    for label, values, key in (
        ('areas', areas, 'area_id'), ('questions', questions, 'question_id'),
        ('best practices', bps, 'bp_id'),
    ):
        ids = [item.get(key) for item in values if isinstance(item, dict)]
        duplicates = _duplicates(str(item) for item in ids if item is not None)
        if len(ids) != len(values) or duplicates:
            errors.append('Review packet {} are malformed or duplicated'.format(label))
    invalid_bps = [
        item.get('bp_id') for item in bps if isinstance(item, dict)
        and CANONICAL_BP_PATTERN.fullmatch(str(item.get('bp_id') or '')) is None
    ]
    if invalid_bps:
        errors.append('Review packet contains non-canonical BP IDs')
    area_ids = {item.get('area_id') for item in areas if isinstance(item, dict)}
    question_ids = {item.get('question_id') for item in questions if isinstance(item, dict)}
    if any(item.get('area_id') not in area_ids for item in questions if isinstance(item, dict)):
        errors.append('Review packet question references an unknown area')
    if any(
        item.get('area_id') not in area_ids or item.get('question_id') not in question_ids
        for item in bps if isinstance(item, dict)
    ):
        errors.append('Review packet BP references an unknown area or question')

    bound_inputs = {}
    for name, record in (packet.get('inputs') or {}).items():
        if not isinstance(record, dict) or not record.get('path'):
            continue
        path = Path(record['path'])
        if not path.is_file():
            errors.append('Bound input {} is no longer available'.format(name))
        elif _sha256_path(path) != record.get('sha256'):
            errors.append('Bound input {} changed after packet creation'.format(name))
        else:
            try:
                bound_inputs[name] = json.loads(path.read_text(encoding='utf-8'))
            except (OSError, UnicodeError, json.JSONDecodeError):
                errors.append('Bound input {} is not readable JSON'.format(name))

    # Citations are resolved against scope.evidence_index and scope.repository, so
    # both are re-derived from the bound inputs; the packet's own copy is not trusted.
    if isinstance(bound_inputs.get('summary_report'), dict) and isinstance(bound_inputs.get('api_full'), dict):
        derived_index = _evidence_index(bound_inputs['summary_report'], bound_inputs['api_full'])
        if scope.get('evidence_index') != derived_index:
            errors.append('Review packet evidence index does not match the bound scan inputs')
    elif not any('summary_report' in error or 'api_full' in error for error in errors):
        errors.append('Review packet is missing its bound summary_report or api_full input')
    declared_repository = scope.get('repository')
    if declared_repository is not None:
        repository_path = (declared_repository or {}).get('repository_path') if isinstance(declared_repository, dict) else None
        try:
            current_repository = inventory_iac(repository_path) if repository_path else None
        except ValueError:
            current_repository = None
        if current_repository is None:
            errors.append('Declared repository is no longer available for evidence validation')
        elif current_repository != declared_repository:
            errors.append('Declared repository changed after packet creation or the packet inventory was edited')

    source_snapshot = bound_inputs.get('corpus_source')
    summary_snapshot = bound_inputs.get('summary_report') or {}
    if not isinstance(source_snapshot, dict):
        errors.append('Review packet is missing its bound corpus source snapshot')
    else:
        try:
            snapshot_type = source_snapshot.get('snapshot_type')
            if snapshot_type == 'live_toc':
                from frameworks.WA.catalog import build_catalog
                source_meta = source_snapshot.get('source') or {}
                encoded_toc = source_snapshot.get('toc_base64')
                if not isinstance(encoded_toc, str):
                    raise ValueError('live TOC snapshot is missing')
                try:
                    raw_toc = base64.b64decode(encoded_toc, validate=True)
                    toc = json.loads(raw_toc.decode('utf-8'))
                except (ValueError, UnicodeError, json.JSONDecodeError) as error:
                    raise ValueError('live TOC snapshot is invalid') from error
                if hashlib.sha256(raw_toc).hexdigest() != source_meta.get('sha256'):
                    raise ValueError('live TOC source digest does not match the frozen bytes')
                # Rebuilding validates structure and parent relationships from
                # the exact source bytes fetched during prepare.
                source_catalog = build_catalog(
                    toc,
                    source_sha256=source_meta.get('sha256'),
                    source_url=source_meta.get('url'),
                    retrieved_at=source_meta.get('retrieved_at'),
                )
            elif snapshot_type == 'bundled_catalog':
                source_catalog = source_snapshot.get('catalog')
                trusted_bundled = (
                    Path(__file__).resolve().parent.parent / 'frameworks' / 'WA' / 'catalog.json'
                ).resolve()
                catalog_record = (packet.get('inputs') or {}).get('catalog') or {}
                if Path(str(catalog_record.get('path') or '')).resolve() != trusted_bundled:
                    raise ValueError('offline snapshot is not bound to the trusted bundled catalog')
                bound_catalog = bound_inputs.get('catalog')
                if source_catalog != bound_catalog:
                    raise ValueError('offline snapshot differs from the bound bundled catalog')
            elif snapshot_type == 'lens_manifest':
                source_catalog = source_snapshot.get('manifest')
                bound_lens = bound_inputs.get('lens_manifest')
                if source_catalog != bound_lens:
                    raise ValueError('lens snapshot differs from the bound external manifest')
            else:
                raise ValueError('unknown corpus snapshot type')
            selectors = (scope.get('review_selection') or {}).get('pillars')
            if packet.get('mode') == 'lens':
                expected_areas, expected_questions, expected_bps, _ = _select_corpus(
                    'lens', source_catalog, None, source_catalog
                )
            else:
                expected_areas, expected_questions, expected_bps, _ = _select_corpus(
                    packet.get('mode'), source_catalog, selectors, None
                )
            _attach_interview_domains(summary_snapshot, expected_questions, expected_bps)
            if expected_areas != areas or expected_questions != questions or expected_bps != bps:
                errors.append('Frozen packet corpus does not match the bound validated source and selection')
        except (TypeError, ValueError) as error:
            errors.append('Unable to reconstruct frozen corpus: {}'.format(error))


MERMAID_DIAGRAM_TYPES = (
    'flowchart', 'graph', 'sequenceDiagram', 'classDiagram', 'stateDiagram', 'stateDiagram-v2',
    'erDiagram', 'C4Context', 'C4Container', 'C4Component', 'C4Deployment', 'architecture-beta',
    'block-beta', 'mindmap',
)


def _mermaid_diagram_type(text: str) -> Optional[str]:
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('%%') or line == '---':
            continue
        return line.split()[0]
    return None


def _validate_architecture_diagram(architecture: Mapping[str, Any], errors: List[str]) -> None:
    """Mermaid is preferred; PlantUML stays valid for reviews written before the switch."""
    mermaid = architecture.get('mermaid')
    plantuml = architecture.get('plantuml')
    if mermaid is None and plantuml is None:
        errors.append('report.architecture requires a mermaid (preferred) or plantuml diagram')
        return
    if mermaid is not None:
        if not isinstance(mermaid, str) or _mermaid_diagram_type(mermaid) not in MERMAID_DIAGRAM_TYPES:
            errors.append('report.architecture.mermaid must start with a Mermaid diagram type such as flowchart')
    if plantuml is not None:
        if not isinstance(plantuml, str) or '@startuml' not in plantuml or '@enduml' not in plantuml:
            errors.append('report.architecture.plantuml must contain @startuml and @enduml')


REMEDIATION_FIELDS = ('steps', 'verification', 'rollback', 'references')


def _validate_remediation(value: Any, location: str, errors: List[str]) -> None:
    """Every finding carries actionable remediation: steps, verification, and rollback."""
    if not isinstance(value, dict):
        errors.append('{} is missing remediation (steps, verification, rollback, references)'.format(location))
        return
    unknown = sorted(set(value) - set(REMEDIATION_FIELDS))
    if unknown:
        errors.append('{} remediation has unknown fields: {}'.format(location, ', '.join(unknown)))
    steps = value.get('steps')
    if (
        not isinstance(steps, list) or not steps
        or any(not isinstance(step, str) or not step.strip() for step in steps)
    ):
        errors.append('{} remediation.steps must be a non-empty array of non-empty strings'.format(location))
    for field in ('verification', 'rollback'):
        if not isinstance(value.get(field), str) or not value.get(field, '').strip():
            errors.append('{} remediation is missing {}'.format(location, field))
    references = value.get('references', [])
    if not isinstance(references, list) or any(
        not isinstance(reference, str) or not reference.startswith('https://') for reference in references
    ):
        errors.append('{} remediation.references must be an array of https:// URLs'.format(location))


def validate_review(review: JsonValue, packet: JsonValue) -> bool:
    """Validate complete coverage and report integrity, raising on any gap."""
    review_value, _, _ = _read_json(review, 'review')
    packet_value, _, _ = _read_json(packet, 'review packet')
    errors = []
    if packet_value.get('schema_version') != PACKET_SCHEMA_VERSION:
        errors.append('Unsupported review packet schema')
    else:
        _validate_packet_integrity(packet_value, errors)
    if review_value.get('schema_version') != SCHEMA_VERSION:
        errors.append('Unsupported review schema')
    if re.fullmatch(r'\d{4}-\d{2}-\d{2}', str(review_value.get('review_date') or '')) is None:
        errors.append('review_date must use YYYY-MM-DD')
    if review_value.get('packet_sha256') != _semantic_sha256(packet_value):
        errors.append('Review packet SHA-256 does not match the packet')
    if review_value.get('mode') != packet_value.get('mode'):
        errors.append('Review mode does not match the packet')
    if review_value.get('workload') != packet_value.get('workload'):
        errors.append('Review workload does not match the packet')

    corpus = packet_value.get('corpus') or {}
    scope = packet_value.get('scope') or {}
    repository = scope.get('repository') or {}
    code_lines = {
        item.get('path'): item.get('line_count', 0)
        for item in repository.get('files', [])
        if isinstance(item, dict) and item.get('path')
    }
    evidence_index = scope.get('evidence_index') or {}
    interview_refs = set()
    interview_record = (packet_value.get('inputs') or {}).get('interview_answers') or {}
    if interview_record.get('path') and Path(interview_record['path']).is_file():
        try:
            interview_payload = json.loads(Path(interview_record['path']).read_text(encoding='utf-8'))
            interview_refs = {
                item.get('question_id') for item in interview_payload.get('answers', [])
                if isinstance(item, dict) and str(item.get('answer') or '').strip()
            }
        except (OSError, UnicodeError, json.JSONDecodeError):
            pass
    evidence_context = {
        'code_lines': code_lines,
        'scanner_checks': evidence_index.get('scanner_checks') or [],
        'summary_refs': list(evidence_index.get('summary_bp_ids') or []) + [
            'scan', 'finding_profile', 'top_findings', 'services', 'well_architected'
        ],
        'interview_refs': interview_refs,
    }
    expected_questions = [item.get('question_id') for item in corpus.get('questions') or []]
    expected_bps = [item.get('bp_id') for item in corpus.get('best_practices') or []]
    _validate_assessments(
        review_value.get('questions'), 'question_id', expected_questions,
        'question assessments', errors, evidence_context,
    )
    _validate_assessments(
        review_value.get('best_practices'), 'bp_id', expected_bps,
        'best-practice assessments', errors, evidence_context,
    )

    if packet_value.get('mode') != 'quick':
        question_rows = {
            item.get('question_id'): item for item in (review_value.get('questions') or [])
            if isinstance(item, dict)
        }
        bp_rows_by_question = {}
        corpus_bps = {item.get('bp_id'): item for item in corpus.get('best_practices') or []}
        for item in review_value.get('best_practices') or []:
            if not isinstance(item, dict) or item.get('bp_id') not in corpus_bps:
                continue
            question_id = corpus_bps[item['bp_id']]['question_id']
            bp_rows_by_question.setdefault(question_id, []).append(item)
        for question_id, bp_rows in bp_rows_by_question.items():
            question = question_rows.get(question_id)
            if not question:
                continue
            statuses = {item.get('status') for item in bp_rows}
            if 'Not Implemented' in statuses:
                expected_status = 'Not Implemented'
            elif 'Partially Implemented' in statuses:
                expected_status = 'Partially Implemented'
            elif 'Cannot Determine' in statuses:
                expected_status = 'Cannot Determine'
            elif statuses == {'Not Applicable'}:
                expected_status = 'Not Applicable'
            else:
                expected_status = 'Implemented'
            if question.get('status') != expected_status:
                errors.append('Question {} status must roll up to {}'.format(
                    question_id, expected_status
                ))
            bp_risk_floor = max(
                (RISK_RANK.get(item.get('risk'), 0) for item in bp_rows),
                default=0,
            )
            if bp_risk_floor and RISK_RANK.get(question.get('risk'), 0) < bp_risk_floor:
                errors.append('Question {} risk is below its BP risk floor'.format(question_id))

    expected_areas = {item['area_id']: item for item in corpus.get('areas') or []}
    scorecard = review_value.get('scorecard')
    if not isinstance(scorecard, list):
        errors.append('scorecard must be an array')
    else:
        score_ids = [item.get('area_id') for item in scorecard if isinstance(item, dict)]
        duplicates = _duplicates(str(item) for item in score_ids if item is not None)
        missing = sorted(set(expected_areas) - set(score_ids))
        extra = sorted(set(score_ids) - set(expected_areas))
        if duplicates:
            errors.append('scorecard has duplicate area IDs: {}'.format(', '.join(duplicates)))
        if missing:
            errors.append('scorecard is missing areas: {}'.format(', '.join(missing)))
        if extra:
            errors.append('scorecard has extra areas: {}'.format(', '.join(extra)))
        for item in scorecard:
            if not isinstance(item, dict):
                errors.append('scorecard entries must be objects')
                continue
            area_id = item.get('area_id')
            if area_id not in expected_areas:
                continue
            expected_count = sum(
                question.get('area_id') == area_id for question in corpus.get('questions') or []
            )
            if item.get('area_name') != expected_areas[area_id]['area_name']:
                errors.append('scorecard {} has the wrong area name'.format(area_id))
            if not isinstance(item.get('score'), int) or isinstance(item.get('score'), bool) or not 1 <= item.get('score', 0) <= 5:
                errors.append('scorecard {} score must be an integer from 1 to 5'.format(area_id))
            if item.get('questions_assessed') != expected_count:
                errors.append('scorecard {} question count does not match the packet'.format(area_id))
            for field in ('key_strength', 'key_gap'):
                if not isinstance(item.get(field), str) or not item.get(field, '').strip():
                    errors.append('scorecard {} is missing {}'.format(area_id, field))

    report = review_value.get('report')
    if _require_keys(report, REVIEW_REPORT_KEYS, 'report', errors):
        executive = report['executive_summary']
        if _require_keys(executive, ('summary', 'overall_maturity'), 'report.executive_summary', errors):
            if not isinstance(executive['summary'], str) or not executive['summary'].strip():
                errors.append('report.executive_summary.summary must not be empty')
            maturity = executive['overall_maturity']
            if not isinstance(maturity, int) or isinstance(maturity, bool) or not 1 <= maturity <= 5:
                errors.append('report.executive_summary.overall_maturity must be an integer from 1 to 5')
        architecture = report['architecture']
        if _require_keys(architecture, ('summary',), 'report.architecture', errors):
            if not isinstance(architecture['summary'], str) or not architecture['summary'].strip():
                errors.append('report.architecture.summary must not be empty')
            _validate_architecture_diagram(architecture, errors)
        if not isinstance(report['tradeoffs'], list):
            errors.append('report.tradeoffs must be an array')
        priorities = report['eisenhower_priorities']
        if _require_keys(priorities, EISENHOWER_KEYS, 'report.eisenhower_priorities', errors):
            if any(not isinstance(priorities[key], list) for key in EISENHOWER_KEYS):
                errors.append('Every Eisenhower priority must be an array')
        if not isinstance(report['remediation_plan'], list):
            errors.append('report.remediation_plan must be an array')
        else:
            for index, item in enumerate(report['remediation_plan'], 1):
                location = 'report.remediation_plan {}'.format(index)
                if not isinstance(item, dict):
                    errors.append('{} must be an object'.format(location))
                    continue
                for field in ('finding_id', 'phase', 'action', 'smart_goal', 'owner', 'effort', 'partition_applicability'):
                    if not isinstance(item.get(field), str) or not item.get(field, '').strip():
                        errors.append('{} is missing {}'.format(location, field))
                if item.get('phase') not in REMEDIATION_PHASES:
                    errors.append('{} has illegal phase {!r}'.format(location, item.get('phase')))
                if item.get('partition_applicability') not in (
                    'Verified in target partition', 'Partition-neutral'
                ):
                    errors.append('{} remediation is not validated for the target partition'.format(location))
        if not isinstance(report['next_steps'], list) or not report['next_steps']:
            errors.append('report.next_steps must be a non-empty array')
        elif any(not isinstance(item, str) or not item.strip() for item in report['next_steps']):
            errors.append('report.next_steps entries must be non-empty strings')

    findings = review_value.get('findings')
    bp_assessment_map = {
        item.get('bp_id'): item for item in (review_value.get('best_practices') or [])
        if isinstance(item, dict)
    }
    question_assessment_map = {
        item.get('question_id'): item for item in (review_value.get('questions') or [])
        if isinstance(item, dict)
    }
    bp_question_map = {
        item.get('bp_id'): item.get('question_id')
        for item in corpus.get('best_practices') or [] if isinstance(item, dict)
    }
    finding_ids = []
    finding_bp_refs = set()
    finding_question_refs = set()
    findings_by_bp = {}
    findings_by_question = {}
    if not isinstance(findings, list):
        errors.append('findings must be an array')
        findings = []
    for finding in findings:
        if not isinstance(finding, dict):
            errors.append('findings entries must be objects')
            continue
        finding_id = finding.get('finding_id')
        if not isinstance(finding_id, str) or not finding_id.strip():
            errors.append('A finding is missing finding_id')
            finding_id = '<missing>'
        else:
            finding_ids.append(finding_id)
        location = 'finding {}'.format(finding_id)
        impact = finding.get('impact')
        likelihood = finding.get('likelihood')
        risk = finding.get('risk')
        if impact not in IMPACTS:
            errors.append('{} has illegal impact {!r}'.format(location, impact))
        if likelihood not in LIKELIHOODS:
            errors.append('{} has illegal likelihood {!r}'.format(location, likelihood))
        if risk not in RISK_LEVELS:
            errors.append('{} has illegal risk {!r}'.format(location, risk))
        if impact in IMPACTS and likelihood in LIKELIHOODS and risk in RISK_LEVELS:
            expected_risk = RISK_MATRIX[(impact, likelihood)]
            if risk != expected_risk:
                errors.append('{} risk matrix mismatch: expected {}'.format(location, expected_risk))
        status = finding.get('status')
        if status not in ('Partially Implemented', 'Not Implemented'):
            errors.append('{} must describe a Partially Implemented or Not Implemented gap'.format(location))
        applicability = finding.get('partition_applicability')
        if applicability not in PARTITION_APPLICABILITY:
            errors.append('{} has illegal partition_applicability {!r}'.format(location, applicability))
        _validate_evidence(finding.get('evidence'), location, status, errors, evidence_context)
        for field in ('title', 'description', 'recommendation', 'effort'):
            if not isinstance(finding.get(field), str) or not finding.get(field, '').strip():
                errors.append('{} is missing {}'.format(location, field))
        _validate_remediation(finding.get('remediation'), location, errors)
        question_ids = finding.get('question_ids')
        if question_ids is None and finding.get('question_id') is not None:
            question_ids = [finding.get('question_id')]
        bp_ids = finding.get('bp_ids')
        if bp_ids is None and finding.get('bp_id') is not None:
            bp_ids = [finding.get('bp_id')]
        question_ids = question_ids or []
        bp_ids = bp_ids or []
        if not isinstance(question_ids, list) or any(not isinstance(item, str) for item in question_ids):
            errors.append('{} question_ids must be an array of strings'.format(location))
            question_ids = []
        if not isinstance(bp_ids, list) or any(not isinstance(item, str) for item in bp_ids):
            errors.append('{} bp_ids must be an array of strings'.format(location))
            bp_ids = []
        if not question_ids and not bp_ids:
            errors.append('{} must reference at least one question or BP'.format(location))
        unknown_questions = sorted(set(question_ids) - set(expected_questions))
        unknown_bps = sorted(set(bp_ids) - set(expected_bps))
        if unknown_questions:
            errors.append('{} references unknown questions: {}'.format(location, ', '.join(unknown_questions)))
        if unknown_bps:
            errors.append('{} references unknown BPs: {}'.format(location, ', '.join(unknown_bps)))
        if question_ids and bp_ids:
            unrelated = sorted(
                reference for reference in bp_ids
                if bp_question_map.get(reference) not in set(question_ids)
            )
            if unrelated:
                errors.append('{} combines BPs with unrelated questions: {}'.format(
                    location, ', '.join(unrelated)
                ))
        for reference in bp_ids:
            assessment = bp_assessment_map.get(reference)
            if assessment and assessment.get('status') != status:
                errors.append('{} status contradicts BP {}'.format(location, reference))
        if not bp_ids:
            for reference in question_ids:
                assessment = question_assessment_map.get(reference)
                if assessment and assessment.get('status') != status:
                    errors.append('{} status contradicts question {}'.format(location, reference))
        finding_question_refs.update(question_ids)
        finding_bp_refs.update(bp_ids)
        for reference in question_ids:
            findings_by_question.setdefault(reference, []).append(finding)
        for reference in bp_ids:
            findings_by_bp.setdefault(reference, []).append(finding)
            parent_question = bp_question_map.get(reference)
            if parent_question:
                findings_by_question.setdefault(parent_question, []).append(finding)
    if packet_value.get('mode') == 'quick':
        gap_rows = [
            item for item in (review_value.get('questions') or [])
            if isinstance(item, dict) and item.get('status') in ('Partially Implemented', 'Not Implemented')
        ]
        uncovered = sorted(item.get('question_id') for item in gap_rows if item.get('question_id') not in finding_question_refs)
        if uncovered:
            errors.append('Risk-assigned question gaps are not covered by findings: {}'.format(', '.join(uncovered)))
        for item in gap_rows:
            matches = findings_by_question.get(item.get('question_id'), [])
            if matches and not any(
                finding.get('status') == item.get('status')
                and RISK_RANK.get(finding.get('risk'), 0) >= RISK_RANK.get(item.get('risk'), 0)
                for finding in matches
            ):
                errors.append('Question {} finding coverage does not match its status/risk'.format(item.get('question_id')))
    else:
        gap_rows = [
            item for item in (review_value.get('best_practices') or [])
            if isinstance(item, dict) and item.get('status') in ('Partially Implemented', 'Not Implemented')
        ]
        uncovered = sorted(item.get('bp_id') for item in gap_rows if item.get('bp_id') not in finding_bp_refs)
        if uncovered:
            errors.append('Risk-assigned BP gaps are not covered by findings: {}'.format(', '.join(uncovered)))
        for item in gap_rows:
            matches = findings_by_bp.get(item.get('bp_id'), [])
            if matches and not any(
                finding.get('status') == item.get('status')
                and RISK_RANK.get(finding.get('risk'), 0) >= RISK_RANK.get(item.get('risk'), 0)
                for finding in matches
            ):
                errors.append('BP {} finding coverage does not match its status/risk'.format(item.get('bp_id')))
        question_gap_rows = [
            item for item in (review_value.get('questions') or [])
            if isinstance(item, dict) and item.get('status') in ('Partially Implemented', 'Not Implemented')
        ]
        for item in question_gap_rows:
            matches = findings_by_question.get(item.get('question_id'), [])
            if not any(
                finding.get('status') == item.get('status')
                and RISK_RANK.get(finding.get('risk'), 0) >= RISK_RANK.get(item.get('risk'), 0)
                for finding in matches
            ):
                errors.append('Question {} finding coverage does not match its status/risk'.format(item.get('question_id')))

    duplicate_findings = _duplicates(finding_ids)
    if duplicate_findings:
        errors.append('findings has duplicate IDs: {}'.format(', '.join(duplicate_findings)))

    if isinstance(report, dict) and isinstance(report.get('eisenhower_priorities'), dict):
        priorities = report['eisenhower_priorities']
        if all(isinstance(priorities.get(key), list) for key in EISENHOWER_KEYS):
            prioritized = [item for key in EISENHOWER_KEYS for item in priorities[key]]
            duplicates = _duplicates(str(item) for item in prioritized)
            missing = sorted(set(finding_ids) - set(prioritized))
            extra = sorted(set(prioritized) - set(finding_ids))
            if duplicates:
                errors.append('Eisenhower priorities duplicate findings: {}'.format(', '.join(duplicates)))
            if missing:
                errors.append('Eisenhower priorities omit findings: {}'.format(', '.join(missing)))
            if extra:
                errors.append('Eisenhower priorities contain unknown findings: {}'.format(', '.join(extra)))
            remediation = report.get('remediation_plan') or []
            remediation_ids = {
                item.get('finding_id') for item in remediation if isinstance(item, dict)
            }
            finding_map = {
                item.get('finding_id'): item for item in findings if isinstance(item, dict)
            }
            priority_by_finding = {
                finding_id: key for key in EISENHOWER_KEYS for finding_id in priorities[key]
            }
            for finding_id, finding in finding_map.items():
                applicability = finding.get('partition_applicability')
                if applicability in ('Unavailable in target partition', 'Requires verification') and priority_by_finding.get(finding_id) != 'defer':
                    errors.append('Finding {} must be deferred until target-partition applicability is resolved'.format(finding_id))
                if applicability != 'Partition-neutral' and (
                    not isinstance(finding.get('partition_evidence'), str)
                    or not finding.get('partition_evidence', '').strip()
                ):
                    errors.append('Finding {} requires partition_evidence'.format(finding_id))
            for item in remediation:
                if not isinstance(item, dict):
                    continue
                finding = finding_map.get(item.get('finding_id'))
                if finding and item.get('partition_applicability') != finding.get('partition_applicability'):
                    errors.append('Remediation {} contradicts finding partition applicability'.format(item.get('finding_id')))
            unknown_remediation = sorted(remediation_ids - set(finding_ids))
            planned = set(priorities['do_first']) | set(priorities['plan'])
            missing_remediation = sorted(planned - remediation_ids)
            if unknown_remediation:
                errors.append('Remediation plan contains unknown findings: {}'.format(', '.join(unknown_remediation)))
            if missing_remediation:
                errors.append('Do First/Plan findings lack remediation rows: {}'.format(', '.join(missing_remediation)))

    # Packet integrity already rejected a bound remediation report that changed.
    remediation_record = (packet_value.get('inputs') or {}).get('remediation_report') or {}
    if isinstance(remediation_record, dict) and remediation_record.get('path') \
            and Path(remediation_record['path']).is_file():
        try:
            known_ids = _remediation_entry_ids(Path(remediation_record['path']))
        except (OSError, UnicodeError, ValueError):
            errors.append('Bound remediation report has no readable entries')
        else:
            unknown_ids = sorted(_cited_remediation_ids(review_value) - known_ids)
            if unknown_ids:
                errors.append('Review cites remediation entries missing from the bound remediation report: {}'.format(
                    ', '.join(unknown_ids)))

    if errors:
        raise ReviewValidationError(errors)
    return True


def _remediation_entry_ids(path: Path) -> set:
    payload = json.loads(path.read_text(encoding='utf-8'))
    entries = payload.get('entries') if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        raise ValueError('remediation report has no entries list')
    return {str(item['id']) for item in entries if isinstance(item, dict) and item.get('id')}


def _cited_remediation_ids(value: Any) -> set:
    """Every R-ID mentioned in any string of the review."""
    found = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.update(REMEDIATION_ID_PATTERN.findall(item))
        elif isinstance(item, Mapping):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return found


def _remediation_source(packet_value: Mapping[str, Any]) -> Optional[Path]:
    """The remediation report bound to the packet, or for packets prepared
    before binding existed, the one beside the bound summary report."""
    inputs = packet_value.get('inputs') or {}
    record = inputs.get('remediation_report')
    if isinstance(record, dict) and record.get('path'):
        return Path(record['path'])
    summary_path = (inputs.get('summary_report') or {}).get('path')
    if summary_path:
        sibling = Path(summary_path).parent / REMEDIATION_REPORT_JSON
        if sibling.is_file():
            return sibling
    return None


def _link_remediation_ids(markdown: str, known: set, target: str) -> str:
    """Turn cited R-IDs into links to their entries in the remediation report.

    Code fences (the architecture diagram) and inline code stay untouched, and
    IDs the report does not contain stay plain text.
    """
    from utils.RemediationReport import markdown_link_target

    def replace(match):
        entry_id = match.group(0)
        if entry_id not in known:
            return entry_id
        return '[{}]({})'.format(entry_id, markdown_link_target('{}#{}'.format(target, entry_id.lower())))

    lines = []
    fenced = False
    for line in markdown.split('\n'):
        if line.lstrip().startswith('```'):
            fenced = not fenced
            lines.append(line)
            continue
        if fenced:
            lines.append(line)
            continue
        parts = re.split(r'(`[^`]*`)', line)
        for index in range(0, len(parts), 2):
            parts[index] = REMEDIATION_ID_PATTERN.sub(replace, parts[index])
        lines.append(''.join(parts))
    return '\n'.join(lines)


def _md(value: Any) -> str:
    return str(value if value is not None else '').replace('|', '\\|').replace('\n', ' ')


REPORT_LANGUAGES = ('en', 'zh-CN')

WA_LABELS = {
    'en': {
        'title': '# Well-Architected Review: {}',
        'classification': '> **Classification: CONFIDENTIAL** — This report contains sensitive infrastructure details and unremediated security findings. Restrict distribution to authorized personnel.',
        'other_language': '',
        'remediation_link': '> This review sets the fix order. How to fix each issue type, and which resources it affects, is in the remediation report [{0}]({1}); every R-ID below links to its entry.',
        'coverage': '## Coverage Audit',
        'questions_evaluated': 'Questions evaluated', 'bps_evaluated': 'Best practices evaluated',
        'mode': 'Mode', 'areas': 'Areas', 'corpus_source': 'Corpus source',
        'corpus_retrieved': 'Corpus retrieved at', 'retrieval_method': 'Retrieval method',
        'corpus_sha': 'Corpus SHA-256', 'status_distribution': 'Status distribution',
        'executive': '## Executive Summary', 'date': 'Date', 'workload': 'Workload',
        'criticality': 'Business Criticality', 'lens': 'Lens Applied', 'general': 'General',
        'packages': 'Packages Analyzed', 'packages_value': 'scan evidence plus {} frozen repository files',
        'questions_assessed': 'Questions Assessed', 'findings': 'Findings',
        'findings_value': '{} Critical, {} High, {} Medium, {} Low',
        'maturity': 'Overall Maturity',
        'architecture': '## Architecture Overview',
        'scorecard': '## Pillar Scorecard',
        'scorecard_columns': '| Area | Score (1-5) | Questions Assessed | Key Strength | Key Gap |',
        'per_question': '## Per-Question Assessment',
        'question_columns_compact': '| ID | Area | Question | Status | Risk | Rationale |',
        'undetermined_questions': '**Cannot Determine ({} questions)**: {}',
        'gap_bps': '## Best Practices with Gaps',
        'gap_bp_columns': '| BP ID | Area | Best Practice | Status | Risk | Findings |',
        'no_gap_bps': 'No best practice has a confirmed gap.',
        'gap_bp_note': 'The complete ledger of all {} best practices is in Appendix A.',
        'appendix_ledger': '## Appendix A: Full BP Ledger',
        'more_evidence': '; {} more in wa-review.json',

        'question_columns': '| ID | Area | Question | Status | Risk | Evidence |',
        'status': 'Status', 'risk': 'Risk', 'not_rated': 'Not rated', 'evidence': 'Evidence',
        'rationale': 'Rationale',
        'ledger': '## Full BP Ledger',
        'risk_line': '- **Risk**: {risk} (impact {impact} × likelihood {likelihood}) · **Status**: {status} · **Questions / BPs**: {refs}',
        'ledger_columns': '| BP ID | Area | Best Practice | Status | Risk | Evidence | Recommendation |',
        'lens_findings': '## Lens Findings',
        'lens_note': 'Lens: **{}**. Detailed lens assessments are included in the question table and BP ledger.',
        'custom_lens': 'Custom lens',
        'finding_sections': (
            ('Critical and High Risk Findings', ('Critical', 'High')),
            ('Medium Risk Findings', ('Medium',)),
            ('Low Risk Findings', ('Low',)),
        ),
        'no_findings': 'No findings in this category.',
        'questions_bps': 'Questions / BPs', 'none': 'None',
        'impact_likelihood_risk': 'Impact / Likelihood / Risk',
        'partition_applicability': 'Partition applicability', 'partition_evidence': 'Partition evidence',
        'partition_neutral_note': 'Not required for partition-neutral guidance',
        'description': 'Description', 'recommendation': 'Recommendation', 'effort': 'Effort',
        'remediation_steps': 'Remediation steps', 'verification': 'Verification', 'rollback': 'Rollback',
        'references': 'References',
        'tradeoffs': '## Cross-Pillar Trade-offs', 'no_tradeoffs': 'No cross-pillar trade-offs were identified.',
        'eisenhower': '## Prioritize Improvements — Eisenhower Matrix',
        'eisenhower_columns': '| Quadrant | Findings |',
        'quadrants': {'do_first': 'Do First', 'plan': 'Plan', 'delegate': 'Delegate', 'defer': 'Defer'},
        'solution': '### Solution Characteristics',
        'solution_items': (
            'Assign an accountable owner and a time-bound, measurable goal.',
            'Prefer the simplest reversible change that meets the requirement.',
            'Codify reusable controls in versioned IaC or policy where practical.',
            'Require approval, testing, observability, and rollback before remediation.',
        ),
        'plan': '## Prioritized Remediation Plan',
        'phases': {
            'quick_win': 'Quick Wins (< 1 week)', 'foundation': 'Foundation (1-4 weeks)',
            'strategic': 'Strategic (1-3 months)', 'delegate': 'Delegate', 'deferred': 'Deferred',
        },
        'plan_columns': '| Finding | Action | SMART Goal | Owner | Effort | Partition |',
        'plan_empty': '| None | No actions assigned to this phase. | N/A | N/A | N/A | N/A |',
        'next_steps': '## Next Steps', 'no_next_steps': 'No additional next steps are currently required.',
        'list_separator': ', ',
    },
    'zh-CN': {
        'title': '# Well-Architected 评审：{}',
        'classification': '> **密级：机密** — 本报告包含敏感的基础设施信息和尚未整改的安全问题，仅限授权人员查阅。',
        'other_language': '> 英文版：`{}`。WA 问题和最佳实践标题，以及评审时撰写的说明文字，保留原文。',
        'remediation_link': '> 本评审决定修复顺序。每类问题怎么修、涉及哪些资源，见整改报告 [{0}]({1})；文中的 R 编号可直接点击跳到对应条目。',
        'coverage': '## 覆盖范围审计',
        'questions_evaluated': '已评估问题', 'bps_evaluated': '已评估最佳实践',
        'mode': '模式', 'areas': '领域数', 'corpus_source': '评审语料来源',
        'corpus_retrieved': '语料获取时间', 'retrieval_method': '获取方式',
        'corpus_sha': '语料 SHA-256', 'status_distribution': '状态分布',
        'executive': '## 执行摘要', 'date': '日期', 'workload': '工作负载',
        'criticality': '业务重要性', 'lens': '使用的 Lens', 'general': '通用',
        'packages': '分析范围', 'packages_value': '扫描证据，以及 {} 个冻结的代码仓库文件',
        'questions_assessed': '已评估问题', 'findings': '发现',
        'findings_value': '严重 {}，高 {}，中 {}，低 {}',
        'maturity': '整体成熟度',
        'architecture': '## 架构概览',
        'scorecard': '## 支柱评分',
        'scorecard_columns': '| 领域 | 评分（1-5） | 已评估问题 | 主要优势 | 主要差距 |',
        'per_question': '## 逐题评估',
        'question_columns_compact': '| ID | 领域 | 问题 | 状态 | 风险 | 判断依据 |',
        'undetermined_questions': '**无法判断（{} 题）**：{}',
        'gap_bps': '## 存在差距的最佳实践',
        'gap_bp_columns': '| BP ID | 领域 | 最佳实践 | 状态 | 风险 | 发现 |',
        'no_gap_bps': '没有扫描确认差距的最佳实践。',
        'gap_bp_note': '全部 {} 个最佳实践的完整清单见附录 A。',
        'appendix_ledger': '## 附录 A：最佳实践完整清单',
        'more_evidence': '；另有 {} 项见 wa-review.json',

        'question_columns': '| ID | 领域 | 问题 | 状态 | 风险 | 证据 |',
        'status': '状态', 'risk': '风险', 'not_rated': '未评级', 'evidence': '证据',
        'rationale': '判断依据',
        'ledger': '## 最佳实践完整清单',
        'risk_line': '- **风险**: {risk}（影响 {impact} × 可能性 {likelihood}） · **状态**: {status} · **问题 / 最佳实践**: {refs}',
        'ledger_columns': '| BP ID | 领域 | 最佳实践 | 状态 | 风险 | 证据 | 建议 |',
        'lens_findings': '## Lens 发现',
        'lens_note': 'Lens：**{}**。详细的 Lens 评估见逐题评估表和最佳实践清单。',
        'custom_lens': '自定义 Lens',
        'finding_sections': (
            ('严重和高风险发现', ('Critical', 'High')),
            ('中风险发现', ('Medium',)),
            ('低风险发现', ('Low',)),
        ),
        'no_findings': '此类别没有发现。',
        'questions_bps': '问题 / 最佳实践', 'none': '无',
        'impact_likelihood_risk': '影响 / 可能性 / 风险',
        'partition_applicability': 'Partition 适用性', 'partition_evidence': 'Partition 依据',
        'partition_neutral_note': '与 partition 无关的建议，无需提供',
        'description': '问题描述', 'recommendation': '整改建议', 'effort': '工作量',
        'remediation_steps': '整改步骤', 'verification': '验证方法', 'rollback': '回滚方案',
        'references': '参考文档',
        'tradeoffs': '## 跨支柱权衡', 'no_tradeoffs': '未发现跨支柱权衡。',
        'eisenhower': '## 改进优先级（艾森豪威尔矩阵）',
        'eisenhower_columns': '| 象限 | 发现 |',
        'quadrants': {'do_first': '立即处理', 'plan': '计划处理', 'delegate': '委派处理', 'defer': '暂缓'},
        'solution': '### 整改方案要求',
        'solution_items': (
            '指定负责人，并设定有时限、可衡量的目标。',
            '优先采用满足要求、最简单且可回退的改动。',
            '尽量用版本化的 IaC 或策略固化可复用的控制措施。',
            '整改前需要审批、测试、可观测性和回滚方案。',
        ),
        'plan': '## 整改计划（按优先级）',
        'phases': {
            'quick_win': '快速见效（1 周内）', 'foundation': '基础建设（1-4 周）',
            'strategic': '战略改进（1-3 个月）', 'delegate': '委派', 'deferred': '暂缓',
        },
        'plan_columns': '| 发现 | 行动 | SMART 目标 | 负责人 | 工作量 | Partition |',
        'plan_empty': '| 无 | 本阶段没有安排行动。 | 不适用 | 不适用 | 不适用 | 不适用 |',
        'next_steps': '## 后续步骤', 'no_next_steps': '目前不需要其他后续步骤。',
        'list_separator': '、',
    },
}

# Fixed vocabulary shown in the Chinese report. The JSON keeps English values.
WA_ENUMS_ZH = {
    'Implemented': '已实现', 'Partially Implemented': '部分实现', 'Not Implemented': '未实现',
    'Not Applicable': '不适用', 'Cannot Determine': '无法判断',
    'Critical': '严重', 'High': '高', 'Medium': '中', 'Low': '低',
    'Severe': '严重', 'Moderate': '中等', 'Minor': '轻微',
    'Verified in target partition': '已在目标 partition 验证', 'Partition-neutral': '与 partition 无关',
    'Unavailable in target partition': '目标 partition 不提供', 'Requires verification': '需要验证',
    'Verified live': '实时验证', 'Observed in code/IaC': '代码/IaC 中观察到', 'User stated': '用户陈述',
    'Not observed within declared scope': '在声明范围内未观察到', 'Cannot determine': '无法判断',
}


def _wa_output_path(output_path: PathLike, language: str) -> Path:
    """English keeps the requested path; Chinese adds .zh-CN before the suffix."""
    destination = Path(output_path).expanduser().resolve()
    if language == 'en':
        return destination
    suffix = destination.suffix or '.md'
    return destination.with_name('{}.{}{}'.format(destination.stem, language, suffix))


EVIDENCE_DISPLAY_LIMIT = 3


def _evidence_text(items: Sequence[Mapping[str, Any]], enum=None, limit: Optional[int] = None,
                   more: str = '; {} more in wa-review.json') -> str:
    """Render evidence; with limit, show the first entries and count the rest."""
    enum = enum or (lambda value: value)
    shown = list(items) if limit is None else list(items)[:limit]
    text = '; '.join('{} [{}]'.format(_md(item.get('detail')), enum(item.get('provenance'))) for item in shown)
    hidden = len(items) - len(shown)
    return text + (more.format(hidden) if hidden > 0 else '')


def _finding_groups(findings: Sequence[Mapping[str, Any]]) -> Dict[str, List[Mapping[str, Any]]]:
    return {risk: [item for item in findings if item.get('risk') == risk] for risk in RISK_LEVELS}


def _finding_refs(finding: Mapping[str, Any]) -> Tuple[List[str], List[str]]:
    questions = finding.get('question_ids') or ([finding['question_id']] if finding.get('question_id') else [])
    bps = finding.get('bp_ids') or ([finding['bp_id']] if finding.get('bp_id') else [])
    return list(questions), list(bps)


def _render_finding(lines: List[str], finding: Mapping[str, Any], t: Mapping[str, Any], enum) -> None:
    remediation = finding.get('remediation') or {}
    questions, bps = _finding_refs(finding)
    partition = enum(finding['partition_applicability'])
    if finding.get('partition_evidence'):
        partition = '{} — {}'.format(partition, _md(finding['partition_evidence']))
    lines.extend([
        '### {} — {}'.format(_md(finding['finding_id']), _md(finding['title'])),
        '',
        t['risk_line'].format(
            risk=enum(finding['risk']), impact=enum(finding['impact']), likelihood=enum(finding['likelihood']),
            status=enum(finding['status']),
            refs=' '.join(filter(None, [', '.join(questions) or t['none'], ', '.join(bps)])),
        ),
        '- **{}**: {}'.format(t['partition_applicability'], partition),
        '- **{}**: {}'.format(t['evidence'], _evidence_text(
            finding['evidence'], enum, EVIDENCE_DISPLAY_LIMIT, t['more_evidence'])),
        '- **{}**: {}'.format(t['description'], _md(finding['description'])),
        '- **{}**: {}'.format(t['recommendation'], _md(finding['recommendation'])),
        '- **{}**: {}'.format(t['effort'], _md(finding['effort'])),
        '',
        '**{}**'.format(t['remediation_steps']),
        '',
    ])
    lines.extend('{}. {}'.format(index, _md(step)) for index, step in enumerate(remediation.get('steps') or [], 1))
    lines.extend([
        '',
        '- **{}**: {}'.format(t['verification'], _md(remediation.get('verification', ''))),
        '- **{}**: {}'.format(t['rollback'], _md(remediation.get('rollback', ''))),
    ])
    references = remediation.get('references') or []
    if references:
        lines.append('- **{}**: {}'.format(t['references'], ' '.join('<{}>'.format(item) for item in references)))
    lines.append('')


def _architecture_block(architecture: Mapping[str, Any]) -> List[str]:
    """Mermaid renders in GitHub and common Markdown previews without a Java jar."""
    if isinstance(architecture.get('mermaid'), str) and architecture['mermaid'].strip():
        return ['```mermaid', architecture['mermaid'].strip(), '```']
    return ['```plantuml', str(architecture.get('plantuml') or '').strip(), '```']


def _render_review_markdown(review_value: Mapping[str, Any], packet_value: Mapping[str, Any],
                            language: str, english_name: str, remediation_link: Optional[str] = None) -> str:
    t = WA_LABELS[language]
    zh = language == 'zh-CN'

    def enum(value: Any) -> Any:
        return WA_ENUMS_ZH.get(value, value) if zh and isinstance(value, str) else value

    corpus = packet_value['corpus']
    report = review_value['report']
    areas = {item['area_id']: item for item in corpus['areas']}
    questions = {item['question_id']: item for item in corpus['questions']}
    bps = {item['bp_id']: item for item in corpus['best_practices']}
    question_rows = {item['question_id']: item for item in review_value['questions']}
    bp_rows = {item['bp_id']: item for item in review_value['best_practices']}
    findings = review_value['findings']
    groups = _finding_groups(findings)
    corpus_source = (corpus.get('provenance') or {}).get('source') or {}
    if isinstance(corpus_source, dict):
        corpus_retrieved_at = corpus_source.get('retrieved_at') or 'unknown'
        corpus_source = corpus_source.get('url') or corpus_source
    else:
        corpus_retrieved_at = 'unknown'
    coverage_records = list(bp_rows.values()) if packet_value['mode'] != 'quick' else list(question_rows.values())
    status_counts = Counter(item.get('status') for item in coverage_records)
    digest_input = (
        packet_value['inputs'].get('lens_manifest')
        if packet_value['mode'] == 'lens'
        else packet_value['inputs'].get('catalog')
    ) or {}
    repository_files = ((packet_value.get('scope') or {}).get('repository') or {}).get('files', [])

    lines = [t['title'].format(_md(review_value['workload']['name'])), '', t['classification'], '']
    if t['other_language']:
        lines.extend([t['other_language'].format(english_name), ''])
    if remediation_link:
        from utils.RemediationReport import markdown_link_target
        lines.extend([t['remediation_link'].format(
            _md(remediation_link.replace(os.sep, '/')), markdown_link_target(remediation_link)), ''])
    lines.extend([
        t['coverage'],
        '',
        '- {}: {} / {}'.format(t['questions_evaluated'], len(question_rows), len(questions)),
        '- {}: {} / {}'.format(t['bps_evaluated'], len(bp_rows), len(bps)),
        '- {}: `{}`'.format(t['mode'], packet_value['mode']),
        '- {}: {}'.format(t['areas'], len(areas)),
        '- {}: {}'.format(t['corpus_source'], _md(corpus_source)),
        '- {}: `{}`'.format(t['corpus_retrieved'], _md(corpus_retrieved_at)),
        '- {}: `{}`'.format(t['retrieval_method'], _md((corpus.get('provenance') or {}).get('retrieval_method'))),
        '- {}: `{}`'.format(t['corpus_sha'], digest_input.get('sha256')),
        '- {}: {}'.format(t['status_distribution'], ', '.join(
            '{} {}'.format(status_counts.get(status, 0), enum(status)) for status in STATUSES
        )),
        '',
        t['executive'],
        '',
        '- **{}**: {}'.format(t['date'], review_value['review_date']),
        '- **{}**: {}'.format(t['workload'], _md(review_value['workload']['name'])),
        '- **{}**: {}'.format(t['criticality'], _md(review_value['workload']['business_criticality'])),
        '- **{}**: {}'.format(t['lens'], _md(review_value['workload'].get('lens') or t['general'])),
        '- **{}**: {}'.format(t['packages'], t['packages_value'].format(len(repository_files))),
        '- **{}**: {}/{}'.format(t['questions_assessed'], len(question_rows), len(questions)),
        '- **{}**: {}'.format(t['findings'], t['findings_value'].format(
            len(groups['Critical']), len(groups['High']), len(groups['Medium']), len(groups['Low'])
        )),
        '- **{}**: {}/5'.format(t['maturity'], report['executive_summary']['overall_maturity']),
        '',
        _md(report['executive_summary']['summary']),
        '',
        t['architecture'],
        '',
    ] + _architecture_block(report['architecture']) + [
        '',
        _md(report['architecture']['summary']),
        '',
        t['scorecard'],
        '',
        t['scorecard_columns'],
        '|---|---:|---:|---|---|',
    ])
    for item in review_value['scorecard']:
        lines.append('| {} | {} | {} | {} | {} |'.format(
            _md(item['area_name']), item['score'], item['questions_assessed'],
            _md(item['key_strength']), _md(item['key_gap']),
        ))
    # Questions: one table of rated questions; undetermined ones collapse to one line.
    lines.extend(['', t['per_question'], ''])
    rated = [q for q in sorted(questions) if question_rows[q]['status'] != 'Cannot Determine']
    undetermined = [q for q in sorted(questions) if question_rows[q]['status'] == 'Cannot Determine']
    if rated:
        lines.extend([t['question_columns_compact'], '|---|---|---|---|---|---|'])
        for question_id in rated:
            question = questions[question_id]
            assessment = question_rows[question_id]
            lines.append('| `{}` | {} | {} | {} | {} | {} |'.format(
                question_id, _md(areas[question['area_id']]['area_name']),
                _md(question['question_title']), enum(assessment['status']),
                enum(assessment.get('risk') or ''), _md(assessment['rationale']),
            ))
        lines.append('')
    if undetermined:
        lines.extend([t['undetermined_questions'].format(
            len(undetermined), ', '.join('`{}`'.format(q) for q in undetermined)), ''])

    findings_by_bp = {}
    for finding in findings:
        for bp_id in _finding_refs(finding)[1]:
            findings_by_bp.setdefault(bp_id, []).append(finding['finding_id'])
    if packet_value['mode'] != 'quick':
        gap_ids = [b for b in sorted(bps) if bp_rows[b]['status'] in ('Partially Implemented', 'Not Implemented')]
        lines.extend(['', t['gap_bps'], ''])
        if gap_ids:
            lines.extend([t['gap_bp_columns'], '|---|---|---|---|---|---|'])
            for bp_id in gap_ids:
                bp = bps[bp_id]
                assessment = bp_rows[bp_id]
                lines.append('| `{}` | {} | {} | {} | {} | {} |'.format(
                    bp_id, _md(areas[bp['area_id']]['area_name']), _md(bp['bp_title']),
                    enum(assessment['status']), enum(assessment.get('risk') or ''),
                    ', '.join('`{}`'.format(item) for item in findings_by_bp.get(bp_id, [])),
                ))
        else:
            lines.append(t['no_gap_bps'])
        lines.extend(['', t['gap_bp_note'].format(len(bps)), ''])
    if packet_value['mode'] == 'lens':
        lines.extend([
            t['lens_findings'],
            '',
            t['lens_note'].format(_md(review_value['workload'].get('lens') or t['custom_lens'])),
            '',
        ])

    for heading, risks in t['finding_sections']:
        lines.extend(['## ' + heading, ''])
        selected = [item for risk in risks for item in groups[risk]]
        if not selected:
            lines.extend([t['no_findings'], ''])
        else:
            for finding in selected:
                _render_finding(lines, finding, t, enum)

    lines.extend([t['tradeoffs'], ''])
    if report['tradeoffs']:
        lines.extend('- {}'.format(_md(item)) for item in report['tradeoffs'])
    else:
        lines.append(t['no_tradeoffs'])
    lines.extend(['', t['eisenhower'], '', t['eisenhower_columns'], '|---|---|'])
    for key in EISENHOWER_KEYS:
        values = report['eisenhower_priorities'][key]
        lines.append('| {} | {} |'.format(
            t['quadrants'][key], ', '.join('`{}`'.format(_md(item)) for item in values) or t['none']
        ))
    lines.extend(['', t['solution'], ''])
    lines.extend('- {}'.format(item) for item in t['solution_items'])
    lines.extend(['', t['plan'], ''])
    for phase in REMEDIATION_PHASES:
        lines.extend(['### {}'.format(t['phases'][phase]), '', t['plan_columns'], '|---|---|---|---|---|---|'])
        phase_items = [
            item for item in report['remediation_plan']
            if isinstance(item, dict) and item.get('phase') == phase
        ]
        for item in phase_items:
            lines.append('| {} | {} | {} | {} | {} | {} |'.format(
                _md(item.get('finding_id', '')), _md(item.get('action', '')),
                _md(item.get('smart_goal', '')), _md(item.get('owner', '')),
                _md(item.get('effort', '')), _md(enum(item.get('partition_applicability', ''))),
            ))
        if not phase_items:
            lines.append(t['plan_empty'])
        lines.append('')
    lines.extend([t['next_steps'], ''])
    if report['next_steps']:
        lines.extend('{}. {}'.format(index, _md(item)) for index, item in enumerate(report['next_steps'], 1))
    else:
        lines.append(t['no_next_steps'])
    lines.append('')

    # Full, pillar, and lens reviews keep every target BP, as an appendix.
    if packet_value['mode'] != 'quick':
        lines.extend([t['appendix_ledger'], '', t['ledger_columns'], '|---|---|---|---|---|---|---|'])
        for bp_id in sorted(bps):
            bp = bps[bp_id]
            assessment = bp_rows[bp_id]
            lines.append('| `{}` | {} | {} | {} | {} | {} | {} |'.format(
                bp_id, _md(areas[bp['area_id']]['area_name']), _md(bp['bp_title']),
                enum(assessment['status']), enum(assessment.get('risk') or ''),
                _evidence_text(assessment['evidence'], enum, EVIDENCE_DISPLAY_LIMIT, t['more_evidence']),
                _md(assessment.get('recommendation', '')),
            ))
        lines.append('')
    return '\n'.join(lines)


def render_review(review: JsonValue, packet: JsonValue, output_path: PathLike = 'wa-review.md',
                  languages: Sequence[str] = REPORT_LANGUAGES) -> str:
    """Validate a review and write its confidential Markdown report(s).

    English is written to ``output_path``; Chinese to ``<stem>.zh-CN.md`` next
    to it. Returns the first written path (English by default).

    When the packet has a remediation report, cited R-IDs link to its entries,
    and the remediation report Markdown in each rendered language is rebuilt
    from its JSON with a note that points back to this review.
    """
    review_value, _, _ = _read_json(review, 'review')
    packet_value, _, _ = _read_json(packet, 'review packet')
    validate_review(review_value, packet_value)
    unknown = [language for language in languages if language not in REPORT_LANGUAGES]
    if unknown or not languages:
        raise ValueError('unsupported report languages: {}'.format(', '.join(unknown) or 'none'))
    remediation_json = _remediation_source(packet_value)
    remediation = None
    if remediation_json is not None and remediation_json.is_file():
        remediation, _, _ = _read_json(remediation_json, REMEDIATION_REPORT_JSON)
        if not isinstance(remediation.get('entries'), list):
            remediation = None
    english_name = _wa_output_path(output_path, 'en').name
    written = []
    for language in languages:
        destination = _wa_output_path(output_path, language)
        link = None
        if remediation is not None:
            from utils.RemediationReport import MARKDOWN_FILES
            link = os.path.relpath(remediation_json.parent / MARKDOWN_FILES[language], destination.parent)
        markdown = _render_review_markdown(review_value, packet_value, language, english_name, link)
        if link:
            known = {str(item['id']) for item in remediation['entries'] if isinstance(item, dict) and item.get('id')}
            markdown = _link_remediation_ids(markdown, known, link)
        _write_text(destination, markdown)
        written.append(str(destination))
    if remediation is not None:
        from utils.RemediationReport import MARKDOWN_FILES, render_markdown
        for language in languages:
            target = remediation_json.parent / MARKDOWN_FILES[language]
            review_path = _wa_output_path(output_path, language)
            _write_text(target, render_markdown(
                remediation, language, wa_review_link=os.path.relpath(review_path, target.parent)))
    return written[0]


def remediation_markdown_paths(packet: JsonValue, languages: Sequence[str] = REPORT_LANGUAGES) -> List[Path]:
    """The remediation report Markdown files that render_review links and rebuilds."""
    packet_value, _, _ = _read_json(packet, 'review packet')
    source = _remediation_source(packet_value)
    if source is None or not source.is_file():
        return []
    from utils.RemediationReport import MARKDOWN_FILES
    return [source.parent / MARKDOWN_FILES[language] for language in languages]


def _load_cli_catalog(args: argparse.Namespace) -> Tuple[Optional[PathLike], Optional[Mapping[str, Any]]]:
    module_root = Path(__file__).resolve().parent.parent
    return module_root / 'frameworks' / 'WA' / 'catalog.json', None


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='Prepare, validate, and render Well-Architected reviews')
    subparsers = parser.add_subparsers(dest='command', required=True)

    prepare = subparsers.add_parser('prepare', help='Freeze scan evidence and create review templates')
    prepare.add_argument('--summary-report', '--summary', required=True)
    prepare.add_argument('--api-full', '--api', required=True)
    prepare.add_argument('--offline', action='store_true', help='Use the bundled WA catalog instead of refreshing live')
    prepare.add_argument('--output-dir', required=True)
    prepare.add_argument('--mode', choices=MODES, default='full')
    prepare.add_argument('--pillar', dest='pillars', action='append')
    prepare.add_argument('--lens-manifest')
    prepare.add_argument('--repository')
    prepare.add_argument('--account-id')
    prepare.add_argument('--region', dest='regions', action='append')
    prepare.add_argument('--workload-name', default='AWS workload')
    prepare.add_argument('--workload-description', default='')
    prepare.add_argument('--scope-notes', default='')
    prepare.add_argument('--business-criticality', default='standard')
    prepare.add_argument('--interview-answers')
    prepare.add_argument(
        '--remediation-report',
        help='remediation-report.json whose R-IDs the review cites; defaults to the one beside --summary-report',
    )

    validate = subparsers.add_parser('validate', help='Validate a completed review')
    validate.add_argument('--review', required=True)
    validate.add_argument('--packet', required=True)

    render = subparsers.add_parser('render', help='Validate and render a completed review')
    render.add_argument('--review', required=True)
    render.add_argument('--packet', required=True)
    render.add_argument('--output', required=True, help='English report path; Chinese goes beside it as <name>.zh-CN.md')
    render.add_argument('--language', choices=('both',) + REPORT_LANGUAGES, default='both')
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == 'prepare':
        if args.mode == 'lens':
            catalog_path, catalog = None, None
        else:
            catalog_path, catalog = _load_cli_catalog(args)
        prepare_review(
            args.summary_report,
            args.api_full,
            catalog_path=catalog_path,
            catalog=catalog,
            output_dir=args.output_dir,
            mode=args.mode,
            pillars=args.pillars,
            lens_manifest=args.lens_manifest,
            repository=args.repository,
            account_id=args.account_id,
            regions=args.regions,
            workload_name=args.workload_name,
            business_criticality=args.business_criticality,
            workload_description=args.workload_description,
            scope_notes=args.scope_notes,
            interview_answers=args.interview_answers,
            offline=args.offline,
            remediation_report=args.remediation_report,
        )
        print('Review packet and templates written to {}'.format(Path(args.output_dir).resolve()))
    elif args.command == 'validate':
        validate_review(args.review, args.packet)
        print('Review is valid')
    else:
        languages = REPORT_LANGUAGES if args.language == 'both' else (args.language,)
        render_review(args.review, args.packet, args.output, languages=languages)
        for language in languages:
            print('Review rendered to {}'.format(_wa_output_path(args.output, language)))
        for path in remediation_markdown_paths(args.packet, languages):
            print('Remediation report linked to the review: {}'.format(path))
    return 0


if __name__ == '__main__':
    main()
