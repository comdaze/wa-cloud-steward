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
                'plantuml': '@startuml\n\' Replace with the workload architecture\n@enduml',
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
) -> Dict[str, Any]:
    """Freeze scan inputs and the selected review corpus into a review packet."""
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
            with urllib.request.urlopen(request, timeout=30) as response:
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
        if _require_keys(architecture, ('summary', 'plantuml'), 'report.architecture', errors):
            if not isinstance(architecture['summary'], str) or not architecture['summary'].strip():
                errors.append('report.architecture.summary must not be empty')
            plantuml = architecture['plantuml']
            if not isinstance(plantuml, str) or '@startuml' not in plantuml or '@enduml' not in plantuml:
                errors.append('report.architecture.plantuml must contain @startuml and @enduml')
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

    if errors:
        raise ReviewValidationError(errors)
    return True


def _md(value: Any) -> str:
    return str(value if value is not None else '').replace('|', '\\|').replace('\n', ' ')


def _evidence_text(items: Sequence[Mapping[str, Any]]) -> str:
    return '; '.join('{} [{}]'.format(_md(item.get('detail')), item.get('provenance')) for item in items)


def _finding_groups(findings: Sequence[Mapping[str, Any]]) -> Dict[str, List[Mapping[str, Any]]]:
    return {risk: [item for item in findings if item.get('risk') == risk] for risk in RISK_LEVELS}


def _render_finding(lines: List[str], finding: Mapping[str, Any]) -> None:
    lines.extend([
        '### {} — {}'.format(_md(finding['finding_id']), _md(finding['title'])),
        '',
        '- **Status**: {}'.format(finding['status']),
        '- **Questions / BPs**: {} {}'.format(
            ', '.join(finding.get('question_ids') or ([finding['question_id']] if finding.get('question_id') else [])) or 'None',
            ', '.join(finding.get('bp_ids') or ([finding['bp_id']] if finding.get('bp_id') else [])) or '',
        ).strip(),
        '- **Impact / Likelihood / Risk**: {} / {} / {}'.format(
            finding['impact'], finding['likelihood'], finding['risk']
        ),
        '- **Partition applicability**: {}'.format(finding['partition_applicability']),
        '- **Partition evidence**: {}'.format(_md(finding.get('partition_evidence') or 'Not required for partition-neutral guidance')),
        '- **Evidence**: {}'.format(_evidence_text(finding['evidence'])),
        '- **Description**: {}'.format(_md(finding['description'])),
        '- **Recommendation**: {}'.format(_md(finding['recommendation'])),
        '- **Effort**: {}'.format(_md(finding['effort'])),
        '',
    ])


def render_review(review: JsonValue, packet: JsonValue, output_path: PathLike = 'wa-review.md') -> str:
    """Validate a review and write its confidential Markdown report."""
    review_value, _, _ = _read_json(review, 'review')
    packet_value, _, _ = _read_json(packet, 'review packet')
    validate_review(review_value, packet_value)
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

    lines = [
        '# Well-Architected Review: {}'.format(_md(review_value['workload']['name'])),
        '',
        '> **Classification: CONFIDENTIAL** — This report contains sensitive infrastructure details and unremediated security findings. Restrict distribution to authorized personnel.',
        '',
        '## Coverage Audit',
        '',
        '- Questions evaluated: {} / {}'.format(len(question_rows), len(questions)),
        '- Best practices evaluated: {} / {}'.format(len(bp_rows), len(bps)),
        '- Mode: `{}`'.format(packet_value['mode']),
        '- Areas: {}'.format(len(areas)),
        '- Corpus source: {}'.format(_md(corpus_source)),
        '- Corpus retrieved at: `{}`'.format(_md(corpus_retrieved_at)),
        '- Retrieval method: `{}`'.format(_md((corpus.get('provenance') or {}).get('retrieval_method'))),
        '- Corpus SHA-256: `{}`'.format(digest_input.get('sha256')),
        '- Status distribution: {}'.format(', '.join(
            '{} {}'.format(status_counts.get(status, 0), status) for status in STATUSES
        )),
        '',
        '## Executive Summary',
        '',
        '- **Date**: {}'.format(review_value['review_date']),
        '- **Workload**: {}'.format(_md(review_value['workload']['name'])),
        '- **Business Criticality**: {}'.format(_md(review_value['workload']['business_criticality'])),
        '- **Lens Applied**: {}'.format(_md(review_value['workload'].get('lens') or 'General')),
        '- **Packages Analyzed**: scan evidence plus {} frozen repository files'.format(len(repository_files)),
        '- **Questions Assessed**: {}/{}'.format(len(question_rows), len(questions)),
        '- **Findings**: {} Critical, {} High, {} Medium, {} Low'.format(
            len(groups['Critical']), len(groups['High']), len(groups['Medium']), len(groups['Low'])
        ),
        '- **Overall Maturity**: {}/5'.format(report['executive_summary']['overall_maturity']),
        '',
        _md(report['executive_summary']['summary']),
        '',
        '## Architecture Overview',
        '',
        '```plantuml',
        report['architecture']['plantuml'].strip(),
        '```',
        '',
        _md(report['architecture']['summary']),
        '',
        '## Pillar Scorecard',
        '',
        '| Area | Score (1-5) | Questions Assessed | Key Strength | Key Gap |',
        '|---|---:|---:|---|---|',
    ]
    for item in review_value['scorecard']:
        lines.append('| {} | {} | {} | {} | {} |'.format(
            _md(item['area_name']), item['score'], item['questions_assessed'],
            _md(item['key_strength']), _md(item['key_gap']),
        ))
    lines.extend([
        '',
        '## Per-Question Assessment',
        '',
        '| ID | Area | Question | Status | Risk | Evidence |',
        '|---|---|---|---|---|---|',
    ])
    for question_id in sorted(questions):
        question = questions[question_id]
        assessment = question_rows[question_id]
        lines.append('| `{}` | {} | {} | {} | {} | {} |'.format(
            question_id, _md(areas[question['area_id']]['area_name']),
            _md(question['question_title']), assessment['status'],
            assessment.get('risk') or '', _evidence_text(assessment['evidence']),
        ))
    lines.append('')
    for question_id in sorted(questions):
        question = questions[question_id]
        assessment = question_rows[question_id]
        lines.extend([
            '### {} — {}'.format(question_id, _md(question['question_title'])),
            '',
            '- **Status**: {}'.format(assessment['status']),
            '- **Risk**: {}'.format(assessment.get('risk') or 'Not rated'),
            '- **Evidence**: {}'.format(_evidence_text(assessment['evidence'])),
            '- **Rationale**: {}'.format(_md(assessment['rationale'])),
            '',
        ])
    if packet_value['mode'] != 'quick':
        lines.extend([
            '## Full BP Ledger',
            '',
            '| BP ID | Area | Best Practice | Status | Risk | Evidence | Recommendation |',
            '|---|---|---|---|---|---|---|',
        ])
        for bp_id in sorted(bps):
            bp = bps[bp_id]
            assessment = bp_rows[bp_id]
            lines.append('| `{}` | {} | {} | {} | {} | {} | {} |'.format(
                bp_id, _md(areas[bp['area_id']]['area_name']), _md(bp['bp_title']),
                assessment['status'], assessment.get('risk') or '',
                _evidence_text(assessment['evidence']), _md(assessment.get('recommendation', '')),
            ))
        lines.append('')

    if packet_value['mode'] == 'lens':
        lines.extend([
            '## Lens Findings',
            '',
            'Lens: **{}**. Detailed lens assessments are included in the question table and BP ledger.'.format(
                _md(review_value['workload'].get('lens') or 'Custom lens')
            ),
            '',
        ])

    for heading, risks in (
        ('Critical and High Risk Findings', ('Critical', 'High')),
        ('Medium Risk Findings', ('Medium',)),
        ('Low Risk Findings', ('Low',)),
    ):
        lines.extend(['## ' + heading, ''])
        selected = [item for risk in risks for item in groups[risk]]
        if not selected:
            lines.extend(['No findings in this category.', ''])
        else:
            for finding in selected:
                _render_finding(lines, finding)

    lines.extend(['## Cross-Pillar Trade-offs', ''])
    if report['tradeoffs']:
        lines.extend('- {}'.format(_md(item)) for item in report['tradeoffs'])
    else:
        lines.append('No cross-pillar trade-offs were identified.')
    lines.extend([
        '',
        '## Prioritize Improvements — Eisenhower Matrix',
        '',
        '| Quadrant | Findings |',
        '|---|---|',
    ])
    labels = {
        'do_first': 'Do First', 'plan': 'Plan', 'delegate': 'Delegate', 'defer': 'Defer',
    }
    for key in EISENHOWER_KEYS:
        values = report['eisenhower_priorities'][key]
        lines.append('| {} | {} |'.format(labels[key], ', '.join('`{}`'.format(_md(item)) for item in values) or 'None'))
    lines.extend([
        '',
        '### Solution Characteristics',
        '',
        '- Assign an accountable owner and a time-bound, measurable goal.',
        '- Prefer the simplest reversible change that meets the requirement.',
        '- Codify reusable controls in versioned IaC or policy where practical.',
        '- Require approval, testing, observability, and rollback before remediation.',
        '',
        '## Prioritized Remediation Plan',
        '',
    ])
    phase_labels = {
        'quick_win': 'Quick Wins (< 1 week)',
        'foundation': 'Foundation (1-4 weeks)',
        'strategic': 'Strategic (1-3 months)',
        'delegate': 'Delegate',
        'deferred': 'Deferred',
    }
    for phase in REMEDIATION_PHASES:
        lines.extend([
            '### {}'.format(phase_labels[phase]),
            '',
            '| Finding | Action | SMART Goal | Owner | Effort | Partition |',
            '|---|---|---|---|---|---|',
        ])
        phase_items = [
            item for item in report['remediation_plan']
            if isinstance(item, dict) and item.get('phase') == phase
        ]
        for item in phase_items:
            lines.append('| {} | {} | {} | {} | {} | {} |'.format(
                _md(item.get('finding_id', '')), _md(item.get('action', '')),
                _md(item.get('smart_goal', '')), _md(item.get('owner', '')),
                _md(item.get('effort', '')), _md(item.get('partition_applicability', '')),
            ))
        if not phase_items:
            lines.append('| None | No actions assigned to this phase. | N/A | N/A | N/A | N/A |')
        lines.append('')
    lines.extend(['## Next Steps', ''])
    if report['next_steps']:
        lines.extend('{}. {}'.format(index, _md(item)) for index, item in enumerate(report['next_steps'], 1))
    else:
        lines.append('No additional next steps are currently required.')
    lines.append('')

    destination = Path(output_path).expanduser().resolve()
    _write_text(destination, '\n'.join(lines))
    return str(destination)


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

    validate = subparsers.add_parser('validate', help='Validate a completed review')
    validate.add_argument('--review', required=True)
    validate.add_argument('--packet', required=True)

    render = subparsers.add_parser('render', help='Validate and render a completed review')
    render.add_argument('--review', required=True)
    render.add_argument('--packet', required=True)
    render.add_argument('--output', required=True)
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
        )
        print('Review packet and templates written to {}'.format(Path(args.output_dir).resolve()))
    elif args.command == 'validate':
        validate_review(args.review, args.packet)
        print('Review is valid')
    else:
        destination = render_review(args.review, args.packet, args.output)
        print('Review rendered to {}'.format(destination))
    return 0


if __name__ == '__main__':
    main()
