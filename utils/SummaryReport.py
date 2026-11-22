"""Generate deterministic, harness-readable scan summaries.

The summary intentionally avoids resource names. It reports counts and check IDs,
while the existing api-full.json remains the detailed evidence source.
"""

import argparse
import html
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone


SCHEMA_VERSION = 'service-screener.summary.v1'
SEVERITY_ORDER = {'H': 0, 'M': 1, 'L': 2, 'I': 3, '?': 4}
SEVERITY_NAMES = {
    'H': 'High',
    'M': 'Medium',
    'L': 'Low',
    'I': 'Informational',
    '?': 'Unknown',
}
CATEGORY_NAMES = {
    'S': 'Security',
    'R': 'Reliability',
    'O': 'Operational Excellence',
    'P': 'Performance Efficiency',
    'C': 'Cost Optimization',
    'T': 'Sustainability',
    '?': 'Unclassified',
}

# These domains identify who must supply evidence that resource inspection cannot
# prove. Keep this map exhaustive: a new WA question must fail validation until
# its interview owners are deliberately assigned.
QUESTION_INTERVIEW_DOMAINS = {
    'FND01': ['Architecture', 'Process', 'Business'],
    'FND02': ['Architecture', 'Process'],
    'FND03': ['Architecture', 'Process'],
    'FND04': ['Architecture', 'Process'],
    'FND05': ['Process', 'Business'],
    'FND06': ['Process', 'Business'],
    'FND07': ['Architecture', 'Business'],
    'OPS01': ['Process', 'Business'],
    'OPS02': ['Process', 'Business'],
    'OPS03': ['Process'],
    'OPS04': ['Architecture', 'Process'],
    'OPS05': ['Process', 'Business'],
    'OPS06': ['Process'],
    'OPS07': ['Process'],
    'SEC01': ['Architecture', 'Process', 'Business'],
    'SEC02': ['Architecture', 'Process'],
    'SEC03': ['Architecture', 'Process'],
    'SEC04': ['Architecture', 'Process'],
    'SEC05': ['Architecture'],
    'SEC06': ['Architecture', 'Process'],
    'SEC07': ['Process', 'Business'],
    'SEC08': ['Architecture', 'Business'],
    'SEC09': ['Architecture', 'Business'],
    'SEC10': ['Process', 'Business'],
    'SEC11': ['Architecture', 'Process'],
    'REL01': ['Architecture', 'Process'],
    'REL02': ['Architecture', 'Business'],
    'REL03': ['Architecture'],
    'REL04': ['Architecture'],
    'REL05': ['Architecture'],
    'REL06': ['Architecture', 'Process'],
    'REL07': ['Architecture', 'Business'],
    'REL08': ['Architecture', 'Process'],
    'REL09': ['Architecture', 'Process', 'Business'],
    'REL10': ['Architecture', 'Business'],
    'REL11': ['Architecture', 'Business'],
    'REL12': ['Process', 'Business'],
    'REL13': ['Architecture', 'Process', 'Business'],
    'PERF01': ['Architecture', 'Business'],
    'PERF02': ['Architecture'],
    'PERF03': ['Architecture', 'Business'],
    'PERF04': ['Architecture'],
    'PERF05': ['Architecture', 'Process', 'Business'],
    'COST01': ['Process', 'Business'],
    'COST02': ['Process', 'Business'],
    'COST03': ['Architecture', 'Process'],
    'COST04': ['Architecture', 'Business'],
    'COST05': ['Architecture', 'Business'],
    'COST06': ['Architecture', 'Business'],
    'COST07': ['Process', 'Business'],
    'COST08': ['Architecture', 'Business'],
    'COST09': ['Process', 'Business'],
    'COST10': ['Architecture', 'Process'],
    'SUS01': ['Process', 'Business'],
    'SUS02': ['Architecture', 'Business'],
    'SUS03': ['Architecture', 'Process', 'Business'],
    'SUS04': ['Architecture', 'Business'],
}


def _utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def _clean_text(value):
    value = html.unescape(str(value or ''))
    value = re.sub(r'<[^>]+>', '', value)
    return ' '.join(value.split())


def _markdown(value):
    return _clean_text(value).replace('|', '\\|')


def _affected_counts(card):
    counts = {}
    for region, resources in (card.get('__affectedResources') or {}).items():
        counts[str(region)] = len(resources) if isinstance(resources, list) else 1
    return counts


def _service_sections(api_data):
    sections = {}
    for name, value in api_data.items():
        if not isinstance(value, dict) or 'stats' not in value:
            continue
        if name.startswith('framework_') or name.startswith('customPage_') or name == '__metadata':
            continue
        sections[name] = value
    return sections


def _collect_findings(services):
    findings = []
    for service, section in services.items():
        for check_id, card in (section.get('summary') or {}).items():
            if not isinstance(card, dict):
                continue
            region_counts = _affected_counts(card)
            findings.append({
                'service': service,
                'check_id': check_id,
                'title': _clean_text(card.get('shortDesc') or card.get('^description') or check_id),
                'severity': card.get('criticality', '?'),
                'category': card.get('__categoryMain', '?'),
                'secondary_category': card.get('__categorySub'),
                'affected_resource_references': sum(region_counts.values()),
                'affected_by_region': region_counts,
                'remediation_available': bool(card.get('remediation')),
                'remediation_risk': card.get('remediation_risk'),
                'documentation': card.get('remediation_doc'),
            })
    findings.sort(key=lambda item: (
        SEVERITY_ORDER.get(item['severity'], 4),
        -item['affected_resource_references'],
        item['service'],
        item['check_id'],
    ))
    return findings


def _wa_evidence(api_data):
    wa = api_data.get('framework_WA') or {}
    statuses = {}
    for row in wa.get('details') or []:
        if not isinstance(row, list) or len(row) < 3:
            continue
        result = row[2]
        statuses[row[1]] = 'PASS' if result == 1 else 'FAIL' if result == -1 else 'NO_AUTOMATED_EVIDENCE'
    return statuses


def _wa_review_ledger(catalog, evidence_statuses):
    areas = {area['area_id']: area for area in catalog.get('areas', [])}
    questions = {question['question_id']: question for question in catalog.get('questions', [])}
    catalog_question_ids = set(questions)
    missing_assignments = sorted(catalog_question_ids - set(QUESTION_INTERVIEW_DOMAINS))
    stale_assignments = sorted(set(QUESTION_INTERVIEW_DOMAINS) - catalog_question_ids)
    if missing_assignments or stale_assignments:
        problems = []
        if missing_assignments:
            problems.append('missing interview owners for {}'.format(', '.join(missing_assignments)))
        if stale_assignments:
            problems.append('stale interview owners for {}'.format(', '.join(stale_assignments)))
        raise ValueError('WA interview-domain map is out of date: ' + '; '.join(problems))

    ledger = []
    for bp in catalog.get('best_practices', []):
        question_id = bp['question_id']
        status = evidence_statuses.get(bp['bp_id'], 'NO_AUTOMATED_EVIDENCE')
        area = areas[bp['area_id']]
        ledger.append({
            'bp_id': bp['bp_id'],
            'title': bp['bp_title'],
            'url': bp['bp_url'],
            'question_id': question_id,
            'question_title': questions[question_id]['question_title'],
            'area': area['area_name'],
            'area_type': area['area_type'],
            'automated_evidence': status,
            'review_requirement': (
                'VALIDATE_AUTOMATED_EVIDENCE'
                if status in ('PASS', 'FAIL')
                else 'MANUAL_ASSESSMENT'
            ),
            'interview_domains': QUESTION_INTERVIEW_DOMAINS[question_id],
        })
    return ledger


def build_summary(api_data, catalog, generated_at=None, top_limit=25):
    services = _service_sections(api_data)
    findings = _collect_findings(services)
    metadata = api_data.get('__metadata') or {}
    severity_counts = Counter(item['severity'] for item in findings)
    category_counts = Counter(item['category'] for item in findings)

    service_rows = []
    for service, section in services.items():
        service_findings = [item for item in findings if item['service'] == service]
        service_severity = Counter(item['severity'] for item in service_findings)
        stats = section.get('stats') or {}
        service_rows.append({
            'service': service,
            'resources': stats.get('resources', 0),
            'rules': stats.get('rules', 0),
            'exceptions': stats.get('exceptions', 0),
            'suppressed': stats.get('suppressed', 0),
            'finding_checks': len(service_findings),
            'findings_by_severity': {
                name: service_severity.get(name, 0) for name in ('H', 'M', 'L', 'I')
            },
        })
    service_rows.sort(key=lambda item: (
        -item['findings_by_severity']['H'],
        -item['findings_by_severity']['M'],
        -item['resources'],
        item['service'],
    ))

    evidence_statuses = _wa_evidence(api_data)
    wa_ledger = _wa_review_ledger(catalog, evidence_statuses)
    evidence_counts = Counter(item['automated_evidence'] for item in wa_ledger)
    requirement_counts = Counter(item['review_requirement'] for item in wa_ledger)
    interview_counts = Counter(
        domain for item in wa_ledger for domain in item['interview_domains']
    )

    scan_totals = {
        field: sum((section.get('stats') or {}).get(field, 0) for section in services.values())
        for field in ('resources', 'rules', 'exceptions', 'suppressed')
    }
    return {
        'schema_version': SCHEMA_VERSION,
        'generated_at': generated_at or _utc_now(),
        'confidentiality': 'Contains AWS account posture information. Keep access restricted.',
        'scan': {
            'account_id': metadata.get('accountId'),
            'regions': metadata.get('regions', []),
            'services': len(services),
            **scan_totals,
        },
        'finding_profile': {
            'finding_checks': len(findings),
            'by_severity': {
                code: severity_counts.get(code, 0) for code in ('H', 'M', 'L', 'I', '?')
            },
            'by_category': {
                code: category_counts.get(code, 0) for code in ('S', 'R', 'O', 'P', 'C', 'T', '?')
            },
            'affected_resource_references': sum(item['affected_resource_references'] for item in findings),
            'counting_note': 'Counts are failed check types and check-resource references; resources can appear more than once.',
        },
        'top_findings': findings[:top_limit],
        'services': service_rows,
        'well_architected': {
            'catalog_schema_version': catalog.get('schema_version'),
            'catalog_source': catalog.get('source'),
            'catalog_counts': catalog.get('counts'),
            'automated_evidence_counts': {
                name: evidence_counts.get(name, 0)
                for name in ('PASS', 'FAIL', 'NO_AUTOMATED_EVIDENCE')
            },
            'review_requirement_counts': {
                name: requirement_counts.get(name, 0)
                for name in ('MANUAL_ASSESSMENT', 'VALIDATE_AUTOMATED_EVIDENCE')
            },
            'interview_domain_counts': {
                name: interview_counts.get(name, 0)
                for name in ('Architecture', 'Process', 'Business')
            },
            'interpretation': (
                'Automated evidence is partial. PASS does not by itself prove full implementation of a best practice; '
                'every item remains in the human review ledger.'
            ),
            'human_review_ledger': wa_ledger,
        },
        'limitations': [
            'Service Screener findings are guidance and can include workload-dependent false positives.',
            'A failed check count is not a count of unique vulnerabilities or unique resources.',
            'Operational, organizational, business, RTO/RPO, and process evidence requires interviews or external records.',
            'Do not execute generated remediation commands without owner approval, testing, and a rollback plan.',
        ],
    }


def render_markdown(summary):
    scan = summary['scan']
    profile = summary['finding_profile']
    wa = summary['well_architected']
    lines = [
        '# Service Screener Summary Report',
        '',
        '> Confidential: contains AWS account posture information. Keep access restricted.',
        '',
        '- Generated: `{}`'.format(summary['generated_at']),
        '- Account: `{}`'.format(scan.get('account_id') or 'unknown'),
        '- Regions: {}'.format(', '.join('`{}`'.format(region) for region in scan.get('regions', [])) or 'unknown'),
        '- Services: {}'.format(scan['services']),
        '- Resources inspected: {:,}'.format(scan['resources']),
        '- Rules executed: {:,}'.format(scan['rules']),
        '- Scan exceptions: {:,}'.format(scan['exceptions']),
        '- Suppressed results: {:,}'.format(scan['suppressed']),
        '',
        '## Finding profile',
        '',
        'Finding counts represent failed check types, not unique vulnerabilities. A resource can appear in several checks.',
        '',
        '| Severity | Failed checks |',
        '|---|---:|',
    ]
    for code in ('H', 'M', 'L', 'I', '?'):
        count = profile['by_severity'][code]
        if count:
            lines.append('| {} | {} |'.format(SEVERITY_NAMES[code], count))

    lines.extend(['', '| Category | Failed checks |', '|---|---:|'])
    for code in ('S', 'R', 'O', 'P', 'C', 'T', '?'):
        count = profile['by_category'][code]
        if count:
            lines.append('| {} | {} |'.format(CATEGORY_NAMES[code], count))

    lines.extend([
        '',
        '## Largest high-severity scanner signals',
        '',
        'These rows are sorted by scanner severity and affected-resource references. They are not a business-risk ranking; validate exposure and workload context before remediation.',
        '',
        '| Severity | Service | Check | Affected references | Summary |',
        '|---|---|---|---:|---|',
    ])
    for finding in summary['top_findings']:
        lines.append('| {} | `{}` | `{}` | {} | {} |'.format(
            SEVERITY_NAMES.get(finding['severity'], 'Unknown'),
            _markdown(finding['service']),
            _markdown(finding['check_id']),
            finding['affected_resource_references'],
            _markdown(finding['title']),
        ))

    lines.extend([
        '',
        '## Service hotspots',
        '',
        '| Service | Resources | Rules | High | Medium | Low | Informational |',
        '|---|---:|---:|---:|---:|---:|---:|',
    ])
    for service in summary['services']:
        severity = service['findings_by_severity']
        lines.append('| `{}` | {} | {} | {} | {} | {} | {} |'.format(
            _markdown(service['service']), service['resources'], service['rules'],
            severity['H'], severity['M'], severity['L'], severity['I'],
        ))

    evidence = wa['automated_evidence_counts']
    requirements = wa['review_requirement_counts']
    domains = wa['interview_domain_counts']
    lines.extend([
        '',
        '## Well-Architected evidence status',
        '',
        '- Automated evidence passed: {}'.format(evidence['PASS']),
        '- Automated evidence failed: {}'.format(evidence['FAIL']),
        '- No automated evidence: {}'.format(evidence['NO_AUTOMATED_EVIDENCE']),
        '- Manual assessments required: {}'.format(requirements['MANUAL_ASSESSMENT']),
        '- Automated evidence requiring human validation: {}'.format(requirements['VALIDATE_AUTOMATED_EVIDENCE']),
        '- Architecture interview entries: {}'.format(domains['Architecture']),
        '- Process interview entries: {}'.format(domains['Process']),
        '- Business interview entries: {}'.format(domains['Business']),
        '',
        'Automated evidence is partial. A PASS result does not by itself prove that the entire WA best practice is implemented.',
        '',
        '## WA items requiring architecture, process, or business interviews',
        '',
        'Every current WA item is listed. `Manual` means no scanner evidence is mapped; `Validate` means scanner evidence exists but still needs owner confirmation.',
        '',
        '| BP | Area | Question | Evidence | Interviews | Best practice |',
        '|---|---|---|---|---|---|',
    ])
    for item in wa['human_review_ledger']:
        evidence_label = (
            'Manual'
            if item['review_requirement'] == 'MANUAL_ASSESSMENT'
            else 'Validate ({})'.format(item['automated_evidence'])
        )
        lines.append('| [{}]({}) | {} | `{}` | {} | {} | {} |'.format(
            _markdown(item['bp_id']), item['url'], _markdown(item['area']),
            _markdown(item['question_id']), evidence_label,
            ', '.join(item['interview_domains']), _markdown(item['title']),
        ))

    lines.extend(['', '## Limitations', ''])
    for limitation in summary['limitations']:
        lines.append('- {}'.format(_markdown(limitation)))
    lines.append('')
    return '\n'.join(lines)


def write_summary_reports(api_data, catalog, output_dir, generated_at=None, top_limit=25):
    summary = build_summary(api_data, catalog, generated_at=generated_at, top_limit=top_limit)
    os.makedirs(output_dir, mode=0o700, exist_ok=True)
    os.chmod(output_dir, 0o700)
    json_path = os.path.join(output_dir, 'summary-report.json')
    markdown_path = os.path.join(output_dir, 'summary-report.md')
    with open(json_path, 'w', encoding='utf-8') as output:
        json.dump(summary, output, ensure_ascii=False, indent=2)
        output.write('\n')
    with open(markdown_path, 'w', encoding='utf-8') as output:
        output.write(render_markdown(summary))
    os.chmod(json_path, 0o600)
    os.chmod(markdown_path, 0o600)
    return markdown_path, json_path


def main():
    parser = argparse.ArgumentParser(description='Generate Service Screener summary reports from api-full.json')
    parser.add_argument('api_json', help='Path to api-full.json')
    parser.add_argument('--catalog', help='Path to WA catalog.json')
    parser.add_argument('--output-dir', help='Output directory; defaults to the API JSON directory')
    parser.add_argument('--top-limit', type=int, default=25)
    args = parser.parse_args()

    module_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    catalog_path = args.catalog or os.path.join(module_root, 'frameworks', 'WA', 'catalog.json')
    output_dir = args.output_dir or os.path.dirname(os.path.abspath(args.api_json))
    with open(args.api_json, encoding='utf-8') as source:
        api_data = json.load(source)
    with open(catalog_path, encoding='utf-8') as source:
        catalog = json.load(source)
    markdown_path, json_path = write_summary_reports(
        api_data, catalog, output_dir, top_limit=args.top_limit
    )
    print('Summary reports generated:')
    print(markdown_path)
    print(json_path)


if __name__ == '__main__':
    main()
