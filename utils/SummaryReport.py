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

    coverage_gaps = _coverage_gaps(metadata.get('coverage_gaps') or [])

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
        'coverage_gaps': coverage_gaps,
        'limitations': ([
            'This scan output has no __metadata block, so suppressions and coverage gaps are unknown; '
            'a check without a finding is not necessarily a pass.'
        ] if '__metadata' not in api_data else []) + ([
            '{} check group(s) could not run in the scanned partition/Regions; they are listed under coverage gaps and are neither passes nor failures.'.format(len(coverage_gaps))
        ] if coverage_gaps else []) + [
            'Service Screener findings are guidance and can include workload-dependent false positives.',
            'A failed check count is not a count of unique vulnerabilities or unique resources.',
            'Operational, organizational, business, RTO/RPO, and process evidence requires interviews or external records.',
            'Do not execute generated remediation commands without owner approval, testing, and a rollback plan.',
        ],
    }


def _coverage_gaps(raw_gaps):
    """Group recorded gaps by service, feature, and reason across Regions."""
    grouped = {}
    for gap in raw_gaps:
        if not isinstance(gap, dict):
            continue
        key = (str(gap.get('service') or ''), str(gap.get('feature') or ''), str(gap.get('reason') or ''))
        regions = grouped.setdefault(key, set())
        if gap.get('region'):
            regions.add(str(gap['region']))
    return [
        {'service': service, 'feature': feature, 'reason': reason, 'regions': sorted(regions)}
        for (service, feature, reason), regions in sorted(grouped.items())
    ]


LANGUAGES = ('en', 'zh-CN')
MARKDOWN_FILES = {'en': 'summary-report.md', 'zh-CN': 'summary-report.zh-CN.md'}

SEVERITY_NAMES_ZH = {'H': '高', 'M': '中', 'L': '低', 'I': '提示', '?': '未知'}
CATEGORY_NAMES_ZH = {
    'S': '安全性', 'R': '可靠性', 'O': '卓越运营', 'P': '性能效率',
    'C': '成本优化', 'T': '可持续性', '?': '未分类',
}
INTERVIEW_DOMAINS_ZH = {'Architecture': '架构', 'Process': '流程', 'Business': '业务'}

STRINGS = {
    'en': {
        'title': '# Service Screener Summary Report',
        'confidential': '> Confidential: contains AWS account posture information. Keep access restricted.',
        'other_language': '',
        'remediation_pointer': '> Remediation for every failed check, with affected resources in an appendix: `remediation-report.md`.',
        'generated': 'Generated', 'account': 'Account', 'regions': 'Regions', 'services': 'Services',
        'resources': 'Resources inspected', 'rules': 'Rules executed', 'exceptions': 'Scan exceptions',
        'suppressed': 'Suppressed results', 'unknown': 'unknown',
        'profile_heading': '## Finding profile',
        'profile_note': 'Finding counts represent failed check types, not unique vulnerabilities. A resource can appear in several checks.',
        'severity': 'Severity', 'category': 'Category', 'failed_checks': 'Failed checks',
        'top_heading': '## Largest high-severity scanner signals',
        'top_note': 'These rows are sorted by scanner severity and affected-resource references. They are not a business-risk ranking; validate exposure and workload context before remediation.',
        'top_columns': '| Severity | Service | Check | Affected references | Summary |',
        'hotspots_heading': '## Service hotspots',
        'hotspots_columns': '| Service | Resources | Rules | High | Medium | Low | Informational |',
        'wa_heading': '## Well-Architected evidence status',
        'wa_pass': 'Automated evidence passed', 'wa_fail': 'Automated evidence failed',
        'wa_none': 'No automated evidence', 'wa_manual': 'Manual assessments required',
        'wa_validate': 'Automated evidence requiring human validation',
        'wa_arch': 'Architecture interview entries', 'wa_process': 'Process interview entries',
        'wa_business': 'Business interview entries',
        'wa_note': 'Automated evidence is partial. A PASS result does not by itself prove that the entire WA best practice is implemented.',
        'ledger_heading': '## WA items requiring architecture, process, or business interviews',
        'ledger_note': 'Every current WA item is listed. `Manual` means no scanner evidence is mapped; `Validate` means scanner evidence exists but still needs owner confirmation.',
        'ledger_columns': '| BP | Area | Question | Evidence | Interviews | Best practice |',
        'manual': 'Manual', 'validate': 'Validate ({})',
        'gaps_heading': '## Coverage gaps',
        'gaps_note': 'These checks did not run, usually because the service or feature does not exist in the scanned partition or Region (for example Amazon Bedrock, Amazon Cognito user pools, or Amazon Macie in AWS China). They are not passes.',
        'gaps_columns': '| Service | Check | Regions | Reason |',
        'limitations_heading': '## Limitations',
    },
    'zh-CN': {
        'title': '# Service Screener 扫描摘要报告',
        'confidential': '> 机密：本报告包含 AWS 账号安全与配置状况，请限制访问范围。',
        'other_language': '> 英文版：`summary-report.md`。检查项标题、WA 最佳实践标题和覆盖缺口原因保留英文原文。',
        'remediation_pointer': '> 每项未通过检查的整改建议见 `remediation-report.zh-CN.md`，受影响资源清单在其附录中。',
        'generated': '生成时间', 'account': '账号', 'regions': '区域', 'services': '服务数',
        'resources': '已检查资源', 'rules': '已执行规则', 'exceptions': '扫描异常',
        'suppressed': '已抑制结果', 'unknown': '未知',
        'profile_heading': '## 发现概况',
        'profile_note': '数量表示未通过的检查类型，不是去重后的漏洞数。同一个资源可能出现在多项检查中。',
        'severity': '严重度', 'category': '类别', 'failed_checks': '未通过检查数',
        'top_heading': '## 影响面最大的高严重度检查',
        'top_note': '按扫描器严重度和受影响资源引用数排序，不代表业务风险排序。整改前请结合暴露面和工作负载背景确认。',
        'top_columns': '| 严重度 | 服务 | 检查项 | 受影响引用数 | 说明 |',
        'hotspots_heading': '## 各服务发现分布',
        'hotspots_columns': '| 服务 | 资源数 | 规则数 | 高 | 中 | 低 | 提示 |',
        'wa_heading': '## Well-Architected 证据状态',
        'wa_pass': '自动化证据通过', 'wa_fail': '自动化证据未通过',
        'wa_none': '无自动化证据', 'wa_manual': '需要人工评估',
        'wa_validate': '有自动化证据但需人工确认',
        'wa_arch': '需要架构访谈的条目', 'wa_process': '需要流程访谈的条目',
        'wa_business': '需要业务访谈的条目',
        'wa_note': '自动化证据只覆盖一部分。单项 PASS 不能证明整条 WA 最佳实践已经落实。',
        'ledger_heading': '## 需要架构、流程或业务访谈的 WA 条目',
        'ledger_note': '列出当前全部 WA 条目。“人工评估”表示没有映射到扫描证据；“待确认”表示已有扫描证据，但仍需负责人确认。',
        'ledger_columns': '| BP | 领域 | 问题 | 证据 | 访谈 | 最佳实践 |',
        'manual': '人工评估', 'validate': '待确认（{}）',
        'gaps_heading': '## 覆盖缺口',
        'gaps_note': '以下检查没有执行，通常是因为所扫描的 partition 或区域没有该服务或功能（例如 AWS 中国区没有 Amazon Bedrock、Amazon Cognito 用户池和 Amazon Macie）。这些检查既不算通过，也不算失败。',
        'gaps_columns': '| 服务 | 检查 | 区域 | 原因 |',
        'limitations_heading': '## 局限性',
    },
}

LIMITATIONS_ZH = {
    'Service Screener findings are guidance and can include workload-dependent false positives.':
        'Service Screener 的发现仅供参考，可能因工作负载不同而存在误报。',
    'A failed check count is not a count of unique vulnerabilities or unique resources.':
        '未通过检查的数量不等于去重后的漏洞数或资源数。',
    'Operational, organizational, business, RTO/RPO, and process evidence requires interviews or external records.':
        '运营、组织、业务、RTO/RPO 和流程方面的证据需要通过访谈或外部记录获取。',
    'Do not execute generated remediation commands without owner approval, testing, and a rollback plan.':
        '未经负责人批准、测试并准备回滚方案前，不要执行生成的整改命令。',
}
_GAP_LIMITATION = re.compile(r'^(\d+) check group\(s\) could not run')


def _limitation_text(limitation, language):
    if language != 'zh-CN':
        return limitation
    match = _GAP_LIMITATION.match(limitation)
    if match:
        return '{} 组检查无法在所扫描的 partition 或区域执行，已列在“覆盖缺口”中，既不算通过也不算失败。'.format(match.group(1))
    return LIMITATIONS_ZH.get(limitation, limitation)


def render_markdown(summary, language='en'):
    if language not in STRINGS:
        raise ValueError('unsupported language: {}'.format(language))
    t = STRINGS[language]
    zh = language == 'zh-CN'
    severity_names = SEVERITY_NAMES_ZH if zh else SEVERITY_NAMES
    category_names = CATEGORY_NAMES_ZH if zh else CATEGORY_NAMES
    scan = summary['scan']
    profile = summary['finding_profile']
    wa = summary['well_architected']
    lines = [t['title'], '', t['confidential'], '']
    if t['other_language']:
        lines.extend([t['other_language'], ''])
    lines.extend([t['remediation_pointer'], ''])
    lines.extend([
        '- {}: `{}`'.format(t['generated'], summary['generated_at']),
        '- {}: `{}`'.format(t['account'], scan.get('account_id') or t['unknown']),
        '- {}: {}'.format(t['regions'], ', '.join('`{}`'.format(region) for region in scan.get('regions', [])) or t['unknown']),
        '- {}: {}'.format(t['services'], scan['services']),
        '- {}: {:,}'.format(t['resources'], scan['resources']),
        '- {}: {:,}'.format(t['rules'], scan['rules']),
        '- {}: {:,}'.format(t['exceptions'], scan['exceptions']),
        '- {}: {:,}'.format(t['suppressed'], scan['suppressed']),
        '',
        t['profile_heading'],
        '',
        t['profile_note'],
        '',
        '| {} | {} |'.format(t['severity'], t['failed_checks']),
        '|---|---:|',
    ])
    for code in ('H', 'M', 'L', 'I', '?'):
        count = profile['by_severity'][code]
        if count:
            lines.append('| {} | {} |'.format(severity_names[code], count))

    lines.extend(['', '| {} | {} |'.format(t['category'], t['failed_checks']), '|---|---:|'])
    for code in ('S', 'R', 'O', 'P', 'C', 'T', '?'):
        count = profile['by_category'][code]
        if count:
            lines.append('| {} | {} |'.format(category_names[code], count))

    lines.extend(['', t['top_heading'], '', t['top_note'], '', t['top_columns'], '|---|---|---|---:|---|'])
    for finding in summary['top_findings']:
        lines.append('| {} | `{}` | `{}` | {} | {} |'.format(
            severity_names.get(finding['severity'], severity_names['?']),
            _markdown(finding['service']),
            _markdown(finding['check_id']),
            finding['affected_resource_references'],
            _markdown(finding['title']),
        ))

    lines.extend(['', t['hotspots_heading'], '', t['hotspots_columns'], '|---|---:|---:|---:|---:|---:|---:|'])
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
        t['wa_heading'],
        '',
        '- {}: {}'.format(t['wa_pass'], evidence['PASS']),
        '- {}: {}'.format(t['wa_fail'], evidence['FAIL']),
        '- {}: {}'.format(t['wa_none'], evidence['NO_AUTOMATED_EVIDENCE']),
        '- {}: {}'.format(t['wa_manual'], requirements['MANUAL_ASSESSMENT']),
        '- {}: {}'.format(t['wa_validate'], requirements['VALIDATE_AUTOMATED_EVIDENCE']),
        '- {}: {}'.format(t['wa_arch'], domains['Architecture']),
        '- {}: {}'.format(t['wa_process'], domains['Process']),
        '- {}: {}'.format(t['wa_business'], domains['Business']),
        '',
        t['wa_note'],
        '',
        t['ledger_heading'],
        '',
        t['ledger_note'],
        '',
        t['ledger_columns'],
        '|---|---|---|---|---|---|',
    ])
    for item in wa['human_review_ledger']:
        evidence_label = (
            t['manual']
            if item['review_requirement'] == 'MANUAL_ASSESSMENT'
            else t['validate'].format(item['automated_evidence'])
        )
        interview_domains = [
            INTERVIEW_DOMAINS_ZH.get(domain, domain) if zh else domain
            for domain in item['interview_domains']
        ]
        lines.append('| [{}]({}) | {} | `{}` | {} | {} | {} |'.format(
            _markdown(item['bp_id']), item['url'], _markdown(item['area']),
            _markdown(item['question_id']), evidence_label,
            '、'.join(interview_domains) if zh else ', '.join(interview_domains), _markdown(item['title']),
        ))

    gaps = summary.get('coverage_gaps') or []
    if gaps:
        lines.extend(['', t['gaps_heading'], '', t['gaps_note'], '', t['gaps_columns'], '|---|---|---|---|'])
        for gap in gaps:
            lines.append('| `{}` | {} | {} | {} |'.format(
                _markdown(gap['service']), _markdown(gap['feature']),
                ', '.join('`{}`'.format(region) for region in gap['regions']) or '-',
                _markdown(gap['reason']),
            ))

    lines.extend(['', t['limitations_heading'], ''])
    for limitation in summary['limitations']:
        lines.append('- {}'.format(_markdown(_limitation_text(limitation, language))))
    lines.append('')
    return '\n'.join(lines)


def write_summary_reports(api_data, catalog, output_dir, generated_at=None, top_limit=25):
    """Write summary-report.json plus English and Chinese Markdown summaries.

    Returns (english_markdown_path, json_path) for backward compatibility; the
    Chinese file sits beside them as summary-report.zh-CN.md.
    """
    summary = build_summary(api_data, catalog, generated_at=generated_at, top_limit=top_limit)
    os.makedirs(output_dir, mode=0o700, exist_ok=True)
    os.chmod(output_dir, 0o700)
    json_path = os.path.join(output_dir, 'summary-report.json')
    with open(json_path, 'w', encoding='utf-8') as output:
        json.dump(summary, output, ensure_ascii=False, indent=2)
        output.write('\n')
    os.chmod(json_path, 0o600)
    markdown_paths = {}
    for language in LANGUAGES:
        path = os.path.join(output_dir, MARKDOWN_FILES[language])
        with open(path, 'w', encoding='utf-8') as output:
            output.write(render_markdown(summary, language))
        os.chmod(path, 0o600)
        markdown_paths[language] = path
    return markdown_paths['en'], json_path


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
    print(os.path.join(os.path.dirname(markdown_path), MARKDOWN_FILES['zh-CN']))
    print(json_path)


if __name__ == '__main__':
    main()
