"""Remediation report modelled on the AWS Well-Architected Tool improvement plan.

The Well-Architected Tool, which AWS China does not offer, reports missing
best practices as high risk issues (HRIs) or medium risk issues (MRIs) per
pillar, and links each improvement item to the best practice's official
implementation guidance. This report applies the same logic to scanner
evidence:

1. Every failed scanner check (one rule on one service, the same issue on the
   same kind of resource) is one issue type with one remediation entry.
2. Each issue type maps to a WA best practice through
   frameworks/WA/check-mappings.json. The best practice's published risk level
   (High/Medium/Low, from frameworks/WA/catalog.json) classifies it as an HRI,
   an MRI, or a low risk, as in the WA Tool.
3. The improvement plan is ordered by pillar, then risk, then best practice.
   Each best practice links to its official guidance, which contains the
   implementation steps. The issue types under it give the scanner evidence:
   affected counts by Region, change impact, command template, and links.
4. The concrete resources, with observed values and per-resource commands,
   are listed only in Appendix A.

Built from api-full.json without AWS calls. Unlike summary-report, this report
contains resource identifiers and must be handled as confidential.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone

from utils.SummaryReport import (
    CATEGORY_NAMES, CATEGORY_NAMES_ZH, SEVERITY_NAMES, SEVERITY_NAMES_ZH, SEVERITY_ORDER,
    _clean_text, _coverage_gaps, _markdown, _service_sections,
)

SCHEMA_VERSION = 'service-screener.remediation-report.v2'
JSON_FILE = 'remediation-report.json'
LANGUAGES = ('en', 'zh-CN')
MARKDOWN_FILES = {'en': 'remediation-report.md', 'zh-CN': 'remediation-report.zh-CN.md'}
MODULE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG_PATH = os.path.join(MODULE_ROOT, 'frameworks', 'WA', 'catalog.json')
MAPPINGS_PATH = os.path.join(MODULE_ROOT, 'frameworks', 'WA', 'check-mappings.json')

# Pillar order of the Well-Architected Tool, then Cloud Foundations.
AREA_ORDER = ('ops', 'sec', 'rel', 'perf', 'cost', 'sus', 'fnd')
AREA_NAMES_ZH = {
    'ops': '卓越运营', 'sec': '安全性', 'rel': '可靠性', 'perf': '性能效率',
    'cost': '成本优化', 'sus': '可持续性', 'fnd': '云基础（Cloud Foundations）',
}
# Scanner category letters, used to place checks that have no WA mapping.
CATEGORY_AREAS = {'O': 'ops', 'S': 'sec', 'R': 'rel', 'P': 'perf', 'C': 'cost', 'T': 'sus'}
RISK_ORDER = {'High': 0, 'Medium': 1, 'Low': 2}
IMPACT_FIELDS = (
    ('downtime', 'downtime'),
    ('performance_impact', 'slowness'),
    ('additional_cost', 'additionalCost'),
    ('testing_required', 'needFullTest'),
)
_HREF = re.compile(r"""href=['"]([^'"]+)['"][^>]*>(.*?)</a>""", re.IGNORECASE | re.DOTALL)

STRINGS = {
    'en': {
        'title': '# Service Screener Remediation Report',
        'confidential': '> Confidential: the appendix lists resource identifiers. Restrict access.',
        'other_language': '',
        'wa_review_note': '> A Well-Architected review exists for this scan: [{0}]({1}). Take the fix order from it (Do First, then Plan). Use this report for how to fix each R-ID the review cites and which resources are affected.',
        'method': 'Organized like the AWS Well-Architected Tool improvement plan: each failed scanner check is mapped to a Well-Architected best practice, and the best practice\'s published risk level makes it a high risk issue (HRI) or medium risk issue (MRI). Follow the linked best-practice guidance for implementation steps; the issue types below it are the scanner evidence and the concrete fixes.',
        'generated': 'Generated', 'account': 'Account', 'regions': 'Regions', 'unknown': 'unknown',
        'catalog': 'Well-Architected catalog', 'catalog_value': 'retrieved {} (risk levels {})',
        'totals': 'Best practices to improve', 'totals_value': '{} HRI, {} MRI, {} low risk',
        'issue_types': 'Scanner issue types', 'references': 'Affected resource references',
        'note': 'Each issue type is the same issue on the same kind of resource. One remediation entry fixes every resource it lists. Counts are check-resource references; one resource can appear under several issue types.',
        'risk_summary': '## Risk summary by pillar',
        'risk_columns': '| Pillar | HRI | MRI | Low | Issue types | Affected |',
        'plan': '## Improvement plan',
        'risk_labels': {'High': 'HRI', 'Medium': 'MRI', 'Low': 'Low risk'},
        'question': 'Question', 'guidance': 'Implementation guidance',
        'guidance_value': '[{} (official implementation steps and resources)]({})',
        'evidence_columns': '| ID | Severity | Service / check | Affected | By Region |',
        'severity': 'Scanner severity', 'category': 'Category', 'affected': 'Affected resources',
        'affected_value': '{} ({}); resource list in appendix item {}',
        'issue': 'Issue', 'impact': 'Change impact',
        'impact_labels': {
            'downtime': 'downtime', 'performance_impact': 'performance impact',
            'additional_cost': 'additional cost', 'testing_required': 'testing required',
        },
        'flags': {'yes': 'yes', 'no': 'no', 'maybe': 'maybe', 'unknown': 'unknown'},
        'command': 'Remediation command template', 'command_risk': 'risk: {}',
        'command_note': 'Placeholders are resolved per resource in the appendix. Review, test, and approve before running.',
        'docs': 'Documentation', 'also_maps': 'Also supports',
        'no_guidance': 'The rule has no command template or documentation link; use the best-practice guidance above.',
        'unmapped': '## Scanner findings without a Well-Architected mapping',
        'unmapped_note': 'These issue types have no best-practice mapping yet, so they carry no HRI/MRI rating. They are grouped by the scanner category.',
        'appendix': '## Appendix A: Affected resources',
        'appendix_columns': '| Region | Resource | Observed value | Remediation command |',
        'unresolved': 'unresolved: {}',
        'gaps': '## Appendix B: Checks that could not run',
        'gaps_note': 'These checks did not run, so they have no remediation items. They are neither passes nor failures.',
        'gaps_columns': '| Service | Check | Regions | Reason |',
    },
    'zh-CN': {
        'title': '# Service Screener 整改报告',
        'confidential': '> 机密：附录列出了具体资源标识，请限制访问范围。',
        'other_language': '> 英文版：`remediation-report.md`。WA 问题和最佳实践标题、检查项标题、问题说明和文档链接保留英文原文。',
        'wa_review_note': '> 本次扫描已有 Well-Architected 评审：[{0}]({1})。修复顺序以评审为准（先“立即处理”，再“计划处理”）；本报告用于查评审引用的每个 R 编号怎么修、涉及哪些资源。',
        'method': '本报告参照 AWS Well-Architected Tool 改进计划的组织方式：每项未通过检查都对应到一个 WA 最佳实践，按该最佳实践官方标注的风险等级分为高风险问题（HRI）和中风险问题（MRI）。实施步骤请看链接的最佳实践官方指南；其下列出的问题类型是扫描证据和具体修复方式。',
        'generated': '生成时间', 'account': '账号', 'regions': '区域', 'unknown': '未知',
        'catalog': 'WA 最佳实践目录', 'catalog_value': '获取于 {}（风险等级获取于 {}）',
        'totals': '需要改进的最佳实践', 'totals_value': '高风险 {} 项，中风险 {} 项，低风险 {} 项',
        'issue_types': '扫描问题类型', 'references': '受影响资源引用数',
        'note': '每个问题类型是同一类资源上的同一类问题，按一份整改意见即可修复它列出的全部资源。数量按“检查-资源”引用计算，同一个资源可能出现在多个问题类型中。',
        'risk_summary': '## 各支柱风险汇总',
        'risk_columns': '| 支柱 | 高风险 | 中风险 | 低风险 | 问题类型 | 受影响数 |',
        'plan': '## 改进计划',
        'risk_labels': {'High': '高风险（HRI）', 'Medium': '中风险（MRI）', 'Low': '低风险'},
        'question': 'WA 问题', 'guidance': '实施指南',
        'guidance_value': '[{}（官方实施步骤和参考资源）]({})',
        'evidence_columns': '| 编号 | 严重度 | 服务 / 检查项 | 受影响数 | 按区域 |',
        'severity': '扫描严重度', 'category': '类别', 'affected': '受影响资源',
        'affected_value': '{} 个（{}），资源清单见附录 {}',
        'issue': '问题说明', 'impact': '变更影响',
        'impact_labels': {
            'downtime': '停机', 'performance_impact': '性能影响',
            'additional_cost': '额外费用', 'testing_required': '需要测试',
        },
        'flags': {'yes': '是', 'no': '否', 'maybe': '可能', 'unknown': '未知'},
        'command': '整改命令模板', 'command_risk': '风险：{}',
        'command_note': '附录中已按资源替换占位符。执行前请评审、测试并获得批准。',
        'docs': '参考文档', 'also_maps': '同时关联',
        'no_guidance': '该规则没有命令模板或文档链接，请按上方最佳实践指南整改。',
        'unmapped': '## 尚未对应到 WA 最佳实践的扫描发现',
        'unmapped_note': '以下问题类型还没有对应的最佳实践，因此没有 HRI/MRI 评级，按扫描器类别分组。',
        'appendix': '## 附录 A：受影响资源',
        'appendix_columns': '| 区域 | 资源 | 检查到的值 | 整改命令 |',
        'unresolved': '未解析：{}',
        'gaps': '## 附录 B：未能执行的检查',
        'gaps_note': '以下检查没有执行，因此没有整改项。它们既不算通过，也不算失败。',
        'gaps_columns': '| 服务 | 检查 | 区域 | 原因 |',
    },
}
COMMAND_RISK_ZH = {'low': '低', 'medium': '中', 'high': '高'}


def _utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def _load_json(path):
    with open(path, encoding='utf-8') as source:
        return json.load(source)


def _flag(value):
    return {1: 'yes', 0: 'no', -1: 'maybe'}.get(value, 'unknown')


def _documentation(card):
    links, seen = [], set()
    doc = card.get('remediation_doc')
    if isinstance(doc, str) and doc.startswith('http'):
        links.append({'title': '', 'url': doc})
        seen.add(doc)
    for raw in card.get('__links') or []:
        for url, title in _HREF.findall(str(raw)):
            if url.startswith('http') and url not in seen:
                links.append({'title': _clean_text(title), 'url': url})
                seen.add(url)
    return links


def _observed_value(detail, region, resource, check_id):
    result = ((detail.get(region) or {}).get(resource) or {}).get(check_id)
    value = result.get('value') if isinstance(result, dict) else None
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return _clean_text(value)[:300]


def _affected_resources(card, detail, check_id):
    by_resource = card.get('__remediationByResource') or {}
    rows = []
    for region, resources in sorted((card.get('__affectedResources') or {}).items()):
        items = resources if isinstance(resources, list) else [resources]
        for resource in sorted(str(item) for item in items):
            remediation = (by_resource.get(region) or {}).get(resource) or {}
            rows.append({
                'region': str(region),
                'resource': resource,
                'value': _observed_value(detail, region, resource, check_id),
                'command': remediation.get('command'),
                'unresolved': list(remediation.get('unresolved') or []),
            })
    return rows


def _check_to_bps(mappings, best_practices):
    """Invert BP -> checks into check -> BPs ordered by risk, then BP ID."""
    result = {}
    for bp_id, checks in mappings.items():
        if bp_id not in best_practices:
            continue
        for check in checks:
            result.setdefault(check, []).append(bp_id)
    for check, bp_ids in result.items():
        bp_ids.sort(key=lambda bp_id: (RISK_ORDER.get(best_practices[bp_id].get('risk_level'), 3), bp_id))
    return result


def _collect_entries(api_data, check_bps):
    entries = []
    for service, section in _service_sections(api_data).items():
        detail = section.get('detail') or {}
        for check_id, card in (section.get('summary') or {}).items():
            if not isinstance(card, dict):
                continue
            resources = _affected_resources(card, detail, check_id)
            bp_ids = check_bps.get('{}.{}'.format(service, check_id), [])
            entries.append({
                'service': service,
                'check_id': check_id,
                'title': _clean_text(card.get('shortDesc') or check_id),
                'severity': card.get('criticality', '?'),
                'category': card.get('__categoryMain', '?'),
                'issue': _clean_text(card.get('^description')),
                'change_impact': {name: _flag(card.get(field)) for name, field in IMPACT_FIELDS},
                'command_template': card.get('remediation') or None,
                'command_risk': card.get('remediation_risk') or None,
                'documentation': _documentation(card),
                'bp_ids': bp_ids,
                'primary_bp': bp_ids[0] if bp_ids else None,
                'affected_count': len(resources),
                'affected_by_region': dict(sorted(Counter(row['region'] for row in resources).items())),
                'affected_resources': resources,
            })
    return entries


def _entry_order(entry):
    return (SEVERITY_ORDER.get(entry['severity'], 4), -entry['affected_count'], entry['service'], entry['check_id'])


def build_report(api_data, catalog=None, mappings=None, generated_at=None):
    catalog = catalog if catalog is not None else _load_json(CATALOG_PATH)
    mappings = mappings if mappings is not None else _load_json(MAPPINGS_PATH)
    metadata = api_data.get('__metadata') or {}
    areas = {area['area_id']: area for area in catalog.get('areas', [])}
    questions = {question['question_id']: question for question in catalog.get('questions', [])}
    best_practices = {bp['bp_id']: bp for bp in catalog.get('best_practices', [])}
    entries = _collect_entries(api_data, _check_to_bps(mappings, best_practices))

    improvement_items = {}
    unmapped = []
    for entry in entries:
        if entry['primary_bp'] is None:
            unmapped.append(entry)
            continue
        bp = best_practices[entry['primary_bp']]
        item = improvement_items.setdefault(bp['bp_id'], {
            'bp_id': bp['bp_id'],
            'bp_title': bp.get('bp_title', ''),
            'bp_url': bp.get('bp_url', ''),
            'risk_level': bp.get('risk_level'),
            'question_id': bp.get('question_id', ''),
            'question_title': (questions.get(bp.get('question_id')) or {}).get('question_title', ''),
            'area_id': bp.get('area_id', ''),
            'entries': [],
        })
        item['entries'].append(entry)

    def area_rank(area_id):
        return AREA_ORDER.index(area_id) if area_id in AREA_ORDER else len(AREA_ORDER)

    plan = sorted(improvement_items.values(), key=lambda item: (
        area_rank(item['area_id']), RISK_ORDER.get(item['risk_level'], 3), item['question_id'], item['bp_id'],
    ))
    for item in plan:
        item['entries'].sort(key=_entry_order)
    unmapped.sort(key=lambda entry: (area_rank(CATEGORY_AREAS.get(entry['category'], '')), _entry_order(entry)))

    ordered_entries = [entry for item in plan for entry in item['entries']] + unmapped
    width = max(3, len(str(len(ordered_entries))))
    for index, entry in enumerate(ordered_entries, 1):
        entry['id'] = 'R-{:0{}d}'.format(index, width)
    for item in plan:
        item['entry_ids'] = [entry['id'] for entry in item['entries']]
        item['affected_count'] = sum(entry['affected_count'] for entry in item['entries'])

    pillar_rows = {}
    for item in plan:
        row = pillar_rows.setdefault(item['area_id'], Counter())
        row[item['risk_level'] or 'Unknown'] += 1
        row['issue_types'] += len(item['entries'])
        row['affected'] += item['affected_count']
    for entry in unmapped:
        row = pillar_rows.setdefault(CATEGORY_AREAS.get(entry['category'], 'unclassified'), Counter())
        row['issue_types'] += 1
        row['affected'] += entry['affected_count']
    risk_summary = [{
        'area_id': area_id,
        'area_name': (areas.get(area_id) or {}).get('area_name', area_id),
        'hri': row['High'], 'mri': row['Medium'], 'low': row['Low'],
        'issue_types': row['issue_types'], 'affected': row['affected'],
    } for area_id, row in sorted(pillar_rows.items(), key=lambda pair: area_rank(pair[0]))]

    risk_counts = Counter(item['risk_level'] for item in plan)
    source = catalog.get('source') or {}
    return {
        'schema_version': SCHEMA_VERSION,
        'generated_at': generated_at or _utc_now(),
        'confidentiality': 'Contains AWS resource identifiers. Keep access restricted.',
        'scan': {'account_id': metadata.get('accountId'), 'regions': metadata.get('regions', [])},
        'catalog': {
            'retrieved_at': source.get('retrieved_at'),
            'risk_levels_retrieved_at': source.get('risk_levels_retrieved_at'),
            'sha256': source.get('sha256'),
        },
        'totals': {
            'hri': risk_counts.get('High', 0),
            'mri': risk_counts.get('Medium', 0),
            'low_risk': risk_counts.get('Low', 0),
            'issue_types': len(entries),
            'unmapped_issue_types': len(unmapped),
            'affected_resource_references': sum(entry['affected_count'] for entry in entries),
        },
        'risk_summary': risk_summary,
        'improvement_plan': [
            {key: value for key, value in item.items() if key != 'entries'} for item in plan
        ],
        'entries': ordered_entries,
        'coverage_gaps': _coverage_gaps(metadata.get('coverage_gaps') or []),
        '_plan': plan,
        '_unmapped': unmapped,
    }


def _region_text(by_region, separator):
    return separator.join('{}: {}'.format(region, count) for region, count in by_region.items())


def _area_label(area_id, area_name, zh):
    return AREA_NAMES_ZH.get(area_id, area_name) if zh else area_name


def _render_entry(lines, entry, t, zh, severity_names, category_names, separator):
    impact = separator.join(
        '{} {}'.format(t['impact_labels'][name], t['flags'][value]) if zh
        else '{}: {}'.format(t['impact_labels'][name], t['flags'][value])
        for name, value in entry['change_impact'].items()
    )
    severity = severity_names.get(entry['severity'], severity_names['?'])
    lines.extend([
        '<a id="{}"></a>'.format(entry['id'].lower()),
        '#### {} · {} · `{}` / `{}` — {}'.format(
            entry['id'], severity, _markdown(entry['service']), _markdown(entry['check_id']), _markdown(entry['title']),
        ),
        '',
        '- **{}**: {}'.format(t['category'], category_names.get(entry['category'], category_names['?'])),
        '- **{}**: {}'.format(t['affected'], t['affected_value'].format(
            entry['affected_count'], _region_text(entry['affected_by_region'], separator),
            '[A-{0}](#a-{1})'.format(entry['id'], entry['id'].lower()),
        )),
        '- **{}**: {}'.format(t['issue'], _markdown(entry['issue']) or _markdown(entry['title'])),
        '- **{}**: {}'.format(t['impact'], impact),
    ])
    if len(entry['bp_ids']) > 1:
        lines.append('- **{}**: {}'.format(t['also_maps'], ', '.join('`{}`'.format(bp) for bp in entry['bp_ids'][1:])))
    if entry['command_template']:
        risk = entry['command_risk']
        risk_text = COMMAND_RISK_ZH.get(risk, risk) if zh else risk
        suffix = ''
        if risk:
            suffix = '（{}）'.format(t['command_risk'].format(risk_text)) if zh else ' ({})'.format(t['command_risk'].format(risk_text))
        lines.extend([
            '- **{}**{}:'.format(t['command'], suffix),
            '',
            '  ```bash',
            '  {}'.format(entry['command_template']),
            '  ```',
            '',
            '  {}'.format(t['command_note']),
        ])
    if entry['documentation']:
        lines.append('- **{}**: {}'.format(t['docs'], ' '.join(
            '[{}]({})'.format(_markdown(link['title']) or link['url'], link['url']) for link in entry['documentation']
        )))
    if not entry['command_template'] and not entry['documentation']:
        lines.append('- {}'.format(t['no_guidance']))
    lines.append('')


def markdown_link_target(path):
    """A relative link target; angle brackets keep spaces and parentheses intact."""
    target = str(path).replace(os.sep, '/')
    return '<{}>'.format(target) if re.search(r'[\s()<>]', target) else target


def render_markdown(report, language='en', wa_review_link=None):
    """Render one language. wa_review_link is the relative path of the WA review
    Markdown in the same language; when given, a note points readers to it."""
    if language not in STRINGS:
        raise ValueError('unsupported language: {}'.format(language))
    t = STRINGS[language]
    zh = language == 'zh-CN'
    severity_names = SEVERITY_NAMES_ZH if zh else SEVERITY_NAMES
    category_names = CATEGORY_NAMES_ZH if zh else CATEGORY_NAMES
    separator = '，' if zh else ', '
    scan, totals, catalog = report['scan'], report['totals'], report.get('catalog') or {}
    plan = report.get('_plan')
    unmapped = report.get('_unmapped')
    if plan is None:  # rendering a report loaded from JSON
        by_id = {entry['id']: entry for entry in report['entries']}
        plan = [dict(item, entries=[by_id[i] for i in item['entry_ids']]) for item in report['improvement_plan']]
        unmapped = [entry for entry in report['entries'] if entry.get('primary_bp') is None]

    lines = [t['title'], '', t['confidential'], '']
    if t['other_language']:
        lines.extend([t['other_language'], ''])
    if wa_review_link:
        label = str(wa_review_link).replace(os.sep, '/')
        lines.extend([t['wa_review_note'].format(_markdown(label), markdown_link_target(wa_review_link)), ''])
    lines.extend([
        t['method'],
        '',
        '- {}: `{}`'.format(t['generated'], report['generated_at']),
        '- {}: `{}`'.format(t['account'], scan.get('account_id') or t['unknown']),
        '- {}: {}'.format(t['regions'], ', '.join('`{}`'.format(region) for region in scan.get('regions', [])) or t['unknown']),
        '- {}: {}'.format(t['catalog'], t['catalog_value'].format(
            catalog.get('retrieved_at') or t['unknown'], catalog.get('risk_levels_retrieved_at') or t['unknown'])),
        '- {}: {}'.format(t['totals'], t['totals_value'].format(totals['hri'], totals['mri'], totals['low_risk'])),
        '- {}: {}'.format(t['issue_types'], totals['issue_types']),
        '- {}: {:,}'.format(t['references'], totals['affected_resource_references']),
        '',
        t['note'],
        '',
        t['risk_summary'],
        '',
        t['risk_columns'],
        '|---|---:|---:|---:|---:|---:|',
    ])
    for row in report['risk_summary']:
        lines.append('| {} | {} | {} | {} | {} | {} |'.format(
            _area_label(row['area_id'], row['area_name'], zh), row['hri'], row['mri'], row['low'],
            row['issue_types'], row['affected'],
        ))

    lines.extend(['', t['plan'], ''])
    current_area = None
    for item in plan:
        if item['area_id'] != current_area:
            current_area = item['area_id']
            area_name = next((row['area_name'] for row in report['risk_summary'] if row['area_id'] == current_area), current_area)
            lines.extend(['### {}'.format(_area_label(current_area, area_name, zh)), ''])
        lines.extend([
            '<a id="{}"></a>'.format(item['bp_id'].lower()),
            '#### {} · {} — {}'.format(t['risk_labels'].get(item['risk_level'], item['risk_level']),
                                        item['bp_id'], _markdown(item['bp_title'])),
            '',
            '- **{}**: {} {}'.format(t['question'], item['question_id'], _markdown(item['question_title'])),
            '- **{}**: {}'.format(t['guidance'], t['guidance_value'].format(item['bp_id'], item['bp_url'])),
            '',
            t['evidence_columns'],
            '|---|---|---|---:|---|',
        ])
        for entry in item['entries']:
            lines.append('| [{}](#{}) | {} | `{}` / `{}` | {} | {} |'.format(
                entry['id'], entry['id'].lower(), severity_names.get(entry['severity'], severity_names['?']),
                _markdown(entry['service']), _markdown(entry['check_id']), entry['affected_count'],
                _markdown(_region_text(entry['affected_by_region'], separator)),
            ))
        lines.append('')
        for entry in item['entries']:
            _render_entry(lines, entry, t, zh, severity_names, category_names, separator)

    if unmapped:
        lines.extend([t['unmapped'], '', t['unmapped_note'], ''])
        for entry in unmapped:
            _render_entry(lines, entry, t, zh, severity_names, category_names, separator)

    lines.extend([t['appendix'], ''])
    for entry in report['entries']:
        lines.extend([
            '<a id="a-{}"></a>'.format(entry['id'].lower()),
            '### A-{} · `{}` / `{}` ({})'.format(
                entry['id'], _markdown(entry['service']), _markdown(entry['check_id']), entry['affected_count']
            ),
            '',
            t['appendix_columns'],
            '|---|---|---|---|',
        ])
        for row in entry['affected_resources']:
            command = '`{}`'.format(row['command'].replace('`', "'").replace('|', '\\|')) if row['command'] else ''
            if row['unresolved']:
                command = '{} ({})'.format(command, t['unresolved'].format(', '.join(row['unresolved'])))
            lines.append('| `{}` | `{}` | {} | {} |'.format(
                _markdown(row['region']), _markdown(row['resource']).replace('`', "'"),
                _markdown(row['value']), command,
            ))
        lines.append('')

    if report.get('coverage_gaps'):
        lines.extend([t['gaps'], '', t['gaps_note'], '', t['gaps_columns'], '|---|---|---|---|'])
        for gap in report['coverage_gaps']:
            lines.append('| `{}` | {} | {} | {} |'.format(
                _markdown(gap['service']), _markdown(gap['feature']),
                ', '.join('`{}`'.format(region) for region in gap['regions']) or '-',
                _markdown(gap['reason']),
            ))
        lines.append('')
    return '\n'.join(lines)


def _write_private(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
        output.write(text)
    os.chmod(path, 0o600)


def write_remediation_reports(api_data, output_dir, generated_at=None, catalog=None, mappings=None):
    """Write remediation-report.json plus English and Chinese Markdown files."""
    report = build_report(api_data, catalog=catalog, mappings=mappings, generated_at=generated_at)
    os.makedirs(output_dir, mode=0o700, exist_ok=True)
    paths = {'json': os.path.join(output_dir, JSON_FILE)}
    serializable = {key: value for key, value in report.items() if not key.startswith('_')}
    _write_private(paths['json'], json.dumps(serializable, ensure_ascii=False, indent=2) + '\n')
    for language in LANGUAGES:
        paths[language] = os.path.join(output_dir, MARKDOWN_FILES[language])
        _write_private(paths[language], render_markdown(report, language))
    return paths


def main():
    parser = argparse.ArgumentParser(description='Generate the remediation report from api-full.json')
    parser.add_argument('api_json', help='Path to api-full.json')
    parser.add_argument('--output-dir', help='Output directory; defaults to the API JSON directory')
    args = parser.parse_args()
    output_dir = args.output_dir or os.path.dirname(os.path.abspath(args.api_json))
    with open(args.api_json, encoding='utf-8') as source:
        api_data = json.load(source)
    paths = write_remediation_reports(api_data, output_dir)
    print('Remediation reports generated:')
    for key in ('en', 'zh-CN', 'json'):
        print(paths[key])
    if os.path.isfile(os.path.join(output_dir, 'wa-review', 'review-packet.json')):
        # R-IDs follow the mappings and ordering at build time; a review prepared
        # from the previous build may cite entries that now have other IDs.
        print(
            'Warning: wa-review/ cites R-IDs from the previous remediation report, which may have been '
            'renumbered. Run wa_review.py prepare and render again before relying on its links.',
            file=sys.stderr,
        )


if __name__ == '__main__':
    main()
