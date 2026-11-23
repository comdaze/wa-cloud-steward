import json
import os

from utils.RemediationReport import build_report, render_markdown, write_remediation_reports

CATALOG = {
    'source': {'retrieved_at': '2026-01-01T00:00:00Z', 'risk_levels_retrieved_at': '2026-01-01T00:01:00Z'},
    'areas': [{'area_id': 'sec', 'area_name': 'Security'}, {'area_id': 'rel', 'area_name': 'Reliability'}],
    'questions': [
        {'question_id': 'SEC08', 'question_title': 'How do you protect your data at rest?'},
        {'question_id': 'REL09', 'question_title': 'How do you back up data?'},
    ],
    'best_practices': [
        {'bp_id': 'SEC08-BP02', 'bp_title': 'Enforce encryption at rest', 'question_id': 'SEC08', 'area_id': 'sec',
         'bp_url': 'https://docs.aws.amazon.com/wellarchitected/latest/framework/sec08-bp02.html', 'risk_level': 'High'},
        {'bp_id': 'SEC08-BP01', 'bp_title': 'Implement secure key management', 'question_id': 'SEC08', 'area_id': 'sec',
         'bp_url': 'https://docs.aws.amazon.com/wellarchitected/latest/framework/sec08-bp01.html', 'risk_level': 'Medium'},
    ],
}
MAPPINGS = {'SEC08-BP01': ['dynamodb.encryptionAtRest'], 'SEC08-BP02': ['dynamodb.encryptionAtRest']}


def _api():
    return {
        '__metadata': {
            'accountId': '111122223333',
            'regions': ['cn-north-1', 'cn-northwest-1'],
            'coverage_gaps': [{
                'service': 'bedrock', 'feature': 'Bedrock account checks',
                'reason': 'endpoint missing', 'region': 'cn-north-1',
            }],
        },
        'dynamodb': {
            'stats': {'resources': 3},
            'summary': {
                'encryptionAtRest': {
                    'shortDesc': 'Encryption at rest is not enabled or not using KMS',
                    '^description': '<b>Encrypt</b> tables with KMS.',
                    'criticality': 'H', '__categoryMain': 'S',
                    'downtime': 0, 'slowness': 0, 'additionalCost': 1, 'needFullTest': -1,
                    'remediation': 'aws dynamodb update-table --table-name {ResourceName} --sse-specification Enabled=true,SSEType=KMS',
                    'remediation_risk': 'medium',
                    'remediation_doc': 'https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/EncryptionAtRest.html',
                    '__links': ["<a href='https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/EncryptionAtRest.html'>Dup</a>",
                                "<a href='https://example.com/kms'>KMS keys</a>"],
                    '__affectedResources': {
                        'cn-northwest-1': ['Dynamodb::orders'],
                        'cn-north-1': ['Dynamodb::users', 'Dynamodb::audit'],
                    },
                    '__remediationByResource': {
                        'cn-north-1': {
                            'Dynamodb::users': {'command': 'aws dynamodb update-table --table-name users', 'unresolved': []},
                            'Dynamodb::audit': {'command': 'aws dynamodb update-table --table-name {ResourceName}',
                                                'unresolved': ['ResourceName']},
                        },
                    },
                },
                'pitr': {
                    'shortDesc': 'Enable point-in-time recovery', 'criticality': 'M', '__categoryMain': 'R',
                    '__affectedResources': {'cn-north-1': ['Dynamodb::users']},
                },
            },
            'detail': {
                'cn-north-1': {
                    'Dynamodb::users': {'encryptionAtRest': {'value': 'Encryption at rest is not enabled'}},
                },
            },
        },
        'customPage_ta': {'pillars': {}},
    }


def test_one_item_per_failed_check_with_region_counts_and_resources():
    report = build_report(_api(), CATALOG, MAPPINGS, generated_at='2026-01-01T00:00:00Z')
    assert report['totals'] == {
        'hri': 1, 'mri': 0, 'low_risk': 0, 'issue_types': 2, 'unmapped_issue_types': 1,
        'affected_resource_references': 4,
    }
    first = report['entries'][0]
    assert (first['id'], first['check_id'], first['severity']) == ('R-001', 'encryptionAtRest', 'H')
    assert first['affected_count'] == 3
    assert first['affected_by_region'] == {'cn-north-1': 2, 'cn-northwest-1': 1}
    assert first['issue'] == 'Encrypt tables with KMS.'
    assert first['change_impact'] == {
        'downtime': 'no', 'performance_impact': 'no', 'additional_cost': 'yes', 'testing_required': 'maybe',
    }
    assert [link['url'] for link in first['documentation']] == [
        'https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/EncryptionAtRest.html',
        'https://example.com/kms',
    ]
    users = next(row for row in first['affected_resources'] if row['resource'] == 'Dynamodb::users')
    assert users['value'] == 'Encryption at rest is not enabled'
    assert users['command'] == 'aws dynamodb update-table --table-name users'
    assert report['coverage_gaps'][0]['service'] == 'bedrock'


def test_markdown_keeps_resources_in_the_appendix_only():
    report = build_report(_api(), CATALOG, MAPPINGS, generated_at='2026-01-01T00:00:00Z')
    for language, heading, appendix in (
        ('en', '## Improvement plan', '## Appendix A: Affected resources'),
        ('zh-CN', '## 改进计划', '## 附录 A：受影响资源'),
    ):
        markdown = render_markdown(report, language)
        body, rest = markdown.split(appendix)
        assert heading in body
        assert 'Dynamodb::users' not in body
        assert '`Dynamodb::users`' in rest and '`Dynamodb::orders`' in rest
        assert '{ResourceName}' in body  # the command template, once per issue type
    chinese = render_markdown(report, 'zh-CN')
    assert '3 个（cn-north-1: 2，cn-northwest-1: 1）' in chinese
    assert '停机 否，性能影响 否，额外费用 是，需要测试 可能' in chinese
    assert '未解析：ResourceName' in chinese
    assert '## 附录 B：未能执行的检查' in chinese


def test_write_creates_private_bilingual_files(tmp_path):
    paths = write_remediation_reports(_api(), str(tmp_path), generated_at='2026-01-01T00:00:00Z',
                                      catalog=CATALOG, mappings=MAPPINGS)
    for key in ('en', 'zh-CN', 'json'):
        assert oct(os.stat(paths[key]).st_mode & 0o777) == '0o600'
    data = json.loads((tmp_path / 'remediation-report.json').read_text(encoding='utf-8'))
    assert data['schema_version'] == 'service-screener.remediation-report.v2'
    assert not any(key.startswith('_') for key in data)
    # A report reloaded from JSON renders the same plan.
    assert '#### HRI · SEC08-BP02' in render_markdown(data, 'en')


def test_improvement_plan_groups_issue_types_under_highest_risk_best_practice():
    report = build_report(_api(), CATALOG, MAPPINGS, generated_at='2026-01-01T00:00:00Z')
    [item] = report['improvement_plan']
    assert (item['bp_id'], item['risk_level'], item['area_id']) == ('SEC08-BP02', 'High', 'sec')
    assert item['entry_ids'] == ['R-001'] and item['affected_count'] == 3
    assert report['entries'][0]['bp_ids'] == ['SEC08-BP02', 'SEC08-BP01']
    assert report['entries'][1]['check_id'] == 'pitr' and report['entries'][1]['primary_bp'] is None
    assert report['risk_summary'][0] == {
        'area_id': 'sec', 'area_name': 'Security', 'hri': 1, 'mri': 0, 'low': 0, 'issue_types': 1, 'affected': 3,
    }
    english = render_markdown(report, 'en')
    chinese = render_markdown(report, 'zh-CN')
    assert '#### HRI · SEC08-BP02 — Enforce encryption at rest' in english
    assert 'https://docs.aws.amazon.com/wellarchitected/latest/framework/sec08-bp02.html' in english
    assert '**Also supports**: `SEC08-BP01`' in english
    assert '## Scanner findings without a Well-Architected mapping' in english
    assert '#### 高风险（HRI） · SEC08-BP02' in chinese and '| 安全性 | 1 | 0 | 0 | 1 | 3 |' in chinese
    assert english.index('R-001') < english.index('R-002')


def test_every_reporter_mapping_targets_a_rated_catalog_best_practice():
    import json as _json
    from utils.RemediationReport import CATALOG_PATH, MAPPINGS_PATH
    catalog = _json.load(open(CATALOG_PATH, encoding='utf-8'))
    mappings = _json.load(open(MAPPINGS_PATH, encoding='utf-8'))
    rated = {bp['bp_id']: bp.get('risk_level') for bp in catalog['best_practices']}
    assert set(mappings) <= set(rated)
    assert all(rated[bp_id] in ('High', 'Medium', 'Low') for bp_id in mappings)
