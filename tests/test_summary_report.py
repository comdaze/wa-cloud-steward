import json
from pathlib import Path

from utils.SummaryReport import (
    QUESTION_INTERVIEW_DOMAINS,
    build_summary,
    render_markdown,
    write_summary_reports,
)


ROOT = Path(__file__).resolve().parent.parent
CATALOG = json.loads((ROOT / 'frameworks' / 'WA' / 'catalog.json').read_text())


def _api_data():
    return {
        'ec2': {
            'summary': {
                'OpenSecurityGroup': {
                    'shortDesc': 'Close public access',
                    'criticality': 'H',
                    '__categoryMain': 'S',
                    '__affectedResources': {
                        'cn-north-1': ['secret-resource-name-1'],
                        'cn-northwest-1': ['secret-resource-name-2'],
                    },
                    'remediation': None,
                    'remediation_risk': None,
                    'remediation_doc': 'https://docs.aws.amazon.com/test',
                }
            },
            'detail': {},
            'stats': {
                'resources': 2,
                'rules': 10,
                'exceptions': 0,
                'suppressed': 1,
            },
        },
        'framework_WA': {
            'metadata': {},
            'summary': {},
            'details': [
                ['Security', 'SEC02-BP03', -1, '<p>evidence</p>', ''],
            ],
        },
        'customPage_findings': {'findings': []},
        '__metadata': {
            'accountId': '111122223333',
            'regions': ['cn-north-1', 'cn-northwest-1'],
        },
    }


def test_summary_aggregates_findings_without_resource_names():
    summary = build_summary(
        _api_data(), CATALOG, generated_at='2026-01-01T00:00:00Z'
    )

    assert summary['scan'] == {
        'account_id': '111122223333',
        'regions': ['cn-north-1', 'cn-northwest-1'],
        'services': 1,
        'resources': 2,
        'rules': 10,
        'exceptions': 0,
        'suppressed': 1,
    }
    assert summary['finding_profile']['by_severity']['H'] == 1
    assert summary['top_findings'][0]['affected_resource_references'] == 2
    assert summary['top_findings'][0]['affected_by_region'] == {
        'cn-north-1': 1,
        'cn-northwest-1': 1,
    }
    assert 'secret-resource-name' not in json.dumps(summary)


def test_summary_lists_every_wa_item_for_human_review():
    summary = build_summary(_api_data(), CATALOG)
    wa = summary['well_architected']
    ledger = wa['human_review_ledger']

    assert len(ledger) == 261
    assert wa['automated_evidence_counts'] == {
        'PASS': 0,
        'FAIL': 1,
        'NO_AUTOMATED_EVIDENCE': 260,
    }
    assert wa['review_requirement_counts'] == {
        'MANUAL_ASSESSMENT': 260,
        'VALIDATE_AUTOMATED_EVIDENCE': 1,
    }
    assert all(item['interview_domains'] for item in ledger)
    assert set(question['question_id'] for question in CATALOG['questions']) == set(
        QUESTION_INTERVIEW_DOMAINS
    )


def test_markdown_contains_summary_and_complete_wa_ledger():
    markdown = render_markdown(build_summary(_api_data(), CATALOG))

    assert '# Service Screener Summary Report' in markdown
    assert '## WA items requiring architecture, process, or business interviews' in markdown
    assert 'SEC02-BP03' in markdown
    assert 'FND01-BP01' in markdown
    assert 'secret-resource-name' not in markdown


def test_write_summary_reports_creates_markdown_and_json(tmp_path):
    markdown_path, json_path = write_summary_reports(
        _api_data(), CATALOG, str(tmp_path), generated_at='2026-01-01T00:00:00Z'
    )

    assert Path(markdown_path).is_file()
    assert Path(json_path).is_file()
    assert tmp_path.stat().st_mode & 0o777 == 0o700
    assert Path(markdown_path).stat().st_mode & 0o777 == 0o600
    assert Path(json_path).stat().st_mode & 0o777 == 0o600
    saved = json.loads(Path(json_path).read_text())
    assert saved['schema_version'] == 'service-screener.summary.v1'
