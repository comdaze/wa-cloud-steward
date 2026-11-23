import json
from pathlib import Path

import pytest

from frameworks.WA.WA import WA
from frameworks.WA.catalog import BP_PATTERN, TOC_URL, build_catalog, build_framework_map


ROOT = Path(__file__).resolve().parent.parent
WA_DIR = ROOT / 'frameworks' / 'WA'


def _best_practices(prefix, count):
    return [
        {
            'title': '{}01-BP{:02d} Best practice {}'.format(prefix, number, number),
            'href': '{}01-bp{:02d}.html'.format(prefix.lower(), number),
        }
        for number in range(1, count + 1)
    ]


def _sample_toc():
    workload_pillars = [
        ('Operational excellence', 'OPS'),
        ('Security', 'SEC'),
        ('Reliability', 'REL'),
        ('Performance efficiency', 'PERF'),
        ('Cost optimization', 'COST'),
        ('Sustainability', 'SUS'),
    ]
    return {
        'contents': [
            {
                'title': 'Cloud Foundations',
                'href': 'cloud-foundations.html',
                'contents': [
                    {
                        'title': 'Foundation question',
                        'href': 'fnd01.html',
                        'contents': _best_practices('FND', 4),
                    }
                ],
            },
            {
                'title': 'Cloud Workloads',
                'href': 'workloads.html',
                'contents': [
                    {
                        'title': name,
                        'href': '{}.html'.format(prefix.lower()),
                        'contents': [
                            {
                                'title': '{} category'.format(name),
                                'href': '{}-category.html'.format(prefix.lower()),
                                'contents': [
                                    {
                                        'title': '{} question'.format(name),
                                        'href': '{}01.html'.format(prefix.lower()),
                                        'contents': _best_practices(prefix, 4),
                                    }
                                ],
                            }
                        ],
                    }
                    for name, prefix in workload_pillars
                ],
            },
        ]
    }


def test_catalog_separates_foundations_from_six_workload_pillars():
    catalog = build_catalog(
        _sample_toc(),
        retrieved_at='2026-01-01T00:00:00Z',
        source_sha256='abc',
    )

    assert catalog['valid'] is True
    assert catalog['counts']['pillars'] == 6
    assert catalog['counts']['foundation_areas'] == 1
    assert catalog['counts']['questions'] == 7
    assert catalog['counts']['best_practices'] == 28
    assert catalog['counts']['framework_questions'] == 6
    assert catalog['counts']['framework_best_practices'] == 24
    assert catalog['counts']['foundation_questions'] == 1
    assert catalog['counts']['foundation_best_practices'] == 4
    assert {area['area_name'] for area in catalog['foundations']} == {'Cloud Foundations'}
    assert 'Cloud Foundations' not in {area['area_name'] for area in catalog['pillars']}
    assert {area['area_type'] for area in catalog['pillars']} == {'pillar'}


def test_catalog_rejects_duplicate_best_practice_ids():
    toc = _sample_toc()
    duplicate = dict(toc['contents'][0]['contents'][0]['contents'][0])
    toc['contents'][0]['contents'][0]['contents'].append(duplicate)

    catalog = build_catalog(toc)

    assert catalog['valid'] is False
    assert any('Duplicate best-practice IDs: FND01-BP01' in error for error in catalog['validation_errors'])


def test_catalog_records_the_actual_source_url():
    archived_url = 'https://docs.aws.amazon.com/wellarchitected/2026-11-16/framework/toc-contents.json'
    catalog = build_catalog(_sample_toc(), source_url=archived_url)

    assert catalog['source']['url'] == archived_url
    assert catalog['source']['base_url'] == archived_url.rsplit('/', 1)[0] + '/'
    assert all(bp['bp_url'].startswith(catalog['source']['base_url']) for bp in catalog['best_practices'])


def test_framework_map_rejects_retired_mapping_ids():
    catalog = json.loads((WA_DIR / 'catalog.json').read_text())
    with pytest.raises(ValueError, match='retired WA IDs'):
        build_framework_map(catalog, {'SEC99-BP99': []})


def test_bundled_catalog_and_framework_map_are_complete_and_current():
    catalog = json.loads((WA_DIR / 'catalog.json').read_text())
    framework_map = json.loads((WA_DIR / 'map.json').read_text())
    catalog_ids = {bp['bp_id'] for bp in catalog['best_practices']}
    mapped_ids = {
        bp_id
        for area in framework_map['mapping'].values()
        for bp_id in area
    }

    assert catalog['valid'] is True
    assert catalog['source']['url'] == TOC_URL
    assert len(catalog['source']['sha256']) == 64
    assert catalog['counts']['pillars'] == len(catalog['pillars']) == 6
    assert catalog['counts']['foundation_areas'] == len(catalog['foundations']) == 1
    assert catalog['counts']['questions'] == len(catalog['questions'])
    assert catalog['counts']['best_practices'] == len(catalog['best_practices'])
    assert catalog['counts']['framework_questions'] == 50
    assert catalog['counts']['framework_best_practices'] == 216
    assert catalog['counts']['foundation_questions'] == 7
    assert catalog['counts']['foundation_best_practices'] == 45
    assert all(BP_PATTERN.match(bp_id) for bp_id in catalog_ids)
    assert mapped_ids == catalog_ids
    assert not (ROOT / 'frameworks' / 'WAFS').exists()

    framework = WA({})
    framework.readFile()
    assert framework.gateCheck() is True


def test_risk_level_parser_reads_published_level():
    from frameworks.WA.catalog import parse_risk_level
    page = '<p><b>Level of risk exposed if this best practice\n is not established:</b> High</p>'
    assert parse_risk_level(page) == 'High'
    assert parse_risk_level('<p>No risk statement</p>') is None


def test_missing_risk_level_invalidates_catalog():
    from frameworks.WA.catalog import apply_risk_levels
    catalog = {
        'valid': True, 'validation_errors': [], 'counts': {}, 'source': {},
        'best_practices': [{'bp_id': 'SEC01-BP01'}, {'bp_id': 'SEC01-BP02'}],
    }
    apply_risk_levels(catalog, {'SEC01-BP01': 'Medium'}, retrieved_at='2026-01-01T00:00:00Z')
    assert catalog['best_practices'][0]['risk_level'] == 'Medium'
    assert catalog['valid'] is False
    assert 'SEC01-BP02' in catalog['validation_errors'][0]
    assert catalog['counts']['risk_levels'] == {'High': 0, 'Medium': 1, 'Low': 0}


def test_catalog_drift_reports_added_removed_and_rerated_items():
    from frameworks.WA.catalog import catalog_drift
    def catalog(sha, bps):
        return {'source': {'sha256': sha}, 'areas': [], 'questions': [],
                'best_practices': [dict(bp_id=i, bp_title='t', bp_url='u', question_id='SEC01', risk_level=r)
                                   for i, r in bps]}
    old = catalog('a' * 64, [('SEC01-BP01', 'High'), ('SEC01-BP02', 'Medium')])
    assert catalog_drift(old, old) == []
    new = catalog('b' * 64, [('SEC01-BP01', 'Medium'), ('SEC01-BP03', 'Low')])
    changes = catalog_drift(old, new)
    assert any('table of contents changed' in item for item in changes)
    assert 'best_practices added: SEC01-BP03' in changes
    assert 'best_practices removed: SEC01-BP02' in changes
    assert 'best_practices changed: SEC01-BP01' in changes


def test_bundled_catalog_carries_a_risk_level_for_every_best_practice():
    catalog = json.loads((ROOT / 'frameworks' / 'WA' / 'catalog.json').read_text(encoding='utf-8'))
    levels = [bp.get('risk_level') for bp in catalog['best_practices']]
    assert all(level in ('High', 'Medium', 'Low') for level in levels)
    assert catalog['counts']['risk_levels'] == {
        level: levels.count(level) for level in ('High', 'Medium', 'Low')
    }
