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
