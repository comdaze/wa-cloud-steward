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


def test_catalog_discovers_foundations_and_workload_pillars_structurally():
    toc = {
        'contents': [
            {
                'title': 'Cloud Foundations',
                'href': 'cloud-foundations.html',
                'contents': [
                    {
                        'title': 'Foundation question',
                        'href': 'fnd01.html',
                        'contents': _best_practices('FND', 10),
                    }
                ],
            },
            {
                'title': 'Cloud Workloads',
                'href': 'workloads.html',
                'contents': [
                    {
                        'title': 'Security',
                        'href': 'security.html',
                        'contents': [
                            {
                                'title': 'Security category',
                                'href': 'security-category.html',
                                'contents': [
                                    {
                                        'title': 'SEC 1. Security question?',
                                        'href': 'sec-01.html',
                                        'contents': _best_practices('SEC', 10),
                                    }
                                ],
                            }
                        ],
                    }
                ],
            },
        ]
    }

    catalog = build_catalog(toc, retrieved_at='2026-01-01T00:00:00Z', source_sha256='abc')

    assert catalog['valid'] is True
    assert catalog['counts'] == {
        'pillars': 2,
        'questions': 2,
        'best_practices': 20,
        'per_pillar': {
            'fnd': {'questions': 1, 'best_practices': 10},
            'sec': {'questions': 1, 'best_practices': 10},
        },
    }
    assert {pillar['pillar_name'] for pillar in catalog['pillars']} == {
        'Cloud Foundations',
        'Security',
    }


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
        for pillar in framework_map['mapping'].values()
        for bp_id in pillar
    }

    assert catalog['valid'] is True
    assert catalog['source']['url'] == TOC_URL
    assert len(catalog['source']['sha256']) == 64
    assert catalog['counts']['pillars'] == len(catalog['pillars'])
    assert catalog['counts']['questions'] == len(catalog['questions'])
    assert catalog['counts']['best_practices'] == len(catalog['best_practices'])
    assert all(BP_PATTERN.match(bp_id) for bp_id in catalog_ids)
    assert mapped_ids == catalog_ids
    assert not (ROOT / 'frameworks' / 'WAFS').exists()

    framework = WA({})
    framework.readFile()
    assert framework.gateCheck() is True
