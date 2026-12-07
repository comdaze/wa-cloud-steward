"""The phase 4 PortalStore protocol implemented on the real phase 2 Store (citation verification)."""

import json
import sys
from pathlib import Path

import pytest

from test_roles_api import seed_findings

AGENT = Path(__file__).resolve().parents[2] / 'agent'
RUN_ID = '20261207T000000000000Z-0a1b2c3d'
FINDING_ID = '%064x' % 0


@pytest.fixture
def citations():
    pytest.importorskip('pydantic')
    sys.path.insert(0, str(AGENT))
    try:
        import citations as module
        yield module
    finally:
        sys.path.remove(str(AGENT))
        sys.modules.pop('citations', None)
        sys.modules.pop('invocation_token', None)


def test_citations_verify_against_the_real_store(world, citations):
    from portal.agent_store import AgentCitationStore
    seed_findings(world, 1)
    state = world.store.observations(FINDING_ID)['state']
    world.store.write_state(dict(state, bp_ids=['SEC01-BP01']))
    world.store.put_run({'run_id': RUN_ID, 'plan_id': 'p', 'status': 'COMPLETED', 'started_at': '2026-12-07T00:00:00Z',
                         'totals': {'open findings': 12}})
    store = world.deps.agent_citations
    assert isinstance(store, AgentCitationStore)
    answer = citations.AgentAnswer.model_validate({
        'answer': 'x', 'citations': [
            {'type': 'run', 'run_id': RUN_ID},
            {'type': 'finding', 'run_id': RUN_ID, 'finding_id': FINDING_ID, 'field': 'resource', 'quote': 'bucket-0'},
            {'type': 'finding', 'run_id': RUN_ID, 'finding_id': '%064x' % 9, 'field': 'resource', 'quote': 'x'},
            {'type': 'bp', 'bp_id': 'SEC01-BP01'}, {'type': 'bp', 'bp_id': 'SEC01-BP99'}],
        'figures': [{'label': 'open findings', 'value': 12, 'citation': 0},
                    {'label': 'open findings', 'value': 13, 'citation': 0},
                    {'label': 'other', 'value': 1, 'citation': 0}]})
    result = citations.verify_answer(answer, store, [], None)
    assert [c['status'] for c in result['citations']] == ['verified', 'verified', 'unverified', 'verified', 'unverified']
    assert [f['status'] for f in result['figures']] == ['verified', 'mismatch', 'unchecked']


def test_bp_ids_come_from_the_bundled_catalog(tmp_path):
    from portal.agent_store import bp_ids_source, load_bp_ids
    catalog = tmp_path / 'catalog.json'
    catalog.write_text(json.dumps({'best_practices': [
        {'bp_id': 'SEC01-BP01'}, {'bp_id': 'COST01-BP02'}, {'title': 'no id'}]}), encoding='utf-8')
    assert load_bp_ids(catalog) == {'SEC01-BP01', 'COST01-BP02'}
    assert load_bp_ids(tmp_path / 'missing.json') == set()
    source = bp_ids_source(None, str(catalog))
    assert source() == {'SEC01-BP01', 'COST01-BP02'}


def test_bp_ids_fall_back_to_findings_and_cache(world):
    from portal.agent_store import FindingsBpIds
    seed_findings(world, 1)
    state = world.store.observations(FINDING_ID)['state']
    world.store.write_state(dict(state, bp_ids=['SEC01-BP01']))
    now = [0.0]
    source = FindingsBpIds(world.store, ttl=10, clock=lambda: now[0])
    assert source() == {'SEC01-BP01'}
    assert world.store.findings.scan
    world.store.write_state(dict(state, bp_ids=['SEC01-BP01', 'REL01-BP01']))
    assert source() == {'SEC01-BP01'}       # cached
    now[0] = 11
    assert source() == {'SEC01-BP01', 'REL01-BP01'}
