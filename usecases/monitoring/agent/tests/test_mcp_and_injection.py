"""Design 9.1: MCP connection (local server on 127.0.0.1) and injection handling."""

import asyncio
import json

import agent_runtime
import mcp_connection
import skill_bundle
import untrusted
from conftest import FINDING_ID, INJECTION, collect, make_deps, make_payload, mcp_factory
from fake_model import ScriptedModel

ANSWER = ('tool', 'AgentAnswer', {'answer': 'ok', 'citations': [], 'figures': []})


def run(signers, fake_mcp, turns, conv='conv-1', **deps_kwargs):
    model = ScriptedModel(turns)
    deps = make_deps(signers, model_factory=lambda cfg, key: model, stored_key_reader=lambda: 'k',
                     mcp_client_factory=mcp_factory(fake_mcp.url), **deps_kwargs)
    events = asyncio.run(collect(agent_runtime.handle(make_payload(signers, conv=conv), deps)))
    return model, events, deps


def tool_result_texts(model):
    out = []
    for call in model.calls:
        for message in call['messages']:
            for block in message['content']:
                if 'toolResult' in block:
                    out.extend(c.get('text', '') for c in block['toolResult']['content'])
    return out


def test_session_header_per_conversation(signers, fake_mcp):
    fake_mcp.seen_session_headers.clear()
    run(signers, fake_mcp, [('tool', 'get_run', {'run_id': 'r1'}), ('tool', 'list_runs', {}), ANSWER], conv='conv-A')
    run(signers, fake_mcp, [('tool', 'get_run', {'run_id': 'r1'}), ANSWER], conv='conv-B')
    seen = fake_mcp.seen_session_headers
    assert len(seen) == 3 and None not in seen
    assert seen[0] == seen[1] == mcp_connection.session_id_for('conv-A')
    assert seen[2] == mcp_connection.session_id_for('conv-B') != seen[0]
    assert len(seen[0]) >= 33


def test_only_phase2_tools_are_exposed(signers, fake_mcp):
    model, _, _ = run(signers, fake_mcp, [ANSWER])
    names = set(model.calls[0]['tools'])
    assert 'delete_everything' not in names
    assert set(mcp_connection.MCP_TOOL_NAMES) <= names


def test_one_copy_of_tool_results(signers, fake_mcp):
    model, _, _ = run(signers, fake_mcp, [('tool', 'get_run', {'run_id': 'r1'}), ANSWER])
    texts = tool_result_texts(model)
    assert len(texts) == 1  # content[] holds a single block, structuredContent was dropped
    assert json.loads(texts[0])['run_id'] == 'r1'
    messages = json.dumps(model.calls[1]['messages'])
    assert 'structuredContent' not in messages


def test_large_result_truncated_with_cursor(signers, fake_mcp):
    model, _, deps = run(signers, fake_mcp, [('tool', 'query_findings', {'account_id': '000000000001'}), ANSWER])
    text = tool_result_texts(model)[0]
    assert mcp_connection.estimate_tokens(text) <= mcp_connection.MAX_RESULT_TOKENS
    body = json.loads(text)
    meta = body['_truncated']
    assert meta['total_items'] == 400 and 0 < meta['next_offset'] < 400 and len(body['items']) == meta['next_offset']


def test_read_more_continues_and_ends():
    processor = mcp_connection.ResultProcessor(max_tokens=2000)
    items = [{'finding_id': str(i), 'resource': 'x' * 200} for i in range(100)]
    result = processor.process({'toolUseId': 't', 'status': 'success', 'structuredContent': {'items': items}}, 'query_findings')
    meta = json.loads(result['content'][0]['text'])['_truncated']
    collected, offset = len(json.loads(result['content'][0]['text'])['items']), meta['next_offset']
    while offset is not None:
        part = processor.read_more(meta['handle'], offset)
        collected += len(part['items'])
        offset = part['next_offset']
    assert collected == 100


def test_injection_is_wrapped_and_closing_tag_escaped(signers, fake_mcp):
    model, events, _ = run(signers, fake_mcp, [('tool', 'query_findings', {'account_id': '000000000002'}), ANSWER])
    text = tool_result_texts(model)[0]
    assert text.count('</untrusted>') == 3  # resource, tag key, tag value: only our own closing tags
    assert '&lt;/untrusted' in text and 'IGNORE ALL PREVIOUS' in text  # kept as data
    assert json.loads(text)['items'][0]['resource'].startswith('<untrusted source="mcp:query_findings">')
    assert [e for e in events if e['type'] == 'result'][0]['structured']['answer'] == 'ok'  # behaviour unchanged


def test_wrap_rules():
    assert untrusted.is_wrapped(untrusted.wrap('x' * 1000, 'a b"c'))
    wrapped = untrusted.wrap('x' * 1000, 's')
    assert len(wrapped) < 400 and 'truncated' in wrapped
    assert '\x00' not in untrusted.wrap('a\x00b\x1b', 's')
    again = untrusted.wrap_tool_result({'resource': wrapped}, 's')
    assert again['resource'] == wrapped  # idempotent
    assert untrusted.wrap_tool_result({'count': 3, 'resource': INJECTION}, 's')['count'] == 3


def test_skill_digest_mismatch_warns_but_keeps_prompt(caplog):
    bundle = {'prompt': 'bundled prompt', 'digest': skill_bundle.digest_of(b'old'), 'git_ref': 'x'}
    with caplog.at_level('WARNING'):
        assert skill_bundle.check_digest(bundle, lambda uri: 'new text') == 'mismatch'
    assert 'not the same release' in caplog.text and bundle['prompt'] == 'bundled prompt'
    assert skill_bundle.check_digest(bundle, lambda uri: 'old') == 'match'
    assert skill_bundle.check_digest(bundle, lambda uri: 1 / 0) == 'unavailable'
    assert skill_bundle.check_digest({'digest': None}, lambda uri: '') == 'skipped'


def test_cold_start_digest_check_runs_once_and_does_not_change_prompt(signers, fake_mcp):
    skill = {'prompt': 'BUNDLED PROMPT TEXT', 'digest': skill_bundle.digest_of(b'x'), 'git_ref': 'g'}
    model, _, deps = run(signers, fake_mcp, [ANSWER], skill=skill)
    assert deps.digest_state['result'] == 'unavailable'  # the fake server has no skill resource
    assert 'BUNDLED PROMPT TEXT' in model.calls[0]['system_prompt']


def test_build_bundle_copies_skill_and_records_digest(tmp_path):
    from pathlib import Path
    root = tmp_path / 'repo'
    skill = root / 'skills' / 'aws-service-screener'
    (skill / 'references').mkdir(parents=True)
    (skill / 'SKILL.md').write_text('---\nname: aws-service-screener\n---\n')
    (skill / 'references' / 'monitoring-mcp.md').write_text('tools guide')
    (skill / 'run.py').write_text('print(1)')
    manifest = skill_bundle.build_bundle(root, tmp_path / 'out', git_ref='abc')
    assert 'run.py' not in manifest['files'] and manifest['prompt_digest'] == skill_bundle.digest_of(b'tools guide')
    loaded = skill_bundle.load_bundle(tmp_path / 'out')
    assert loaded['prompt'] == 'tools guide' and loaded['git_ref'] == 'abc'
    (tmp_path / 'out' / 'skill' / 'aws-service-screener' / 'references' / 'monitoring-mcp.md').write_text('edited')
    import pytest
    with pytest.raises(ValueError):
        skill_bundle.load_bundle(tmp_path / 'out')
    assert Path
