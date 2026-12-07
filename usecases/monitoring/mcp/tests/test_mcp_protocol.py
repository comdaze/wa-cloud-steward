"""Design 11.1 "protocol" and "audit log": raw Streamable HTTP against the real ASGI app (loopback)."""

import json
import time

import httpx2 as httpx
import pytest
from mcp_helpers import ACCOUNT, RUN_ID, LocalServer, fid
from mcp_helpers import aws, codec, make_server, mcp, now, seeded  # noqa: F401  (fixtures)

import build
from audit import audit_params, audit_record

NEW, OLD = '2026-07-28', '2025-11-25'
SKILLS = 'io.modelcontextprotocol/skills'
SKILL_URI = 'skill://aws-service-screener/SKILL.md'


@pytest.fixture(scope='module')
def skills_dir(tmp_path_factory):
    staging = build.stage(tmp_path_factory.mktemp('pkg'), skip_deps=True, git_ref='deadbee')
    return staging / 'skills'


@pytest.fixture
def served(make_server, skills_dir):
    from server import http_app
    lines = []
    app = http_app(make_server(skills_dir=skills_dir), sink=lines.append)
    with LocalServer(app) as local:
        local.lines = lines
        yield local


def envelope(version=NEW):
    return {'io.modelcontextprotocol/protocolVersion': version,
            'io.modelcontextprotocol/clientCapabilities': {'extensions': {SKILLS: {}}},
            'io.modelcontextprotocol/clientInfo': {'name': 'test', 'version': '0'}}


def rpc(local, method, params=None, version=NEW, headers=None, meta=True, mcp_method=True, id_=1):
    h = {'content-type': 'application/json', 'accept': 'application/json, text/event-stream'}
    body_params = dict(params or {})
    if version == NEW:
        h['mcp-protocol-version'] = NEW
        if mcp_method:
            h['mcp-method'] = method
        name = body_params.get('name') or body_params.get('uri')
        if name and method in ('tools/call', 'resources/read', 'skills/get'):
            h['mcp-name'] = name
        if meta:
            body_params['_meta'] = envelope()
    elif version:
        h['mcp-protocol-version'] = version
    h.update(headers or {})
    response = httpx.post(local.base + '/mcp', json={'jsonrpc': '2.0', 'id': id_, 'method': method,
                                                     'params': body_params}, headers=h, timeout=30)
    return response, parse(response)


def parse(response):
    text = response.text
    if 'data:' in text:
        for line in text.splitlines():
            if line.startswith('data:'):
                return json.loads(line[5:])
    try:
        return response.json()
    except ValueError:
        return None


def test_ping(served):
    response = httpx.get(served.base + '/ping')
    assert response.status_code == 200 and response.json()['status'] == 'Healthy'


def test_2026_07_28_discover_tools_and_skills(served):
    response, body = rpc(served, 'server/discover')
    assert response.status_code == 200
    capabilities = body['result']['capabilities']
    assert 'resources' in capabilities and SKILLS in capabilities['extensions']
    assert 'directoryRead' not in json.dumps(capabilities['extensions'][SKILLS]) \
        or capabilities['extensions'][SKILLS].get('directoryRead') in (None, False)
    tools = rpc(served, 'tools/list')[1]['result']
    assert tools['resultType'] == 'complete' and len(tools['tools']) == 13
    listed = rpc(served, 'skills/list')[1]['result']
    assert listed['resultType'] == 'complete' and 'ttlMs' in listed and 'cacheScope' in listed
    skill = listed['skills'][0]
    assert skill['uri'] == SKILL_URI and skill['frontmatter']['name'] == 'aws-service-screener'
    assert skill['resources'][0].keys() >= {'uri', 'digest', 'size'}
    assert any(r['uri'].endswith('references/monitoring-mcp.md') for r in skill['resources'])
    got = rpc(served, 'skills/get', {'uri': SKILL_URI})[1]['result']
    assert got['resultType'] == 'complete' and got['skill']['uri'] == SKILL_URI and 'ttlMs' in got and 'cacheScope' in got
    read = rpc(served, 'resources/read', {'uri': SKILL_URI})[1]['result']
    assert read['resultType'] == 'complete' and read['contents'][0]['mimeType'] == 'text/markdown'
    assert read['contents'][0]['text'].startswith('---') and 'ttlMs' in read and 'cacheScope' in read


def test_2026_07_28_unknown_uri_is_invalid_params(served):
    for method in ('skills/get', 'resources/read'):
        response, body = rpc(served, method, {'uri': 'skill://nope/SKILL.md'})
        assert body['error']['code'] == -32602 and response.status_code == 400


def test_2026_07_28_requires_method_header_and_meta(served):
    response, _ = rpc(served, 'tools/list', mcp_method=False)
    assert response.status_code == 400
    response, _ = rpc(served, 'tools/list', meta=False)
    assert response.status_code == 400


def test_2026_07_28_tool_call_without_session_header(served):
    response, body = rpc(served, 'tools/call', {'name': 'list_accounts', 'arguments': {}})
    assert response.status_code == 200
    result = body['result']
    assert result['isError'] is False and result['structuredContent']['total'] == 2


def test_2025_11_25_tools_work_and_skills_methods_do_not(served):
    session = 'sess-old-1'
    init = {'protocolVersion': OLD, 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '0'}}
    response, body = rpc(served, 'initialize', init, version=None, headers={'mcp-session-id': session})
    assert response.status_code == 200 and body['result']['protocolVersion'] == OLD
    headers = {'mcp-session-id': session}
    assert len(rpc(served, 'tools/list', version=OLD, headers=headers, id_=2)[1]['result']['tools']) == 13
    called = rpc(served, 'tools/call', {'name': 'list_accounts', 'arguments': {}}, version=OLD, headers=headers,
                 id_=3)[1]['result']
    assert called['isError'] is False
    for method, params in (('skills/list', {}), ('skills/get', {'uri': SKILL_URI})):
        response, body = rpc(served, method, params, version=OLD, headers=headers, id_=4)
        assert response.status_code == 200 and body['error']['code'] == -32601
    read = rpc(served, 'resources/read', {'uri': SKILL_URI}, version=OLD, headers=headers, id_=5)[1]['result']
    assert read['contents'][0]['text'].startswith('---')


# ---- audit log ----

def calls(local, expected=1):
    """The mcp_call records; the line is written when the response ends, so wait for it."""
    for _ in range(100):
        if len(local.lines) >= expected:
            break
        time.sleep(0.05)
    return [json.loads(line) for line in local.lines if json.loads(line).get('event') == 'mcp_call']


def test_audit_line_per_call_with_both_session_ids(served):
    rpc(served, 'tools/call', {'name': 'query_findings', 'arguments': {'account_id': ACCOUNT, 'limit': 1}},
        headers={'mcp-session-id': 'mcp-s-1', 'x-amzn-bedrock-agentcore-runtime-session-id': 'rt-s-1',
                 'x-amzn-requestid': 'req-1'})
    rpc(served, 'skills/list')
    rpc(served, 'skills/get', {'uri': SKILL_URI})
    rpc(served, 'resources/read', {'uri': SKILL_URI})
    records = calls(served, 4)
    assert [r['method'] for r in records] == ['tools/call', 'skills/list', 'skills/get', 'resources/read']
    first = records[0]
    assert first['tool'] == 'query_findings' and first['mcp_session_id'] == 'mcp-s-1'
    assert first['runtime_session_id'] == 'rt-s-1' and first['request_id'] == 'req-1'
    assert first['protocol_version'] == NEW and first['params'] == {'account_id': ACCOUNT, 'limit': 1}
    assert first['result_bytes'] > 0 and first['duration_ms'] >= 0
    assert records[1]['uri'] == '' and records[2]['uri'] == SKILL_URI and records[3]['uri'] == SKILL_URI
    assert records[1]['mcp_session_id'] == '' and records[1]['runtime_session_id'] == ''
    assert fid(1) not in served.lines[0] and 'resource' not in served.lines[0].replace('result_bytes', '')


def test_audit_missing_headers_and_error_code(served):
    rpc(served, 'skills/get', {'uri': 'skill://nope/SKILL.md'})
    record = calls(served)[0]
    assert record['error_code'] == -32602 and record['mcp_session_id'] == ''


def test_audit_hashes_cursor_and_entry_id_and_stays_one_line(served):
    value = 'line1\nline2 "quoted" \x1b[31m'
    rpc(served, 'tools/call', {'name': 'get_run', 'arguments': {'run_id': RUN_ID, 'cursor': value}})
    calls(served)
    assert len(served.lines) == 1 and '\n' not in served.lines[0]
    record = json.loads(served.lines[0])
    assert record['params']['cursor'] != value and len(record['params']['cursor']) == 16


def test_audit_params_are_cut_at_2kb():
    view, truncated = audit_params({'arguments': {'text': 'x' * 5000}})
    assert truncated and len(view) == 2048
    record = audit_record({}, {'method': 'tools/call', 'params': {'name': 't', 'arguments': {'text': 'x' * 5000}}},
                          1, 1, None)
    assert record['params_truncated'] is True
    assert json.loads(json.dumps(record))['tool'] == 't'


def test_audit_empty_probe_request_logs_empty_method(served):
    httpx.post(served.base + '/mcp', content=b'', headers={'content-type': 'application/json'})
    assert calls(served)[0]['method'] == ''
