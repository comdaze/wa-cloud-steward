"""Design 11.1 "paging": byte limit, signed cursors, rotation; and "read only" (AST)."""

import ast
import json
from pathlib import Path

import pytest
from mcp_helpers import ACCOUNT, MCP_DIR, PLAN, Clock, Mcp, fid, put_reports, state
from mcp_helpers import aws, codec, make_server, mcp, now, seeded  # noqa: F401  (fixtures)

from cursor import CURSOR_TTL_SECONDS, CursorCodec, SecretsManagerKeys, StaticKeys, key_id


def fill(store, count):
    for n in range(100, 100 + count):
        assert store.write_state(state(fid(n), resource='resource-' + 'x' * 200))


def test_result_is_cut_at_the_byte_limit_with_a_cursor(mcp, seeded, monkeypatch):
    fill(seeded, 60)
    monkeypatch.setenv('MAX_RESULT_BYTES', '8000')
    seen, cursor, pages = [], None, 0
    while True:
        args = {'account_id': ACCOUNT, 'limit': 200}
        if cursor:
            args['cursor'] = cursor
        result = mcp.call('query_findings', **args)
        assert not result.is_error
        data = result.structured_content
        assert len(json.dumps(data, separators=(',', ':'), ensure_ascii=False)) <= 8000
        seen.extend(row['finding_id'] for row in data['findings'])
        pages += 1
        cursor = data['next_cursor']
        if not cursor:
            break
    assert pages > 3 and len(seen) == len(set(seen)) == 63  # 3 seeded for ACCOUNT + 60, no gap, no repeat
    assert seen == sorted(seen)


def test_default_limit_is_50_and_max_200(mcp, seeded):
    fill(seeded, 60)
    assert len(mcp.data('list_runs', plan_id=PLAN)['runs']) == 3
    page = mcp.data('query_findings', account_id=ACCOUNT, limit=200)
    assert len(page['findings']) == 63 or page['next_cursor']
    assert len(mcp.data('query_findings', account_id=ACCOUNT)['findings']) == 50


def test_offset_cursor_pages_accounts(mcp):
    first = mcp.data('list_accounts', limit=1)
    assert len(first['accounts']) == 1 and first['next_cursor']
    second = mcp.data('list_accounts', limit=1, cursor=first['next_cursor'])
    assert second['accounts'][0]['account_id'] != first['accounts'][0]['account_id'] and not second['next_cursor']


def test_tampered_cursor_is_rejected(mcp, seeded):
    fill(seeded, 5)
    cursor = mcp.data('query_findings', account_id=ACCOUNT, limit=1)['next_cursor']
    body, signature = cursor.split('.')
    flipped = body[:-2] + ('AA' if not body.endswith('AA') else 'BB')
    for bad in (flipped + '.' + signature, body + '.' + signature[:-2] + 'AA', 'garbage', body, ''):
        if bad == '':
            continue
        assert mcp.call('query_findings', account_id=ACCOUNT, limit=1, cursor=bad).is_error


def test_cursor_is_bound_to_its_query(mcp, seeded):
    fill(seeded, 5)
    cursor = mcp.data('query_findings', account_id=ACCOUNT, limit=1)['next_cursor']
    assert mcp.call('query_findings', account_id=ACCOUNT, limit=1, severity='H', cursor=cursor).is_error
    assert mcp.call('query_findings', account_id='210987654321', limit=1, cursor=cursor).is_error
    assert not mcp.call('query_findings', account_id=ACCOUNT, limit=2, cursor=cursor).is_error  # limit may change


def test_expired_cursor(seeded, make_server, codec):
    clock = Clock(1_000_000)
    codec.clock = clock
    token = codec.encode('t', {'a': 1}, {'o': 3})
    assert codec.decode(token, 't', {'a': 1}) == {'o': 3}
    clock.value += CURSOR_TTL_SECONDS + 1
    from common import ToolFailure
    with pytest.raises(ToolFailure, match='expired'):
        codec.decode(token, 't', {'a': 1})


def test_unknown_kid_is_rejected():
    from common import ToolFailure
    a, b = CursorCodec(StaticKeys(b'a' * 32)), CursorCodec(StaticKeys(b'b' * 32))
    token = a.encode('t', {}, {'o': 1})
    with pytest.raises(ToolFailure, match='unknown key'):
        b.decode(token, 't', {})


class FakeSecrets:
    """Secrets Manager with a rotation: AWSCURRENT and AWSPREVIOUS."""

    def __init__(self, current, previous=None):
        self.current, self.previous, self.calls = current, previous, 0

    def get_secret_value(self, SecretId, VersionStage):
        self.calls += 1
        value = self.current if VersionStage == 'AWSCURRENT' else self.previous
        if value is None:
            error = Exception('missing')
            error.response = {'Error': {'Code': 'ResourceNotFoundException'}}
            raise error
        return {'SecretString': value}


def test_rotation_keeps_old_cursors_valid_inside_the_window():
    clock = Clock(1000.0)
    secrets = FakeSecrets('key-one-' + 'x' * 24)
    keys = SecretsManagerKeys('s', secrets, clock=lambda: clock.value)
    codec = CursorCodec(keys, clock=clock)
    old = codec.encode('t', {}, {'o': 1})
    secrets.current, secrets.previous = 'key-two-' + 'y' * 24, 'key-one-' + 'x' * 24
    assert codec.decode(old, 't', {}) == {'o': 1}  # cached keys: still the first key
    clock.value += 301  # cache expired: reloaded, AWSPREVIOUS now holds the old key
    assert codec.decode(old, 't', {}) == {'o': 1}
    assert key_id(b'key-two-' + b'y' * 24) in codec.keys.load()[1]
    new = codec.encode('t', {}, {'o': 2})
    assert new != old and codec.decode(new, 't', {}) == {'o': 2}


def test_key_cache_is_five_minutes():
    clock = Clock(0.0)
    secrets = FakeSecrets('k' * 32)
    keys = SecretsManagerKeys('s', secrets, clock=lambda: clock.value)
    keys.load()
    first = secrets.calls
    keys.load()
    assert secrets.calls == first
    clock.value = 301
    keys.load()
    assert secrets.calls > first


def test_server_does_not_start_without_the_key(seeded):
    from cursor import CursorKeyUnavailable
    from server import create_server

    class Broken:
        def get_secret_value(self, **kwargs):
            raise RuntimeError('denied')
    codec = CursorCodec(SecretsManagerKeys('s', Broken()))
    with pytest.raises(CursorKeyUnavailable):
        create_server(seeded, codec)


def test_report_pages_are_cut_and_chained(mcp, seeded, monkeypatch):
    put_reports(seeded, resources=300)
    monkeypatch.setenv('MAX_RESULT_BYTES', '6000')
    seen, cursor = 0, None
    while True:
        args = {'run_id': '20261201T000000000000Z-0123abcd', 'account_id': ACCOUNT, 'entry_id': 'R-001'}
        if cursor:
            args['cursor'] = cursor
        data = mcp.data('read_remediation_report', **args)
        assert len(json.dumps(data, separators=(',', ':'), ensure_ascii=False)) <= 7000
        seen += len(data['affected_resources'])
        cursor = data['next_cursor']
        if not cursor:
            break
    assert seen == 300


# ---- read only (design 11.1) ----

WRITE_CALLS = {'put_item', 'update_item', 'delete_item', 'batch_write_item', 'put_object', 'delete_object',
               'delete_objects', 'copy_object', 'put_secret_value', 'create_secret', 'invoke', 'start_execution',
               'transact_write_items', 'batch_writer', 'create_multipart_upload'}
SERVER_FILES = [p for p in list(MCP_DIR.glob('*.py')) + list((MCP_DIR / 'tools').glob('*.py'))
                if p.name != 'build.py']


@pytest.mark.parametrize('path', SERVER_FILES, ids=lambda p: p.name)
def test_server_code_has_no_subprocess_and_no_write_calls(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {a.name.split('.')[0] for a in node.names} & {'subprocess', 'os_system'}
        if isinstance(node, ast.ImportFrom):
            assert (node.module or '').split('.')[0] != 'subprocess'
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, 'id', '')
            assert name not in WRITE_CALLS, '{}: {}'.format(path.name, name)
            assert name not in ('system', 'popen', 'exec', 'eval')


def test_tools_use_only_store_read_methods():
    """The tools never touch the table or bucket handles, only the Store read API."""
    allowed = {'registry', 'latest_trend_point', 'trend_points', 'findings_by_account', 'findings_by_check',
               'observations', 'runs', 'get_run', 'account_results', 'list_exceptions', 'get_bytes'}
    used = set()
    for path in (MCP_DIR / 'tools').glob('*.py'):
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute) \
                    and node.value.attr == 'store':
                used.add(node.attr)
    assert used <= allowed, used - allowed
