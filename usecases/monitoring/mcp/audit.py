"""Server-side audit log (design 7.1): one JSON line per MCP call, never the result.

An ASGI middleware parses the JSON-RPC request, forwards it unchanged, measures the response and writes
the line when the response is complete. ``json.dumps`` escapes newlines and control characters, so a value
cannot forge a second log line. ``cursor`` and ``entry_id`` are logged as the first 16 hex characters of
their SHA-256, long parameter objects are cut at 2 KB (``params_truncated``).
"""

import hashlib
import json
import time

from monitor.common import iso, utc_now

PARAMS_LIMIT = 2048
HASHED = ('cursor', 'entry_id')
BODY_LIMIT = 1024 * 1024
META_VERSION = 'io.modelcontextprotocol/protocolVersion'
RESPONSE_CAPTURE = 16 * 1024


def _hash(value):
    return hashlib.sha256(str(value).encode('utf-8')).hexdigest()[:16]


def audit_params(params):
    """The loggable view of JSON-RPC ``params`` and whether it was cut."""
    if not isinstance(params, dict):
        return {}, False
    view = params.get('arguments') if isinstance(params.get('arguments'), dict) else \
        {k: v for k, v in params.items() if k not in ('_meta', 'name', 'uri')}
    view = {k: (_hash(v) if k in HASHED and v is not None else v) for k, v in view.items()}
    text = json.dumps(view, sort_keys=True, default=str)
    if len(text) > PARAMS_LIMIT:
        return text[:PARAMS_LIMIT], True
    return view, False


def _protocol_version(headers, message):
    params = message.get('params') if isinstance(message.get('params'), dict) else {}
    meta = params.get('_meta') if isinstance(params.get('_meta'), dict) else {}
    return headers.get('mcp-protocol-version') or meta.get(META_VERSION) or params.get('protocolVersion') or ''


def audit_record(headers, message, result_bytes, duration_ms, error_code):
    """Build the log record (a dict) for one JSON-RPC message."""
    params = message.get('params') if isinstance(message.get('params'), dict) else {}
    view, truncated = audit_params(params)
    method = message.get('method') if isinstance(message.get('method'), str) else ''
    record = {
        'event': 'mcp_call', 'ts': iso(utc_now()), 'request_id': headers.get('x-amzn-requestid', ''),
        'protocol_version': _protocol_version(headers, message),
        'mcp_session_id': headers.get('mcp-session-id', ''),
        'runtime_session_id': headers.get('x-amzn-bedrock-agentcore-runtime-session-id', ''),
        'method': method, 'tool': str(params.get('name', '')) if method == 'tools/call' else '',
        'uri': str(params.get('uri', '')) if method in ('skills/get', 'resources/read') else '',
        'params': view, 'result_bytes': result_bytes, 'duration_ms': duration_ms, 'error_code': error_code,
    }
    if truncated:
        record['params_truncated'] = True
    return record


def _error_code(body):
    """JSON-RPC error code in a small JSON or SSE response, else None."""
    try:
        text = body.decode('utf-8')
        if 'data:' in text:
            lines = [line[5:].strip() for line in text.splitlines() if line.startswith('data:')]
            text = lines[0] if lines else ''
        parsed = json.loads(text)
    except ValueError:
        return None
    if isinstance(parsed, dict) and isinstance(parsed.get('error'), dict):
        return parsed['error'].get('code')
    return None


def emit(line):
    print(line, flush=True)


class AuditMiddleware:
    """ASGI middleware for the MCP endpoint. ``sink`` receives each JSON line (default: stdout)."""

    def __init__(self, app, sink=emit, path='/mcp'):
        self.app, self.sink, self.path = app, sink, path

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope.get('method') != 'POST' or scope.get('path') != self.path:
            return await self.app(scope, receive, send)
        headers = {k.decode('latin-1').lower(): v.decode('latin-1') for k, v in scope.get('headers') or []}
        started = time.monotonic()
        body, more = b'', True
        while more and len(body) <= BODY_LIMIT:
            event = await receive()
            if event['type'] != 'http.request':
                break
            body += event.get('body', b'')
            more = event.get('more_body', False)
        replay = [{'type': 'http.request', 'body': body, 'more_body': False}]
        if more:  # larger than the parse limit: pass it through untouched, log what we know
            replay = None

        async def replay_receive():
            if replay:
                return replay.pop(0)
            return await receive()

        state = {'bytes': 0, 'head': b''}

        async def counting_send(message):
            if message['type'] == 'http.response.body':
                chunk = message.get('body', b'')
                state['bytes'] += len(chunk)
                if len(state['head']) < RESPONSE_CAPTURE:
                    state['head'] += chunk[:RESPONSE_CAPTURE]
            await send(message)

        try:
            await self.app(scope, replay_receive if replay is not None else receive, counting_send)
        finally:
            self._log(headers, body, state, started)

    def _log(self, headers, body, state, started):
        try:
            try:
                parsed = json.loads(body.decode('utf-8')) if body else {}
            except ValueError:
                parsed = {}
            messages = parsed if isinstance(parsed, list) else [parsed]
            error_code = _error_code(state['head']) if state['bytes'] <= RESPONSE_CAPTURE else None
            duration = int((time.monotonic() - started) * 1000)
            for message in messages or [{}]:
                record = audit_record(headers, message if isinstance(message, dict) else {}, state['bytes'],
                                      duration, error_code)
                self.sink(json.dumps(record, sort_keys=True, default=str))
        except Exception as error:  # an audit failure must not break the call
            self.sink(json.dumps({'event': 'audit_error', 'error': type(error).__name__}))
