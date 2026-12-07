"""Append-only audit records (design 7), shared by the portal and the audit Lambdas.

Only boto3 and the standard library: the Lambdas ship this single file.

Audit table: PK ``DAY#<yyyy-mm-dd>``, SK ``<time>#<event_id>#<phase>``, GSI ByActor
(``actor``, ``time``), GSI BySession (``mcp_session_id``, ``time``). Records are never
updated; one operation writes ``intent`` then ``result`` (and ``reconcile`` when a
result never arrived).
"""

import base64
import gzip
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

RETENTION_DAYS = 365
RECONCILE_AFTER = timedelta(minutes=15)
# Read-type events only write an ``intent`` (design 7.1) and are never reconciled.
READ_EVENTS = ('report_download', 'export')
PHASES = ('intent', 'result', 'reconcile')


def utc_now():
    return datetime.now(timezone.utc)


def iso(value):
    return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def parse_iso(text):
    return datetime.fromisoformat(text.replace('Z', '+00:00')).astimezone(timezone.utc)


def new_event_id():
    return uuid.uuid4().hex


def _clean(value):
    """Drop None and empty strings (DynamoDB index keys cannot be empty) and floats -> Decimal."""
    if isinstance(value, float):
        return Decimal(str(value))
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if v is not None and v != ''}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    return value


def build_record(event, phase, event_id, actor=None, target=None, result=None, details=None, now=None, **extra):
    """The Audit item for one phase of one event."""
    if phase not in PHASES:
        raise ValueError('unknown phase {}'.format(phase))
    now = now or utc_now()
    stamp = iso(now)
    item = {
        'pk': 'DAY#' + stamp[:10], 'sk': '{}#{}#{}'.format(stamp, event_id, phase), 'time': stamp,
        'event': event, 'event_id': event_id, 'phase': phase, 'actor': actor, 'target': target,
        'result': result, 'details': details, 'ttl': int((now + timedelta(days=RETENTION_DAYS)).timestamp()),
    }
    item.update(extra)
    return _clean(item)


def put_record(table, record):
    """Conditional put: never overwrites. Returns False when the record already exists."""
    try:
        table.put_item(Item=record, ConditionExpression='attribute_not_exists(pk)')
        return True
    except Exception as error:
        if getattr(error, 'response', {}).get('Error', {}).get('Code') == 'ConditionalCheckFailedException':
            return False
        raise


def to_plain(value):
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: to_plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [to_plain(v) for v in value]
    return value


def query_day(table, day, limit=None, start_key=None, newest_first=True):
    """One DAY partition; returns (items, last_evaluated_key)."""
    from boto3.dynamodb.conditions import Key
    kwargs = {'KeyConditionExpression': Key('pk').eq('DAY#' + day), 'ScanIndexForward': not newest_first}
    if limit:
        kwargs['Limit'] = limit
    if start_key:
        kwargs['ExclusiveStartKey'] = start_key
    response = table.query(**kwargs)
    return [to_plain(i) for i in response.get('Items', [])], response.get('LastEvaluatedKey')


def query_index(table, index, key_name, key_value, since=None, until=None, limit=50, start_key=None):
    from boto3.dynamodb.conditions import Key
    condition = Key(key_name).eq(key_value)
    if since and until:
        condition = condition & Key('time').between(since, until)
    elif since:
        condition = condition & Key('time').gte(since)
    elif until:
        condition = condition & Key('time').lte(until)
    kwargs = {'IndexName': index, 'KeyConditionExpression': condition, 'ScanIndexForward': False, 'Limit': limit}
    if start_key:
        kwargs['ExclusiveStartKey'] = start_key
    response = table.query(**kwargs)
    return [to_plain(i) for i in response.get('Items', [])], response.get('LastEvaluatedKey')


# ---- reconciliation (design 7.1) ----

def reconcile(table, now=None, days=2):
    """Append a ``reconcile`` record for write events with an ``intent`` but no ``result`` after 15 minutes."""
    now = now or utc_now()
    by_event = {}
    for offset in range(days):
        day = iso(now - timedelta(days=offset))[:10]
        start = None
        while True:
            items, start = query_day(table, day, start_key=start)
            for item in items:
                if item.get('event_id') and item.get('actor') != 'system' and 'event_id' in item:
                    by_event.setdefault(item['event_id'], {})[item['phase']] = item
            if not start:
                break
    written = 0
    for event_id, phases in by_event.items():
        intent = phases.get('intent')
        if not intent or 'result' in phases or 'reconcile' in phases or intent['event'] in READ_EVENTS:
            continue
        if now - parse_iso(intent['time']) < RECONCILE_AFTER:
            continue
        record = build_record(intent['event'], 'reconcile', event_id, actor=intent.get('actor'),
                              target=intent.get('target'), result='unknown', now=now, unknown_result=True,
                              details={'note': 'result record missing after 15 minutes'})
        written += bool(put_record(table, record))
    return written


# ---- MCP audit ingest (design 7.2) ----

def _find(value, key):
    """First value stored under ``key`` anywhere in a nested JSON structure."""
    if isinstance(value, dict):
        if key in value and value[key]:
            return value[key]
        for child in value.values():
            found = _find(child, key)
            if found:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _find(child, key)
            if found:
                return found
    return None


def parse_cloudtrail(body):
    """AgentCore Runtime data events of a (gzipped) CloudTrail log file -> list of call dicts."""
    if body[:2] == b'\x1f\x8b':
        body = gzip.decompress(body)
    calls = []
    for record in json.loads(body.decode('utf-8')).get('Records', []):
        session_id = _find(record, 'mcpSessionId') or _find(record, 'mcp-session-id')
        if 'bedrock-agentcore' not in str(record.get('eventSource', '')) or not session_id:
            continue
        identity = record.get('userIdentity') or {}
        calls.append({
            'event_id': 'ct-' + str(record.get('eventID') or hashlib.sha256(
                json.dumps(record, sort_keys=True).encode()).hexdigest()[:32]),
            'time': record.get('eventTime'), 'actor': identity.get('arn') or identity.get('principalId'),
            'mcp_session_id': str(session_id), 'status': record.get('errorCode') or 'ok',
            'source_ip': record.get('sourceIPAddress'), 'source': 'cloudtrail'})
    return calls


def parse_runtime_logs(payload):
    """CloudWatch Logs subscription payload -> list of call dicts (tool name and arguments)."""
    data = json.loads(gzip.decompress(base64.b64decode(payload['awslogs']['data'])).decode('utf-8'))
    calls = []
    for entry in data.get('logEvents', []):
        try:
            message = json.loads(entry['message'])
        except (ValueError, TypeError):
            continue
        session_id = message.get('mcp-session-id') or message.get('mcp_session_id')
        if not session_id:
            continue
        stamp = datetime.fromtimestamp(entry['timestamp'] / 1000, timezone.utc)
        calls.append({
            'event_id': 'log-' + str(entry.get('id') or hashlib.sha256(entry['message'].encode()).hexdigest()[:32]),
            'time': iso(stamp), 'mcp_session_id': str(session_id), 'source': 'runtime_log',
            'method': message.get('method'), 'tool': message.get('tool') or message.get('tool_name'),
            'arguments': message.get('arguments') or message.get('params')})
    return calls


def ingest_calls(table, calls, now=None):
    written = 0
    for call in calls:
        when = parse_iso(call['time']) if call.get('time') else (now or utc_now())
        extra = {k: v for k, v in call.items() if k in ('mcp_session_id', 'source', 'status', 'source_ip', 'method', 'tool')}
        record = build_record('mcp_call', 'result', call['event_id'], actor=call.get('actor'), result=call.get('status', 'ok'),
                              details={'arguments': call['arguments']} if call.get('arguments') else None,
                              now=when, **extra)
        written += bool(put_record(table, record))
    return written


def ingest_status(table, ok, error=None, now=None):
    """Heartbeat record the audit page reads to decide 'audit data incomplete'."""
    record = build_record('ingest_status', 'result', new_event_id(), actor='system', result='ok' if ok else 'failed',
                          details={'error': error} if error else None, now=now)
    put_record(table, record)

