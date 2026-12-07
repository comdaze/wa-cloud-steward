"""DynamoDB and S3 access for the monitoring Lambdas.

Table layouts (design 4.5, 5.3, 5.9):

Runs (pk, sk), GSI ByPlan (plan_id, started_at) on RUN items only
  RUN        pk=<run_id>               sk=RUN
  account    pk=<run_id>               sk=ACCT#<account_id>
  lock       pk=LOCK#<plan_id>         sk=LOCK
  alert sent pk=ALERT#<key>            sk=ALERT     (TTL)
  watchdog   pk=WD#<plan_id>#<type>    sk=WD
  registry   pk=REGISTRY               sk=ACCOUNT#<account_id>
Findings (pk, sk), GSI ByAccount (account_id, finding_id, KEYS_ONLY; replaced by ByAccountV2, INCLUDE),
  GSI ByCheck (check_key, finding_id), all on STATE items only (design phase 2, 3.2)
  state      pk=F#<finding_id>         sk=STATE   (carries check_key = <service>#<check_id>)
  observed   pk=F#<finding_id>         sk=RUN#<run_id>   (TTL 31 days)
Trend (pk, sk)
  point      pk=PLAN#<plan_id>#<scope> sk=RUN#<started_at>#<run_id>  (TTL 365 days)
Plans (plan_id), Exceptions (exception_id)
"""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

from .common import RETENTION_DAYS_DETAIL, RETENTION_DAYS_TREND, epoch_after, iso, utc_now

RUN_SK = 'RUN'
LOCK_SK = 'LOCK'
STATE_SK = 'STATE'
ACCOUNT_INDEX_V1 = 'ByAccount'
ACCOUNT_INDEX_V2 = 'ByAccountV2'
CHECK_INDEX = 'ByCheck'
MAX_PAGE = 200


def check_key(service, check_id):
    """Partition key of the ByCheck index: ``<service>#<check_id>``."""
    return '{}#{}'.format(service, check_id)


def state_item(state):
    """The full STATE item for ``state``: keys plus the derived ``check_key``.

    STATE items are written with a whole-item ``put_item``, so ``check_key`` must be derived here on every
    write or the next write would drop the attribute (and the item would leave the ByCheck index).
    Observation items (``RUN#...``) never carry ``account_id`` or ``check_key``: they stay out of the
    sparse indexes."""
    item = dict(state, pk='F#' + state['finding_id'], sk=STATE_SK)
    if item.get('service') and item.get('check_id'):
        item['check_key'] = check_key(item['service'], item['check_id'])
    return item


def to_plain(value):
    """DynamoDB Decimal -> int/float, recursively."""
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: to_plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_plain(v) for v in value]
    if isinstance(value, set):
        return {to_plain(v) for v in value}
    return value


def to_dynamo(value):
    """float -> Decimal and drop None values (DynamoDB has no float type)."""
    if isinstance(value, float):
        return Decimal(str(value))
    if isinstance(value, dict):
        return {k: to_dynamo(v) for k, v in value.items() if v is not None}
    if isinstance(value, (list, tuple)):
        return [to_dynamo(v) for v in value]
    return value


def _client_error_code(error):
    return getattr(error, 'response', {}).get('Error', {}).get('Code')


class Store:
    def __init__(self, dynamodb=None, s3=None, env=None):
        import boto3
        env = env or os.environ
        self.dynamodb = dynamodb or boto3.resource('dynamodb')
        self.s3 = s3 or boto3.client('s3')
        self.bucket = env.get('BUCKET', '')
        self.plans = self.dynamodb.Table(env.get('PLANS_TABLE', 'plans'))
        # Not named ``runs``: that is the read method of the MCP contract (``runs(plan_id, cursor)``).
        self.runs_table = self.dynamodb.Table(env.get('RUNS_TABLE', 'runs'))
        self.findings = self.dynamodb.Table(env.get('FINDINGS_TABLE', 'findings'))
        self.trend = self.dynamodb.Table(env.get('TREND_TABLE', 'trend'))
        self.exceptions = self.dynamodb.Table(env.get('EXCEPTIONS_TABLE', 'exceptions'))
        # Phase 2 migration step 2b switches this to ByAccountV2 (deploy the index first, then the code).
        self.account_index = env.get('ACCOUNT_STATES_INDEX', ACCOUNT_INDEX_V1)

    # ---- S3 ----
    def put_json(self, key, value):
        self.s3.put_object(Bucket=self.bucket, Key=key, ContentType='application/json',
                           Body=json.dumps(value, ensure_ascii=False, sort_keys=True).encode('utf-8'),
                           ServerSideEncryption='aws:kms' if os.environ.get('KMS_KEY_ARN') else 'AES256',
                           **({'SSEKMSKeyId': os.environ['KMS_KEY_ARN']} if os.environ.get('KMS_KEY_ARN') else {}))

    def put_text(self, key, text, content_type='text/markdown; charset=utf-8'):
        self.s3.put_object(Bucket=self.bucket, Key=key, ContentType=content_type, Body=text.encode('utf-8'),
                           ServerSideEncryption='aws:kms' if os.environ.get('KMS_KEY_ARN') else 'AES256',
                           **({'SSEKMSKeyId': os.environ['KMS_KEY_ARN']} if os.environ.get('KMS_KEY_ARN') else {}))

    def get_bytes(self, key):
        return self.s3.get_object(Bucket=self.bucket, Key=key)['Body'].read()

    def get_json(self, key):
        return json.loads(self.get_bytes(key).decode('utf-8'))

    def exists(self, key):
        try:
            self.s3.head_object(Bucket=self.bucket, Key=key)
            return True
        except Exception as error:
            if _client_error_code(error) in ('404', 'NoSuchKey', 'NotFound'):
                return False
            raise

    # ---- plans and exceptions ----
    def get_plan(self, plan_id):
        item = self.plans.get_item(Key={'plan_id': plan_id}, ConsistentRead=True).get('Item')
        return to_plain(item) if item else None

    def list_plans(self):
        return [to_plain(item) for item in self._scan(self.plans)]

    def list_exceptions(self):
        return [to_plain(item) for item in self._scan(self.exceptions)]

    def put_exception(self, item, expected_status=None):
        kwargs = {}
        if expected_status is None:
            kwargs['ConditionExpression'] = 'attribute_not_exists(exception_id)'
        else:
            kwargs['ConditionExpression'] = '#s = :s'
            kwargs['ExpressionAttributeNames'] = {'#s': 'status'}
            kwargs['ExpressionAttributeValues'] = {':s': expected_status}
        self.exceptions.put_item(Item=to_dynamo(item), **kwargs)

    def get_exception(self, exception_id):
        item = self.exceptions.get_item(Key={'exception_id': exception_id}, ConsistentRead=True).get('Item')
        return to_plain(item) if item else None

    @staticmethod
    def _scan(table, **kwargs):
        response = table.scan(**kwargs)
        items = list(response.get('Items', []))
        while response.get('LastEvaluatedKey'):
            response = table.scan(ExclusiveStartKey=response['LastEvaluatedKey'], **kwargs)
            items.extend(response.get('Items', []))
        return items

    @staticmethod
    def _query(table, **kwargs):
        response = table.query(**kwargs)
        items = list(response.get('Items', []))
        while response.get('LastEvaluatedKey'):
            response = table.query(ExclusiveStartKey=response['LastEvaluatedKey'], **kwargs)
            items.extend(response.get('Items', []))
        return items

    # ---- locks ----
    def acquire_lock(self, plan_id, run_id, expires_at):
        """True if this run now holds the plan lock."""
        from botocore.exceptions import ClientError
        try:
            self.runs_table.put_item(
                Item={'pk': 'LOCK#' + plan_id, 'sk': LOCK_SK, 'run_id': run_id, 'plan_id': plan_id,
                      'acquired_at': iso(utc_now()), 'expires_at': expires_at},
                ConditionExpression='attribute_not_exists(pk)')
            return True
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    def get_lock(self, plan_id):
        item = self.runs_table.get_item(Key={'pk': 'LOCK#' + plan_id, 'sk': LOCK_SK}, ConsistentRead=True).get('Item')
        return to_plain(item) if item else None

    def extend_lock(self, plan_id, run_id, expires_at):
        self.runs_table.update_item(Key={'pk': 'LOCK#' + plan_id, 'sk': LOCK_SK}, UpdateExpression='SET expires_at = :e',
                              ConditionExpression='run_id = :r',
                              ExpressionAttributeValues={':e': expires_at, ':r': run_id})

    def release_lock(self, plan_id, run_id):
        from botocore.exceptions import ClientError
        try:
            self.runs_table.delete_item(Key={'pk': 'LOCK#' + plan_id, 'sk': LOCK_SK},
                                  ConditionExpression='run_id = :r', ExpressionAttributeValues={':r': run_id})
            return True
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    # ---- runs ----
    def put_run(self, run):
        item = dict(run, pk=run['run_id'], sk=RUN_SK, ttl=epoch_after(RETENTION_DAYS_TREND))
        self.runs_table.put_item(Item=to_dynamo(item))

    def get_run(self, run_id):
        item = self.runs_table.get_item(Key={'pk': run_id, 'sk': RUN_SK}, ConsistentRead=True).get('Item')
        return to_plain(item) if item else None

    def update_run(self, run_id, values, condition=None, condition_values=None, condition_names=None):
        """Set attributes on a run; returns False when ``condition`` fails."""
        from botocore.exceptions import ClientError
        names, assignments, attr_values = {}, [], {}
        for index, (key, value) in enumerate(values.items()):
            names['#k{}'.format(index)] = key
            attr_values[':v{}'.format(index)] = to_dynamo(value)
            assignments.append('#k{0} = :v{0}'.format(index))
        kwargs = {'Key': {'pk': run_id, 'sk': RUN_SK}, 'UpdateExpression': 'SET ' + ', '.join(assignments),
                  'ExpressionAttributeNames': names, 'ExpressionAttributeValues': attr_values,
                  'ReturnValues': 'ALL_NEW'}
        if condition:
            kwargs['ConditionExpression'] = condition
            attr_values.update(condition_values or {})
            names.update(condition_names or {})
        try:
            return to_plain(self.runs_table.update_item(**kwargs)['Attributes'])
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    def increment_run(self, run_id, field):
        response = self.runs_table.update_item(
            Key={'pk': run_id, 'sk': RUN_SK}, UpdateExpression='ADD #f :one',
            ExpressionAttributeNames={'#f': field}, ExpressionAttributeValues={':one': 1},
            ReturnValues='ALL_NEW')
        return to_plain(response['Attributes'])

    def runs_for_plan(self, plan_id, limit=10):
        """Latest RUN items of a plan, newest first."""
        from boto3.dynamodb.conditions import Key
        response = self.runs_table.query(IndexName='ByPlan', KeyConditionExpression=Key('plan_id').eq(plan_id),
                                   ScanIndexForward=False, Limit=limit)
        return [to_plain(item) for item in response.get('Items', [])]

    def put_account_result(self, run_id, account_id, value):
        """Conditional: the first writer (ingest or finalizer) wins. Returns False if present."""
        from botocore.exceptions import ClientError
        item = dict(value, pk=run_id, sk='ACCT#' + account_id, account_id=account_id,
                    ttl=epoch_after(RETENTION_DAYS_TREND))
        try:
            self.runs_table.put_item(Item=to_dynamo(item), ConditionExpression='attribute_not_exists(pk)')
            return True
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    def account_results(self, run_id):
        from boto3.dynamodb.conditions import Key
        items = self._query(self.runs_table, KeyConditionExpression=Key('pk').eq(run_id) & Key('sk').begins_with('ACCT#'),
                            ConsistentRead=True)
        return {item['account_id']: to_plain(item) for item in items}

    # ---- alert dedupe and watchdog state ----
    def claim_alert(self, key):
        """True the first time a key is claimed (idempotent sends)."""
        from botocore.exceptions import ClientError
        try:
            self.runs_table.put_item(Item={'pk': 'ALERT#' + key, 'sk': 'ALERT', 'at': iso(utc_now()),
                                     'ttl': epoch_after(RETENTION_DAYS_DETAIL)},
                               ConditionExpression='attribute_not_exists(pk)')
            return True
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    def release_alert(self, key):
        self.runs_table.delete_item(Key={'pk': 'ALERT#' + key, 'sk': 'ALERT'})

    def get_watch(self, plan_id, kind):
        item = self.runs_table.get_item(Key={'pk': 'WD#{}#{}'.format(plan_id, kind), 'sk': 'WD'}).get('Item')
        return to_plain(item) if item else None

    def set_watch(self, plan_id, kind, value):
        self.runs_table.put_item(Item=to_dynamo(dict(value, pk='WD#{}#{}'.format(plan_id, kind), sk='WD')))

    def clear_watch(self, plan_id, kind):
        self.runs_table.delete_item(Key={'pk': 'WD#{}#{}'.format(plan_id, kind), 'sk': 'WD'})

    # ---- account registry ----
    def registry(self):
        from boto3.dynamodb.conditions import Key
        items = self._query(self.runs_table, KeyConditionExpression=Key('pk').eq('REGISTRY'))
        return {item['account_id']: to_plain(item) for item in items}

    def touch_registry(self, account_id, values):
        """Set fields on a registry entry, keeping the others (coverage_hash, left_org)."""
        names, assignments, attr_values = {'#a': 'account_id'}, ['#a = :a'], {':a': account_id}
        for index, (key, value) in enumerate(values.items()):
            names['#k{}'.format(index)] = key
            attr_values[':v{}'.format(index)] = to_dynamo(value)
            assignments.append('#k{0} = :v{0}'.format(index))
        self.runs_table.update_item(Key={'pk': 'REGISTRY', 'sk': 'ACCOUNT#' + account_id},
                              UpdateExpression='SET ' + ', '.join(assignments),
                              ExpressionAttributeNames=names, ExpressionAttributeValues=attr_values)

    def put_registry(self, account_id, value):
        self.runs_table.put_item(Item=to_dynamo(dict(value, pk='REGISTRY', sk='ACCOUNT#' + account_id,
                                               account_id=account_id)))

    # ---- findings ----
    def account_states(self, account_id):
        from boto3.dynamodb.conditions import Key
        items = self._query(self.findings, IndexName=self.account_index,
                            KeyConditionExpression=Key('account_id').eq(account_id))
        keys = [{'pk': item['pk'], 'sk': STATE_SK} for item in items]
        # The GSI projects only keys and filter fields; read the full items.
        states = {}
        for start in range(0, len(keys), 100):
            request = {self.findings.name: {'Keys': keys[start:start + 100], 'ConsistentRead': True}}
            while request:
                response = self.dynamodb.batch_get_item(RequestItems=request)
                for item in response.get('Responses', {}).get(self.findings.name, []):
                    plain = to_plain(item)
                    states[plain['finding_id']] = plain
                request = response.get('UnprocessedKeys') or None
        return states

    def write_state(self, state):
        """Conditional on order: never overwrite a state observed by a later run.

        Returns False when a later run already applied (the caller then keeps
        only the observation)."""
        from botocore.exceptions import ClientError
        item = state_item(state)
        try:
            self.findings.put_item(
                Item=to_dynamo(item),
                ConditionExpression='attribute_not_exists(pk) OR attribute_not_exists(last_observed_started_at) '
                                    'OR last_observed_started_at <= :s',
                ExpressionAttributeValues={':s': state['last_observed_started_at']})
            return True
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    def write_scope_change(self, state):
        """Out-of-scope updates (5.5) do not move last_observed_started_at."""
        self.findings.put_item(Item=to_dynamo(state_item(state)))

    def write_states(self, states, workers=16):
        if not states:
            return []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(self.write_state, states))

    def write_observations(self, observations, run_started_at):
        ttl = epoch_after(RETENTION_DAYS_DETAIL)
        with self.findings.batch_writer(overwrite_by_pkeys=['pk', 'sk']) as writer:
            for observation in observations:
                writer.put_item(Item=to_dynamo(dict(
                    observation, pk='F#' + observation['finding_id'], sk='RUN#' + observation['run_id'],
                    run_started_at=run_started_at, ttl=ttl)))

    # ---- trend ----
    def put_trend_point(self, plan_id, scope, started_at, run_id, value):
        item = dict(value, pk='PLAN#{}#{}'.format(plan_id, scope), sk='RUN#{}#{}'.format(started_at, run_id),
                    plan_id=plan_id, scope=scope, started_at=started_at, run_id=run_id,
                    ttl=epoch_after(RETENTION_DAYS_TREND))
        self.trend.put_item(Item=to_dynamo(item))

    def latest_trend_point(self, plan_id, scope, before_sk=None, successful_only=False):
        from boto3.dynamodb.conditions import Key
        condition = Key('pk').eq('PLAN#{}#{}'.format(plan_id, scope))
        if before_sk:
            condition = condition & Key('sk').lt(before_sk)
        response = self.trend.query(KeyConditionExpression=condition, ScanIndexForward=False,
                                    Limit=10 if successful_only else 1)
        for item in response.get('Items', []):
            item = to_plain(item)
            if not successful_only or not item.get('partial'):
                return item
        return None

    # ---- read API for the MCP server (design phase 2, 3.2) ----
    # Cursors here are raw DynamoDB keys (dicts); the MCP layer signs and encodes them (4.2).
    FINDING_FIELDS = ('finding_id', 'account_id', 'region', 'service', 'check_id', 'resource', 'severity',
                      'status', 'first_seen_at', 'last_seen_at', 'resolved_at')

    @classmethod
    def _finding_row(cls, item):
        return {name: to_plain(item[name]) for name in cls.FINDING_FIELDS if name in item}

    def _query_findings_index(self, index, key_name, key_value, filters, cursor, limit):
        """Page through a sparse GSI of STATE items.

        ``filters`` may hold ``status``, ``severity``, ``region`` (and ``account_id`` for ByCheck); they are
        applied as a FilterExpression. DynamoDB applies ``Limit`` before the filter, so this loops until
        ``limit`` rows are collected or the index is exhausted. When the page is cut inside a DynamoDB
        page the cursor is the index key of the last returned row."""
        from boto3.dynamodb.conditions import Attr, Key
        limit = max(1, min(int(limit or 50), MAX_PAGE))
        condition = None
        for name in ('status', 'severity', 'region', 'account_id'):
            value = (filters or {}).get(name)
            if value is None or (name == 'account_id' and key_name == 'account_id'):
                continue
            part = Attr(name).eq(value)
            condition = part if condition is None else condition & part
        kwargs = {'IndexName': index, 'KeyConditionExpression': Key(key_name).eq(key_value), 'Limit': limit}
        if condition is not None:
            kwargs['FilterExpression'] = condition
        start, rows, last_key = cursor, [], None
        while True:
            if start:
                kwargs['ExclusiveStartKey'] = start
            response = self.findings.query(**kwargs)
            rows.extend(response.get('Items', []))
            last_key = response.get('LastEvaluatedKey')
            if len(rows) >= limit or not last_key:
                break
            start = last_key
        if len(rows) > limit:
            rows = rows[:limit]
            last = rows[-1]
            last_key = {'pk': last['pk'], 'sk': last['sk'], key_name: last[key_name],
                        'finding_id': last['finding_id']}
        return {'items': [self._finding_row(item) for item in rows], 'cursor': to_plain(last_key) if last_key else None}

    def findings_by_account(self, account_id, filters=None, cursor=None, limit=50):
        """Findings of one account from ``ByAccountV2``, ordered by ``finding_id``.

        Returns ``{'items': [row, ...], 'cursor': <DynamoDB key dict> | None}``. ``row`` has
        ``finding_id, account_id, region, service, check_id, resource, severity, status, first_seen_at,
        last_seen_at`` (``resolved_at`` when set). ``filters``: ``status``, ``severity``, ``region``.
        ``cursor`` is the previous return's ``cursor`` (None for the first page); ``limit`` is 1..200."""
        return self._query_findings_index(ACCOUNT_INDEX_V2, 'account_id', account_id, filters, cursor, limit)

    def findings_by_check(self, service, check_id, filters=None, cursor=None, limit=50):
        """Findings of one check across accounts from ``ByCheck``, ordered by ``finding_id``.

        Same return shape as ``findings_by_account``. ``filters``: ``account_id``, ``status``, ``severity``,
        ``region``. Needs ``check_key`` on the STATE items (run ``scripts/backfill_check_key.py`` first)."""
        return self._query_findings_index(CHECK_INDEX, 'check_key', check_key(service, check_id), filters,
                                          cursor, limit)

    def observations(self, finding_id):
        """One finding's current state and its observations (kept 31 days).

        Returns ``{'state': <STATE item without pk/sk> | None, 'observations': [...]}``. Each observation has
        ``run_id, outcome, applied, run_started_at`` and optionally ``reason``; newest first."""
        from boto3.dynamodb.conditions import Key
        items = self._query(self.findings, KeyConditionExpression=Key('pk').eq('F#' + finding_id))
        state, observed = None, []
        for item in items:
            plain = to_plain(item)
            if plain['sk'] == STATE_SK:
                state = {k: v for k, v in plain.items() if k not in ('pk', 'sk', 'ttl')}
            elif plain['sk'].startswith('RUN#'):
                observed.append({k: plain[k] for k in ('run_id', 'outcome', 'applied', 'reason', 'run_started_at')
                                 if k in plain})
        observed.sort(key=lambda row: (row.get('run_started_at') or '', row.get('run_id') or ''), reverse=True)
        return {'state': state, 'observations': observed}

    def trend_points(self, plan_id, scope, since=None, until=None):
        """Trend points of ``(plan_id, scope)`` with ``since <= started_at <= until``, oldest first.

        ``since``/``until`` are ISO strings as written by ``common.iso`` (or None for open ends). Returns a
        list of points: ``started_at, run_id, status, partial, accounts, counts, annotations`` and the
        scanner/catalog/account-set metadata (``ttl`` and key attributes removed)."""
        from boto3.dynamodb.conditions import Key
        condition = Key('pk').eq('PLAN#{}#{}'.format(plan_id, scope))
        low = 'RUN#' + since if since else 'RUN#'
        high = 'RUN#' + until + '~' if until else 'RUN#~'
        items = self._query(self.trend, KeyConditionExpression=condition & Key('sk').between(low, high))
        return [{k: v for k, v in to_plain(item).items() if k not in ('pk', 'sk', 'ttl')} for item in items]

    def runs(self, plan_id, cursor=None, limit=50):
        """RUN items of a plan from ``ByPlan``, newest first.

        Returns ``{'items': [RUN item without pk/sk/ttl and without the embedded plan], 'cursor': key | None}``.
        Items carry ``run_id, plan_id, status, started_at, completed_at, accounts_total, accounts_ingested,
        accounts_failed, scanner_git_ref, wa_catalog, totals`` among others."""
        from boto3.dynamodb.conditions import Key
        limit = max(1, min(int(limit or 50), MAX_PAGE))
        kwargs = {'IndexName': 'ByPlan', 'KeyConditionExpression': Key('plan_id').eq(plan_id),
                  'ScanIndexForward': False, 'Limit': limit}
        if cursor:
            kwargs['ExclusiveStartKey'] = cursor
        response = self.runs_table.query(**kwargs)
        items = [{k: v for k, v in to_plain(item).items() if k not in ('pk', 'sk', 'ttl', 'plan')}
                 for item in response.get('Items', [])]
        last_key = response.get('LastEvaluatedKey')
        return {'items': items, 'cursor': to_plain(last_key) if last_key else None}
