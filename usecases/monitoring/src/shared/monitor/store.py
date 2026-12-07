"""DynamoDB and S3 access for the monitoring Lambdas.

Table layouts (design 4.5, 5.3, 5.9):

Runs (pk, sk), GSI ByPlan (plan_id, started_at) on RUN items only
  RUN        pk=<run_id>               sk=RUN
  account    pk=<run_id>               sk=ACCT#<account_id>
  lock       pk=LOCK#<plan_id>         sk=LOCK
  alert sent pk=ALERT#<key>            sk=ALERT     (TTL)
  watchdog   pk=WD#<plan_id>#<type>    sk=WD
  registry   pk=REGISTRY               sk=ACCOUNT#<account_id>
Findings (pk, sk), GSI ByAccount (account_id, finding_id) on STATE items only
  state      pk=F#<finding_id>         sk=STATE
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
        self.runs = self.dynamodb.Table(env.get('RUNS_TABLE', 'runs'))
        self.findings = self.dynamodb.Table(env.get('FINDINGS_TABLE', 'findings'))
        self.trend = self.dynamodb.Table(env.get('TREND_TABLE', 'trend'))
        self.exceptions = self.dynamodb.Table(env.get('EXCEPTIONS_TABLE', 'exceptions'))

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
            self.runs.put_item(
                Item={'pk': 'LOCK#' + plan_id, 'sk': LOCK_SK, 'run_id': run_id, 'plan_id': plan_id,
                      'acquired_at': iso(utc_now()), 'expires_at': expires_at},
                ConditionExpression='attribute_not_exists(pk)')
            return True
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    def get_lock(self, plan_id):
        item = self.runs.get_item(Key={'pk': 'LOCK#' + plan_id, 'sk': LOCK_SK}, ConsistentRead=True).get('Item')
        return to_plain(item) if item else None

    def extend_lock(self, plan_id, run_id, expires_at):
        self.runs.update_item(Key={'pk': 'LOCK#' + plan_id, 'sk': LOCK_SK}, UpdateExpression='SET expires_at = :e',
                              ConditionExpression='run_id = :r',
                              ExpressionAttributeValues={':e': expires_at, ':r': run_id})

    def release_lock(self, plan_id, run_id):
        from botocore.exceptions import ClientError
        try:
            self.runs.delete_item(Key={'pk': 'LOCK#' + plan_id, 'sk': LOCK_SK},
                                  ConditionExpression='run_id = :r', ExpressionAttributeValues={':r': run_id})
            return True
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    # ---- runs ----
    def put_run(self, run):
        item = dict(run, pk=run['run_id'], sk=RUN_SK, ttl=epoch_after(RETENTION_DAYS_TREND))
        self.runs.put_item(Item=to_dynamo(item))

    def get_run(self, run_id):
        item = self.runs.get_item(Key={'pk': run_id, 'sk': RUN_SK}, ConsistentRead=True).get('Item')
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
            return to_plain(self.runs.update_item(**kwargs)['Attributes'])
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    def increment_run(self, run_id, field):
        response = self.runs.update_item(
            Key={'pk': run_id, 'sk': RUN_SK}, UpdateExpression='ADD #f :one',
            ExpressionAttributeNames={'#f': field}, ExpressionAttributeValues={':one': 1},
            ReturnValues='ALL_NEW')
        return to_plain(response['Attributes'])

    def runs_for_plan(self, plan_id, limit=10):
        """Latest RUN items of a plan, newest first."""
        from boto3.dynamodb.conditions import Key
        response = self.runs.query(IndexName='ByPlan', KeyConditionExpression=Key('plan_id').eq(plan_id),
                                   ScanIndexForward=False, Limit=limit)
        return [to_plain(item) for item in response.get('Items', [])]

    def put_account_result(self, run_id, account_id, value):
        """Conditional: the first writer (ingest or finalizer) wins. Returns False if present."""
        from botocore.exceptions import ClientError
        item = dict(value, pk=run_id, sk='ACCT#' + account_id, account_id=account_id,
                    ttl=epoch_after(RETENTION_DAYS_TREND))
        try:
            self.runs.put_item(Item=to_dynamo(item), ConditionExpression='attribute_not_exists(pk)')
            return True
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    def account_results(self, run_id):
        from boto3.dynamodb.conditions import Key
        items = self._query(self.runs, KeyConditionExpression=Key('pk').eq(run_id) & Key('sk').begins_with('ACCT#'),
                            ConsistentRead=True)
        return {item['account_id']: to_plain(item) for item in items}

    # ---- alert dedupe and watchdog state ----
    def claim_alert(self, key):
        """True the first time a key is claimed (idempotent sends)."""
        from botocore.exceptions import ClientError
        try:
            self.runs.put_item(Item={'pk': 'ALERT#' + key, 'sk': 'ALERT', 'at': iso(utc_now()),
                                     'ttl': epoch_after(RETENTION_DAYS_DETAIL)},
                               ConditionExpression='attribute_not_exists(pk)')
            return True
        except ClientError as error:
            if _client_error_code(error) == 'ConditionalCheckFailedException':
                return False
            raise

    def release_alert(self, key):
        self.runs.delete_item(Key={'pk': 'ALERT#' + key, 'sk': 'ALERT'})

    def get_watch(self, plan_id, kind):
        item = self.runs.get_item(Key={'pk': 'WD#{}#{}'.format(plan_id, kind), 'sk': 'WD'}).get('Item')
        return to_plain(item) if item else None

    def set_watch(self, plan_id, kind, value):
        self.runs.put_item(Item=to_dynamo(dict(value, pk='WD#{}#{}'.format(plan_id, kind), sk='WD')))

    def clear_watch(self, plan_id, kind):
        self.runs.delete_item(Key={'pk': 'WD#{}#{}'.format(plan_id, kind), 'sk': 'WD'})

    # ---- account registry ----
    def registry(self):
        from boto3.dynamodb.conditions import Key
        items = self._query(self.runs, KeyConditionExpression=Key('pk').eq('REGISTRY'))
        return {item['account_id']: to_plain(item) for item in items}

    def touch_registry(self, account_id, values):
        """Set fields on a registry entry, keeping the others (coverage_hash, left_org)."""
        names, assignments, attr_values = {'#a': 'account_id'}, ['#a = :a'], {':a': account_id}
        for index, (key, value) in enumerate(values.items()):
            names['#k{}'.format(index)] = key
            attr_values[':v{}'.format(index)] = to_dynamo(value)
            assignments.append('#k{0} = :v{0}'.format(index))
        self.runs.update_item(Key={'pk': 'REGISTRY', 'sk': 'ACCOUNT#' + account_id},
                              UpdateExpression='SET ' + ', '.join(assignments),
                              ExpressionAttributeNames=names, ExpressionAttributeValues=attr_values)

    def put_registry(self, account_id, value):
        self.runs.put_item(Item=to_dynamo(dict(value, pk='REGISTRY', sk='ACCOUNT#' + account_id,
                                               account_id=account_id)))

    # ---- findings ----
    def account_states(self, account_id):
        from boto3.dynamodb.conditions import Key
        items = self._query(self.findings, IndexName='ByAccount',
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
        item = dict(state, pk='F#' + state['finding_id'], sk=STATE_SK)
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
        item = dict(state, pk='F#' + state['finding_id'], sk=STATE_SK)
        self.findings.put_item(Item=to_dynamo(item))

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
