import importlib.util
import os
import sys
from pathlib import Path

import pytest

MONITORING = Path(__file__).resolve().parent.parent
REPOSITORY = MONITORING.parent.parent
SRC = MONITORING / 'src'
sys.path.insert(0, str(SRC / 'shared'))
sys.path.insert(0, str(REPOSITORY / 'skills' / 'aws-service-screener' / 'scripts'))

REGION = 'cn-north-1'
ACCOUNT = '123456789012'  # moto's default account

TABLE_ENV = {
    'PLANS_TABLE': 'plans', 'RUNS_TABLE': 'runs', 'FINDINGS_TABLE': 'findings', 'TREND_TABLE': 'trend',
    'EXCEPTIONS_TABLE': 'exceptions', 'BUCKET': 'monitor-bucket',
}


def load_handler(name):
    path = SRC / 'lambda' / name / 'handler.py'
    spec = importlib.util.spec_from_file_location('monitor_lambda_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def create_tables(dynamodb):
    def table(name, key, sort=None, gsis=(), stream=False):
        attributes = {key: 'S'}
        schema = [{'AttributeName': key, 'KeyType': 'HASH'}]
        if sort:
            attributes[sort] = 'S'
            schema.append({'AttributeName': sort, 'KeyType': 'RANGE'})
        indexes = []
        for index_name, hash_key, range_key in gsis:
            attributes[hash_key] = 'S'
            attributes[range_key] = 'S'
            indexes.append({'IndexName': index_name, 'KeySchema': [
                {'AttributeName': hash_key, 'KeyType': 'HASH'}, {'AttributeName': range_key, 'KeyType': 'RANGE'}],
                'Projection': {'ProjectionType': 'ALL'}})
        kwargs = {'TableName': name, 'KeySchema': schema, 'BillingMode': 'PAY_PER_REQUEST',
                  'AttributeDefinitions': [{'AttributeName': k, 'AttributeType': v} for k, v in attributes.items()]}
        if indexes:
            kwargs['GlobalSecondaryIndexes'] = indexes
        dynamodb.create_table(**kwargs)

    table('plans', 'plan_id')
    table('runs', 'pk', 'sk', [('ByPlan', 'plan_id', 'started_at')])
    table('findings', 'pk', 'sk', [('ByAccount', 'account_id', 'finding_id')])
    table('trend', 'pk', 'sk')
    table('exceptions', 'exception_id')


@pytest.fixture
def aws(monkeypatch):
    moto = pytest.importorskip('moto')
    for key, value in TABLE_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv('AWS_REGION', REGION)
    monkeypatch.setenv('AWS_DEFAULT_REGION', REGION)
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'testing')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'testing')
    monkeypatch.setenv('PARTITION', 'aws-cn')
    monkeypatch.setenv('ACCOUNT_ID', ACCOUNT)
    monkeypatch.setenv('ORGANIZATION_ID', 'o-exampleorg1')
    monkeypatch.setenv('ALLOWED_EMAIL_DOMAINS', 'example.com')
    monkeypatch.setenv('JOB_QUEUE', 'queue')
    monkeypatch.setenv('JOB_DEFINITION', 'jobdef')
    monkeypatch.setenv('MAX_VCPUS', '16')
    monkeypatch.delenv('KMS_KEY_ARN', raising=False)
    with moto.mock_aws():
        import boto3
        dynamodb = boto3.resource('dynamodb', region_name=REGION)
        create_tables(dynamodb)
        s3 = boto3.client('s3', region_name=REGION)
        s3.create_bucket(Bucket=TABLE_ENV['BUCKET'], CreateBucketConfiguration={'LocationConstraint': REGION})
        from monitor.store import Store
        yield Store(dynamodb=dynamodb, s3=s3, env=dict(os.environ))


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, payload, *args, **kwargs):
        self.calls.append(payload)

    def of_type(self, alert_type):
        return [call for call in self.calls if call.get('type') == alert_type]


@pytest.fixture
def recorder():
    return Recorder()
