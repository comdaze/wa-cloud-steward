"""Portal test fixtures: moto tables, a test IdP, a fake Identity Store and the app under test."""

import importlib.util
import os
import sys
from pathlib import Path

import pytest

PORTAL = Path(__file__).resolve().parent.parent
MONITORING = PORTAL.parent
for path in (PORTAL / 'backend', MONITORING / 'src' / 'shared', PORTAL / 'tests'):
    sys.path.insert(0, str(path))

DOMAIN = 'portal.example.test'
REGION = 'cn-north-1'
STORE_ID = 'd-1234567890'
GROUPS = {'viewer': 'g-viewer', 'operator': 'g-operator', 'approver': 'g-approver', 'admin': 'g-admin'}


def _monitoring_conftest():
    spec = importlib.util.spec_from_file_location('monitoring_conftest', MONITORING / 'tests' / 'conftest.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def create_portal_tables(dynamodb):
    dynamodb.create_table(TableName='sessions', KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
                          AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'}], BillingMode='PAY_PER_REQUEST')
    dynamodb.create_table(TableName='settings', KeySchema=[{'AttributeName': 'key', 'KeyType': 'HASH'}],
                          AttributeDefinitions=[{'AttributeName': 'key', 'AttributeType': 'S'}], BillingMode='PAY_PER_REQUEST')
    dynamodb.create_table(
        TableName='audit', BillingMode='PAY_PER_REQUEST',
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}, {'AttributeName': 'sk', 'KeyType': 'RANGE'}],
        AttributeDefinitions=[{'AttributeName': n, 'AttributeType': 'S'} for n in
                              ('pk', 'sk', 'actor', 'time', 'mcp_session_id')],
        GlobalSecondaryIndexes=[
            {'IndexName': 'ByActor', 'KeySchema': [{'AttributeName': 'actor', 'KeyType': 'HASH'},
                                                   {'AttributeName': 'time', 'KeyType': 'RANGE'}],
             'Projection': {'ProjectionType': 'ALL'}},
            {'IndexName': 'BySession', 'KeySchema': [{'AttributeName': 'mcp_session_id', 'KeyType': 'HASH'},
                                                     {'AttributeName': 'time', 'KeyType': 'RANGE'}],
             'Projection': {'ProjectionType': 'ALL'}}])


@pytest.fixture
def moto_env(monkeypatch):
    moto = pytest.importorskip('moto')
    base = _monitoring_conftest()
    for key, value in base.TABLE_ENV.items():
        monkeypatch.setenv(key, value)
    for key, value in {'AWS_REGION': REGION, 'AWS_DEFAULT_REGION': REGION, 'AWS_ACCESS_KEY_ID': 'testing',
                       'AWS_SECRET_ACCESS_KEY': 'testing', 'PARTITION': 'aws-cn'}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv('KMS_KEY_ARN', raising=False)
    with moto.mock_aws():
        import boto3
        dynamodb = boto3.resource('dynamodb', region_name=REGION)
        base.create_tables(dynamodb)
        # The phase 2 indexes the shared read API queries (added like the CDK migration does).
        attributes = [{'AttributeName': name, 'AttributeType': 'S'} for name in ('check_key', 'account_id', 'finding_id')]
        for index, hash_key in (('ByCheck', 'check_key'), ('ByAccountV2', 'account_id')):
            dynamodb.meta.client.update_table(
                TableName='findings', AttributeDefinitions=attributes,
                GlobalSecondaryIndexUpdates=[{'Create': {
                    'IndexName': index, 'Projection': {'ProjectionType': 'ALL'},
                    'KeySchema': [{'AttributeName': hash_key, 'KeyType': 'HASH'},
                                  {'AttributeName': 'finding_id', 'KeyType': 'RANGE'}]}}])
        create_portal_tables(dynamodb)
        s3 = boto3.client('s3', region_name=REGION)
        for bucket in ('monitor-bucket', 'portal-exports'):
            s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={'LocationConstraint': REGION})
        yield dynamodb, s3


# ---- fakes ----

class FakeIdentityStore:
    """Identity Store client stub: users by name, memberships by user ID, switchable failures."""

    def __init__(self):
        self.users = {}        # userName -> UserId
        self.emails = {}       # primary email -> UserId
        self.members = {}      # UserId -> [GroupId]
        self.fail = None       # exception instance to raise from every call
        self.calls = 0

    def add(self, name, user_id, groups, email=None):
        self.users[name], self.members[user_id] = user_id, list(groups)
        if email:
            self.emails[email] = user_id

    def get_user_id(self, IdentityStoreId, AlternateIdentifier):
        """Like the real API: only userName and emails.value are unique attribute paths."""
        from botocore.exceptions import ClientError
        self.calls += 1
        if self.fail:
            raise self.fail
        attribute = AlternateIdentifier['UniqueAttribute']
        path, value = attribute['AttributePath'], attribute['AttributeValue']
        table = {'userName': self.users, 'emails.value': self.emails}.get(path)
        if table is None:
            raise ClientError({'Error': {'Code': 'ValidationException',
                                         'Message': 'The attribute {} is not a unique attribute'.format(path)}},
                              'GetUserId')
        if value not in table:
            raise ClientError({'Error': {'Code': 'ResourceNotFoundException', 'Message': 'USER not found.'}},
                              'GetUserId')
        return {'UserId': table[value]}

    def list_group_memberships_for_member(self, IdentityStoreId, MemberId, NextToken=None):
        if self.fail:
            raise self.fail
        return {'GroupMemberships': [{'GroupId': g} for g in self.members.get(MemberId['UserId'], [])]}

    def describe_group(self, IdentityStoreId, GroupId):
        return {'DisplayName': 'name-of-' + GroupId}


class Clock:
    def __init__(self):
        from datetime import datetime, timezone
        self.now = datetime.now(timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, **kwargs):
        from datetime import timedelta
        self.now = self.now + timedelta(**kwargs)


class FakeLambda:
    def __init__(self):
        self.calls = []

    def invoke(self, FunctionName, Payload, InvocationType='RequestResponse'):
        import io
        import json
        payload = json.loads(Payload)
        self.calls.append((FunctionName, payload))
        body = {'sent': ['webhook:x'], 'failed': []} if payload.get('type') == 'test' else {'status': 'STARTED'}
        return {'Payload': io.BytesIO(json.dumps(body).encode()), 'StatusCode': 200}


class FakeScheduler:
    def get_schedule(self, Name, GroupName):
        return {'State': 'ENABLED'}


class FakeSqs:
    def receive_message(self, **kwargs):
        return {'Messages': []}


class World:
    pass


@pytest.fixture
def world(moto_env):
    """Everything wired: app, test IdP, fake Identity Store, clock and boto resources."""
    import boto3
    from fastapi.testclient import TestClient

    from portal.app import create_app
    from portal.agent_store import AgentCitationStore, bp_ids_source
    from portal.audit import AuditLog
    from portal.channels import Channels
    from portal.config import Settings
    from portal.cursors import CursorCodec
    from portal.deps import Deps
    from portal.roles import IdentityDirectory, MappingStore
    from portal.saml import IdpMetadata, SamlProvider
    from portal.security import RateLimiter
    from portal.sessions import SessionStore
    from monitor.store import Store
    from testidp import TestIdp

    dynamodb, s3 = moto_env
    clock = Clock()
    idp = TestIdp()
    settings = Settings(domain=DOMAIN, identity_store_id=STORE_ID, identity_store_region=REGION, region=REGION,
                        partition='aws-cn', export_bucket='portal-exports', dispatcher_function='dispatcher',
                        alert_function='alert', plan_sync_dlq_url='', allowed_email_domains=['example.com'],
                        static_dir=str(Path(__file__).parent / 'static'), mcp_audit_enabled=True,
                        initial_mapping={role: [gid] for role, gid in GROUPS.items()})
    directory = FakeIdentityStore()
    store = Store(dynamodb=dynamodb, s3=s3, env=dict(os.environ))
    secrets = boto3.client('secretsmanager', region_name=REGION)
    audit_client = boto3.client('dynamodb', region_name=REGION)
    fake_lambda = FakeLambda()

    def resolver(host, port):
        return [(2, 1, 6, '', ('8.8.8.8', port))]

    deps = Deps(
        settings=settings, store=store,
        agent_citations=AgentCitationStore(store, bp_ids=bp_ids_source(store)),
        sessions=SessionStore(dynamodb.Table('sessions'), 30, 480, clock=clock),
        audit=AuditLog(dynamodb.Table('audit'), audit_client, clock=clock),
        directory=IdentityDirectory(directory, STORE_ID),
        mapping=MappingStore(dynamodb.Table('settings'), settings.initial_mapping),
        saml=SamlProvider(IdpMetadata.parse(idp.metadata()), 'https://{}/saml/metadata'.format(DOMAIN),
                          'https://{}/saml/acs'.format(DOMAIN), clock=clock),
        cursors=CursorCodec(b'test-key'), channels=Channels(secrets, settings.webhook_prefix, resolver=resolver),
        s3=s3, lambda_client=fake_lambda, scheduler=FakeScheduler(), sqs=FakeSqs(), dynamodb_client=audit_client,
        limiter=RateLimiter(per_minute=1000))
    app = create_app(deps)
    w = World()
    w.deps, w.idp, w.directory, w.clock, w.dynamodb, w.s3 = deps, idp, directory, clock, dynamodb, s3
    w.lambda_client, w.secrets, w.store, w.app, w.settings = fake_lambda, secrets, store, app, settings
    w.new_client = lambda: TestClient(app, base_url='https://' + DOMAIN, follow_redirects=False)
    return w


ACS = 'https://{}/saml/acs'.format(DOMAIN)
AUDIENCE = 'https://{}/saml/metadata'.format(DOMAIN)


def sign_in(world, name='alice', user_id='u-alice', groups=('g-viewer',), client=None, next_path='/'):
    """Full SP-initiated login; returns the client (cookies and CSRF header set) and the /me body."""
    import base64
    import zlib
    from urllib.parse import parse_qs, urlparse
    client = client or world.new_client()
    world.directory.add(name, user_id, groups)
    redirect = client.get('/saml/login', params={'next': next_path})
    assert redirect.status_code == 302, redirect.text
    query = parse_qs(urlparse(redirect.headers['location']).query)
    request_xml = zlib.decompress(base64.b64decode(query['SAMLRequest'][0]), -15).decode()
    request_id = query['RelayState'][0]
    assert request_id in request_xml
    saml = world.idp.response(request_id, ACS, AUDIENCE, name_id=name, now=world.clock())
    response = client.post('/saml/acs', data={'SAMLResponse': saml, 'RelayState': request_id})
    assert response.status_code == 303, response.text
    me = client.get('/api/v1/me').json()
    client.headers['X-CSRF-Token'] = me['csrf_token']
    client.headers['Origin'] = 'https://' + DOMAIN
    return client, me
