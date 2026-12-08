"""Small units: cursors, settings, metadata, role union."""

import pytest
from conftest import DOMAIN

from portal.config import Settings
from portal.cursors import BadCursor, CursorCodec, query_hash
from portal.roles import PERMISSIONS, permissions_for, roles_from_groups


def test_cursor_roundtrip_tamper_expiry_and_binding():
    now = [1000.0]
    codec = CursorCodec(b'k', clock=lambda: now[0])
    query = query_hash('findings', 'a')
    cursor = codec.encode({'pk': 'x'}, query)
    assert codec.decode(cursor, query) == {'pk': 'x'}
    assert codec.decode(None, query) is None and codec.encode(None, query) is None
    with pytest.raises(BadCursor):
        codec.decode(cursor, query_hash('findings', 'b'))
    with pytest.raises(BadCursor):
        codec.decode(cursor[:-1] + ('0' if cursor[-1] != '0' else '1'), query)
    with pytest.raises(BadCursor):
        CursorCodec(b'other').decode(cursor, query)
    now[0] += 16 * 60
    with pytest.raises(BadCursor):
        codec.decode(cursor, query)


def test_roles_are_a_union_and_imply_viewer():
    mapping = {'viewer': ['v'], 'operator': ['o'], 'approver': ['a'], 'admin': ['m']}
    assert roles_from_groups(['a'], mapping) == ['viewer', 'approver']
    assert roles_from_groups(['o', 'a'], mapping) == ['viewer', 'operator', 'approver']
    assert roles_from_groups(['zzz'], mapping) == []
    assert 'settings_write' in permissions_for(['viewer', 'admin']) and 'plans_write' not in permissions_for(['admin'])
    assert set(PERMISSIONS['audit_view']) == {'approver', 'admin'}


def test_identity_directory_falls_back_to_email():
    from portal.roles import IdentityDirectory, UnknownUser

    class Client:
        def get_user_id(self, IdentityStoreId, AlternateIdentifier):
            path = AlternateIdentifier['UniqueAttribute']['AttributePath']
            if path == 'userName':
                error = Exception('missing')
                error.response = {'Error': {'Code': 'ResourceNotFoundException'}}
                raise error
            assert path == 'emails.value'
            return {'UserId': 'u-email'}

    directory = IdentityDirectory(Client(), 'd-1')
    assert directory.user_id('alice@example.com') == 'u-email'
    with pytest.raises(UnknownUser):
        directory.user_id('bob')


def test_settings_from_env_validates_domain():
    env = {'PORTAL_DOMAIN_NAME': DOMAIN, 'IDENTITY_STORE_ID': 'd-1', 'IDENTITY_STORE_REGION': 'cn-north-1',
           'AWS_REGION': 'cn-north-1', 'OPERATOR_GROUP_IDS': 'a, b', 'ROLE_MAPPING_OVERRIDE': 'true'}
    settings = Settings.from_env(env)
    assert settings.partition == 'aws-cn' and settings.initial_mapping['operator'] == ['a', 'b']
    assert settings.role_mapping_override and settings.origin == 'https://' + DOMAIN
    with pytest.raises(RuntimeError):
        Settings.from_env(dict(env, PORTAL_DOMAIN_NAME='evil/path'))


def test_metadata_and_health(world):
    client = world.new_client()
    xml = client.get('/saml/metadata').text
    assert 'https://{}/saml/acs'.format(DOMAIN) in xml and 'HTTP-POST' in xml
    assert client.get('/healthz').json() == {'status': 'ok'}


def test_login_redirect_goes_to_idp_with_relay_state_only(world):
    location = world.new_client().get('/saml/login', params={'next': '/findings?x=1'}).headers['location']
    assert location.startswith('https://idp.example.test/sso?') and 'RelayState=_' in location and 'findings' not in location
