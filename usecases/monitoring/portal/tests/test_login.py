"""SAML login, session and request checks (design 4, 10.1 SAML / login security / session)."""

import base64
import shutil
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from conftest import ACS, AUDIENCE, sign_in
from lxml import etree


def begin(world):
    client = world.new_client()
    redirect = client.get('/saml/login', params={'next': '/findings'})
    return client, parse_qs(urlparse(redirect.headers['location']).query)['RelayState'][0]


def post(client, saml, relay):
    return client.post('/saml/acs', data={'SAMLResponse': saml, 'RelayState': relay})


def reasons(world):
    return [i['details']['reason'] for i in world.dynamodb.Table('audit').scan()['Items'] if i['event'] == 'login_denied']


def test_login_creates_session_and_me(world):
    client, me = sign_in(world, groups=('g-operator',))
    assert me['user_id'] == 'u-alice' and me['roles'] == ['viewer', 'operator']
    assert 'plans_write' in me['permissions'] and 'exceptions_decide' not in me['permissions']
    assert me['agent_enabled'] is False


def test_authn_request_is_what_iam_identity_center_accepts(world):
    """IAM Identity Center answers 'Bad input' to a NameIDPolicy; the app's Subject mapping picks the format."""
    import zlib
    redirect = world.new_client().get('/saml/login')
    query = parse_qs(urlparse(redirect.headers['location']).query)
    xml = zlib.decompress(base64.b64decode(query['SAMLRequest'][0]), -15).decode()
    root = etree.fromstring(xml.encode())
    protocol = '{urn:oasis:names:tc:SAML:2.0:protocol}'
    assert root.find(protocol + 'NameIDPolicy') is None
    assert root.get('AssertionConsumerServiceURL') == ACS
    assert root.find('{urn:oasis:names:tc:SAML:2.0:assertion}Issuer').text == AUDIENCE


def test_login_with_identity_center_email_name_id(world):
    """IAM Identity Center sends the primary email as NameID; the user is found by emails.value."""
    client, relay = begin(world)
    world.directory.add('sean', 'u-sean', ['g-admin'], email='sean@example.com')
    response = post(client, world.idp.response(relay, ACS, AUDIENCE, name_id='sean@example.com',
                                               now=world.clock()), relay)
    assert response.status_code == 303, response.text
    me = client.get('/api/v1/me').json()
    assert me['user_id'] == 'u-sean' and 'admin' in me['roles']


def test_session_cookie_attributes_and_hashed_storage(world):
    client, relay = begin(world)
    login_cookie = client.cookies.get('__Host-portal_login')
    assert login_cookie
    world.directory.add('alice', 'u-alice', ['g-viewer'])
    response = post(client, world.idp.response(relay, ACS, AUDIENCE, now=world.clock()), relay)
    set_cookie = response.headers.get_list('set-cookie')
    session = next(c for c in set_cookie if c.startswith('__Host-portal_session='))
    assert 'Secure' in session and 'HttpOnly' in session and 'SameSite=lax' in session
    assert session.split('=')[1].split(';')[0] != login_cookie  # new ID after login (no session fixation)
    assert any(c.startswith('__Host-portal_login=') and 'Max-Age=0' in c for c in set_cookie)
    raw = client.cookies.get('__Host-portal_session')
    keys = [i['pk'] for i in world.dynamodb.Table('sessions').scan()['Items']]
    assert raw and not any(raw in key for key in keys)


def test_login_cookie_is_samesite_none(world):
    cookie = world.new_client().get('/saml/login').headers['set-cookie']
    assert '__Host-portal_login=' in cookie and 'SameSite=none' in cookie and 'Secure' in cookie


@pytest.mark.parametrize('case', ['bad_signature', 'audience', 'expired', 'wrong_issuer', 'recipient', 'unsigned',
                                  'not_yet_valid', 'other_request'])
def test_bad_responses_are_rejected(world, case):
    from testidp import TestIdp
    client, relay = begin(world)
    world.directory.add('alice', 'u-alice', ['g-viewer'])
    kwargs, audience, irt = {'now': world.clock()}, AUDIENCE, relay
    if case == 'bad_signature':
        other = TestIdp()
        kwargs.update(key=other.key, cert=other.cert)
    elif case == 'audience':
        audience = 'https://other.example/metadata'
    elif case == 'expired':
        kwargs.update(now=world.clock() - timedelta(minutes=30))
    elif case == 'wrong_issuer':
        kwargs.update(issuer='https://evil.example')
    elif case == 'recipient':
        kwargs.update(recipient='https://evil.example/acs')
    elif case == 'unsigned':
        kwargs.update(sign=None)
    elif case == 'not_yet_valid':
        kwargs.update(not_before=30)
    elif case == 'other_request':
        irt = '_other'
    assert post(client, world.idp.response(irt, ACS, audience, **kwargs), relay).status_code == 403
    assert client.get('/api/v1/me').status_code == 401
    assert reasons(world)


def test_idp_initiated_response_is_rejected(world):
    client, relay = begin(world)
    assert post(client, world.idp.response(None, ACS, AUDIENCE, now=world.clock()), relay).status_code == 403


def test_login_state_is_one_time(world):
    client, relay = begin(world)
    world.directory.add('alice', 'u-alice', ['g-viewer'])
    saml = world.idp.response(relay, ACS, AUDIENCE, now=world.clock())
    assert post(client, saml, relay).status_code == 303
    assert post(client, saml, relay).status_code == 403


def test_assertion_replay_with_fresh_state_is_rejected(world):
    world.directory.add('alice', 'u-alice', ['g-viewer'])
    client1, relay1 = begin(world)
    first = world.idp.response(relay1, ACS, AUDIENCE, now=world.clock(), assertion_id='_same')
    assert post(client1, first, relay1).status_code == 303
    client2, relay2 = begin(world)
    second = world.idp.response(relay2, ACS, AUDIENCE, now=world.clock(), assertion_id='_same')
    assert post(client2, second, relay2).status_code == 403
    assert 'replay' in reasons(world)


def test_binding_cookie_missing_or_wrong_is_rejected(world):
    client, relay = begin(world)
    client.cookies.clear()
    world.directory.add('alice', 'u-alice', ['g-viewer'])
    assert post(client, world.idp.response(relay, ACS, AUDIENCE, now=world.clock()), relay).status_code == 403
    client2, relay2 = begin(world)
    client2.cookies.clear()
    client2.cookies.set('__Host-portal_login', 'attacker-value')
    assert post(client2, world.idp.response(relay2, ACS, AUDIENCE, now=world.clock()), relay2).status_code == 403


def test_relay_state_mismatch_is_rejected(world):
    client, relay = begin(world)
    world.directory.add('alice', 'u-alice', ['g-viewer'])
    saml = world.idp.response(relay, ACS, AUDIENCE, now=world.clock())
    assert post(client, saml, 'something-else').status_code == 403


def test_signature_wrapping_is_not_trusted(world):
    """An unsigned look-alike assertion for another user, placed before the signed one, is not read."""
    client, relay = begin(world)
    world.directory.add('alice', 'u-alice', ['g-viewer'])
    world.directory.add('mallory', 'u-mallory', ['g-admin'])

    def inject(root):
        ns = {'s': 'urn:oasis:names:tc:SAML:2.0:assertion'}
        forged = etree.fromstring(etree.tostring(root.find('s:Assertion', ns)))
        forged.find('s:Subject/s:NameID', ns).text = 'mallory'
        for signature in forged.findall('{http://www.w3.org/2000/09/xmldsig#}Signature'):
            forged.remove(signature)
        root.insert(0, forged)

    saml = world.idp.response(relay, ACS, AUDIENCE, now=world.clock(), extra_assertion=inject)
    response = post(client, saml, relay)
    assert response.status_code == 403
    assert client.get('/api/v1/me').status_code == 401


def test_doctype_is_rejected(world):
    client, relay = begin(world)
    evil = base64.b64encode(b'<!DOCTYPE x [<!ENTITY a "b">]><r/>').decode()
    assert post(client, evil, relay).status_code == 403


@pytest.mark.parametrize('target', ['//evil.example', 'https://evil.example', '/\\evil.example', '/saml/acs', '/a\nb'])
def test_open_redirect_targets_fall_back_home(world, target):
    from portal.saml import safe_next
    assert safe_next(target) == '/'
    client, relay = begin(world)
    client.get('/saml/login', params={'next': target})


def test_next_path_is_honoured(world):
    client, relay = begin(world)
    world.directory.add('alice', 'u-alice', ['g-viewer'])
    response = post(client, world.idp.response(relay, ACS, AUDIENCE, now=world.clock()), relay)
    assert response.headers['location'] == '/findings'


def test_user_without_group_gets_no_session(world):
    client, relay = begin(world)
    world.directory.add('alice', 'u-alice', ['g-unmapped'])
    response = post(client, world.idp.response(relay, ACS, AUDIENCE, now=world.clock()), relay)
    assert response.status_code == 403 and '__Host-portal_session' not in response.headers.get('set-cookie', '')
    assert client.get('/api/v1/me').status_code == 401


def test_approver_only_user_can_view(world):
    client, me = sign_in(world, groups=('g-approver',))
    assert 'viewer' in me['roles'] and client.get('/api/v1/plans').status_code == 200


def test_identity_store_down_at_login_is_503(world):
    client, relay = begin(world)
    world.directory.fail = RuntimeError('down')
    assert post(client, world.idp.response(relay, ACS, AUDIENCE, now=world.clock()), relay).status_code == 503


def test_csrf_origin_host_and_content_type(world):
    client, _ = sign_in(world, groups=('g-operator',))
    url = '/api/v1/plans/p1/runs'
    world.store.plans.put_item(Item={'plan_id': 'p1', 'revision': 1})
    assert client.post(url, headers={'X-CSRF-Token': 'wrong'}).status_code == 403
    assert client.post(url, headers={'Origin': 'https://evil.example'}).status_code == 403
    assert client.post(url, content=b'{"a":1}', headers={'Content-Type': 'text/plain'}).status_code == 415
    assert client.post(url).status_code == 200
    bad_host = world.new_client()
    assert bad_host.get('/api/v1/me', headers={'Host': 'evil.example'}).status_code == 403
    assert world.new_client().get('/healthz', headers={'Host': '10.0.0.5'}).status_code == 200


def test_logout_needs_post_and_csrf(world):
    client, _ = sign_in(world)
    assert client.get('/saml/logout').status_code in (404, 405)
    assert client.get('/api/v1/me').status_code == 200
    assert client.post('/saml/logout', headers={'X-CSRF-Token': 'wrong'}).status_code == 403
    response = client.post('/saml/logout')
    assert response.status_code == 200 and 'Identity Center' in response.text
    assert client.get('/api/v1/me').status_code == 401


def test_security_headers(world):
    client, _ = sign_in(world)
    response = client.get('/api/v1/me')
    csp = response.headers['content-security-policy']
    assert "style-src 'self' 'unsafe-inline'" in csp and "frame-ancestors 'none'" in csp and "script-src 'self'" in csp
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert 'max-age' in response.headers['strict-transport-security']
    assert response.headers['referrer-policy'] == 'same-origin'


def test_login_rate_limit_keys_on_the_alb_entry(world):
    from portal.security import RateLimiter
    world.deps.limiter = RateLimiter(per_minute=3)
    client = world.new_client()
    codes = [client.get('/saml/login', headers={'X-Forwarded-For': '1.1.1.1, 9.9.9.9'}).status_code for _ in range(5)]
    assert codes == [302, 302, 302, 429, 429]
    assert client.get('/saml/login', headers={'X-Forwarded-For': '2.2.2.2, 9.9.9.9'}).status_code == 429


def test_spa_requires_login(world):
    static = Path(world.settings.static_dir)
    static.mkdir(exist_ok=True)
    (static / 'index.html').write_text('<html>spa</html>')
    try:
        redirect = world.new_client().get('/findings')
        assert redirect.status_code == 302 and redirect.headers['location'].startswith('/saml/login?next=')
        signed, _ = sign_in(world)
        assert signed.get('/findings').text == '<html>spa</html>'
    finally:
        shutil.rmtree(static)


def test_idle_timeout_and_audit(world):
    client, _ = sign_in(world)
    world.clock.advance(minutes=29)
    assert client.get('/api/v1/me').status_code == 200
    world.clock.advance(minutes=31)
    assert client.get('/api/v1/me').status_code == 401
    assert 'session_expired' in [i['event'] for i in world.dynamodb.Table('audit').scan()['Items']]


def test_absolute_timeout(world):
    client, _ = sign_in(world)
    for _ in range(20):
        world.clock.advance(minutes=25)
        if client.get('/api/v1/me').status_code == 401:
            break
    else:
        pytest.fail('absolute timeout never applied')
    assert world.clock() - world.clock.now < timedelta(seconds=1)


def test_expired_session_is_refused_while_the_row_still_exists(world):
    client, _ = sign_in(world)
    world.clock.advance(hours=9)
    assert any(r['pk'].startswith('SESS#') for r in world.dynamodb.Table('sessions').scan()['Items'])
    assert client.get('/api/v1/me').status_code == 401


def test_last_access_written_at_most_once_a_minute(world):
    client, _ = sign_in(world)
    table = world.dynamodb.Table('sessions')
    key = next(i['pk'] for i in table.scan()['Items'] if i['pk'].startswith('SESS#'))
    before = table.get_item(Key={'pk': key})['Item']['last_access']
    client.get('/api/v1/me')
    assert table.get_item(Key={'pk': key})['Item']['last_access'] == before
    world.clock.advance(seconds=61)
    client.get('/api/v1/me')
    assert table.get_item(Key={'pk': key})['Item']['last_access'] != before
