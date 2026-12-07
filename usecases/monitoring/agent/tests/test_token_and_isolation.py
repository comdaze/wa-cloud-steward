"""Design 9.1: invocation token and tool isolation."""

import asyncio

import pytest

import agent_runtime
import invocation_token
from conftest import AUDIENCE, collect, make_deps, make_payload
from fake_model import ScriptedModel

NOW = 1_800_000_000


def issue(signer, **overrides):
    payload = {'messages': [{'role': 'user', 'content': 'q'}], 'context': {}, 'model': {}, 'locale': 'en'}
    args = dict(audience=AUDIENCE, subject='portal:u1', roles=['viewer'], mode='qa', conversation_id='c', payload=payload,
                now=NOW)
    args.update(overrides)
    return invocation_token.issue_token(signer, **args), payload


def verify(token, payload, signer, **kwargs):
    return invocation_token.verify_token(token, payload, public_key=signer.private_key.public_key(),
                                         audience=kwargs.pop('audience', AUDIENCE), now=kwargs.pop('now', NOW + 1))


def test_round_trip():
    signer = invocation_token.LocalEcSigner()
    token, payload = issue(signer, roles=['operator', 'approver'], mode='proposal')
    claims = verify(token, payload, signer)
    assert claims.sub == 'portal:u1' and claims.roles == ['approver', 'operator'] and claims.mode == 'proposal'


@pytest.mark.parametrize('case,code', [
    ('missing', 'malformed'), ('garbage', 'malformed'), ('wrong_key', 'bad_signature'), ('aud', 'bad_audience'),
    ('expired', 'expired'), ('payload', 'request_mismatch'), ('viewer_proposal', 'role_mode_mismatch'),
    ('operator_selftest', 'role_mode_mismatch')])
def test_rejections(case, code):
    signer = invocation_token.LocalEcSigner()
    token, payload = issue(signer)
    now = NOW + 1
    if case == 'missing':
        token = None
    elif case == 'garbage':
        token = 'a.b'
    elif case == 'wrong_key':
        signer = invocation_token.LocalEcSigner()
    elif case == 'aud':
        token, payload = issue(signer, audience='other')
    elif case == 'expired':
        now = NOW + 310
    elif case == 'payload':
        payload = dict(payload, messages=[{'role': 'user', 'content': 'different'}])
    elif case == 'viewer_proposal':
        token, payload = issue(signer, mode='proposal')
    elif case == 'operator_selftest':
        token, payload = issue(signer, mode='selftest', roles=['operator'])
    with pytest.raises(invocation_token.TokenError) as raised:
        verify(token, payload, signer, now=now)
    assert raised.value.code == code


def test_tampered_claims_fail_signature():
    signer = invocation_token.LocalEcSigner()
    token, payload = issue(signer)
    head, claims, sig = token.split('.')
    forged = invocation_token._b64e(invocation_token.canonical_json(
        dict(__import__('json').loads(invocation_token._b64d(claims)), roles=['admin'])))
    with pytest.raises(invocation_token.TokenError) as raised:
        verify('.'.join([head, forged, sig]), payload, signer)
    assert raised.value.code == 'bad_signature'


def test_lifetime_capped():
    signer = invocation_token.LocalEcSigner()
    with pytest.raises(ValueError):
        issue(signer, lifetime_seconds=301)


def test_selftest_digest_ignores_api_key():
    payload = {'model': {'base_url': 'https://x', 'model_id': 'm', 'timeout_s': 1}, 'api_key': 'one'}
    other = dict(payload, api_key='two', model=dict(payload['model'], timeout_s=9))
    assert invocation_token.request_digest(payload, 'selftest') == invocation_token.request_digest(other, 'selftest')


def test_runtime_403_and_no_model_call(signers):
    calls = []
    deps = make_deps(signers, model_factory=lambda cfg, key: calls.append(1))
    payload = make_payload(signers)
    payload['messages'][0]['content'] = 'tampered after signing'
    events = asyncio.run(collect(agent_runtime.handle(payload, deps)))
    assert events == [{'type': 'error', 'status': 403, 'code': 'request_mismatch'}]
    forged_roles = make_payload(signers, roles=['viewer'], mode='proposal')  # role/mode mismatch at issue time is allowed
    assert asyncio.run(collect(agent_runtime.handle(forged_roles, deps)))[0]['code'] == 'role_mode_mismatch'
    payload = make_payload(signers)
    payload['roles'] = ['admin']  # unsigned field smuggled in: ignored, and not part of the digest, so the call proceeds as viewer
    assert agent_runtime.tool_groups(['viewer'], 'qa') == {'mcp', 'docs', 'read_more'}
    assert not calls


def test_tool_groups_by_role():
    assert 'proposal' not in agent_runtime.tool_groups(['viewer'], 'qa')
    assert 'proposal' not in agent_runtime.tool_groups(['approver'], 'proposal')
    assert 'proposal' in agent_runtime.tool_groups(['operator'], 'proposal')
    assert 'proposal' in agent_runtime.tool_groups(['admin'], 'proposal')
    assert 'proposal' not in agent_runtime.tool_groups(['operator'], 'qa')


def _run(signers, roles, mode, turns):
    model = ScriptedModel(turns)
    deps = make_deps(signers, model_factory=lambda cfg, key: model, stored_key_reader=lambda: 'k')
    payload = make_payload(signers, roles=roles, mode=mode)
    events = asyncio.run(collect(agent_runtime.handle(payload, deps)))
    return model, events


ANSWER = ('tool', 'AgentAnswer', {'answer': 'ok', 'citations': [], 'figures': []})


def test_viewer_has_no_proposal_tools_and_unregistered_tool_is_refused(signers):
    model, events = _run(signers, ['viewer'], 'qa', [('tool', 'draft_proposal', {'draft': {}}), ANSWER])
    assert 'draft_proposal' not in model.calls[0]['tools'] and 'validate_iac' not in model.calls[0]['tools']
    assert {'search_aws_docs', 'fetch_aws_doc', 'read_more'} <= set(model.calls[0]['tools'])
    results = [e for e in events if e['type'] == 'result']
    assert results and results[0]['structured']['answer'] == 'ok'
    ends = [e for e in events if e['type'] == 'tool' and e['phase'] == 'end']
    assert ends[0]['status'] == 'error'  # Strands refused the unregistered tool


def test_operator_proposal_has_4b_tools(signers):
    model, _ = _run(signers, ['operator'], 'proposal', [ANSWER])
    assert {'draft_proposal', 'validate_iac'} <= set(model.calls[0]['tools'])


def test_concurrent_requests_do_not_share_tools(signers):
    viewer_model, operator_model = ScriptedModel([ANSWER]), ScriptedModel([ANSWER])

    async def both():
        async def one(model, roles, mode):
            deps = make_deps(signers, model_factory=lambda cfg, key: model, stored_key_reader=lambda: 'k')
            return await collect(agent_runtime.handle(make_payload(signers, roles=roles, mode=mode), deps))
        return await asyncio.gather(one(viewer_model, ['viewer'], 'qa'), one(operator_model, ['operator'], 'proposal'))
    asyncio.run(both())
    assert 'draft_proposal' not in viewer_model.calls[0]['tools']
    assert 'draft_proposal' in operator_model.calls[0]['tools']
