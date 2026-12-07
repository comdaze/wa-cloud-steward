"""Design 9.1: model configuration, SSRF samples, documentation tool limits, self-test. No real network."""

import asyncio
import json

import httpx
import pytest

import agent_runtime
import citations
import doc_tools
import model_config
import net_guard
from conftest import collect, make_deps, make_payload

PUBLIC = '93.184.216.34'


def resolver(mapping):
    return lambda host, port: mapping[host]


def check(address, **kwargs):
    net_guard.check_address(address, net_guard.EndpointPolicy(**kwargs))


@pytest.mark.parametrize('address', ['127.0.0.1', '::1', '169.254.169.254', 'fd00:ec2::254', '::ffff:127.0.0.1',
                                     '10.1.2.3', '172.16.0.1', '192.168.1.1', '100.64.0.1', 'fc00::1', '0.0.0.0',
                                     '224.0.0.1', '::ffff:10.0.0.1'])
def test_blocked_addresses(address):
    with pytest.raises(net_guard.EndpointError) as raised:
        check(address)
    assert raised.value.category == 'blocked_address'


def test_public_address_allowed():
    check(PUBLIC)


def test_internal_mode_only_listed_cidrs():
    check('10.1.2.3', allowed_cidrs=('10.1.0.0/16',))
    with pytest.raises(net_guard.EndpointError):
        check('10.2.0.1', allowed_cidrs=('10.1.0.0/16',))
    for forever in ('127.0.0.1', '169.254.169.254', 'fd00:ec2::254'):  # never allowed, even when listed
        with pytest.raises(net_guard.EndpointError):
            check(forever, allowed_cidrs=('0.0.0.0/0', '::/0', '169.254.0.0/16'))


@pytest.mark.parametrize('url', ['http://llm.example.com/v1', 'https://llm.example.com:8443/v1', 'https://u:p@llm.example.com/',
                                 'ftp://x/', 'https:///x'])
def test_bad_urls(url):
    with pytest.raises(net_guard.EndpointError):
        net_guard.validate_url(url)
    assert net_guard.validate_url('https://llm.example.com/v1', net_guard.EndpointPolicy(allowed_ports=(443, 8443))) == (
        'llm.example.com', 443)
    assert net_guard.validate_url('https://llm.example.com:8443/', net_guard.EndpointPolicy(allowed_ports=(443, 8443)))[1] == 8443


def transport_recorder(status=200, location=None, body=b'{}', headers=None):
    seen = []

    def handler(request):
        seen.append(request)
        h = dict(headers or {})
        if location:
            h['location'] = location
        return httpx.Response(status, content=body, headers=h)
    return seen, httpx.MockTransport(handler)


def get(url, mapping, inner, **kwargs):
    async def go():
        transport = net_guard.PinnedTransport(resolver=resolver(mapping), inner=inner, **kwargs)
        async with httpx.AsyncClient(transport=transport) as client:
            return await client.get(url)
    return asyncio.run(go())


def test_pinned_transport_connects_to_checked_ip_and_keeps_host():
    seen, inner = transport_recorder()
    get('https://llm.example.com/v1/x?y=1', {'llm.example.com': [PUBLIC]}, inner)
    request = seen[0]
    assert request.url.host == PUBLIC and request.headers['host'] == 'llm.example.com'
    assert request.extensions['sni_hostname'] == 'llm.example.com' and request.url.query == b'y=1'


def test_rebinding_mixed_answer_is_refused_and_second_lookup_is_rechecked():
    seen, inner = transport_recorder()
    with pytest.raises(net_guard.EndpointError):
        get('https://llm.example.com/', {'llm.example.com': [PUBLIC, '10.0.0.5']}, inner)
    answers = iter([[PUBLIC], ['169.254.169.254']])  # DNS changes between two connections
    flip = lambda host, port: next(answers)  # noqa: E731

    async def go():
        async with httpx.AsyncClient(transport=net_guard.PinnedTransport(resolver=flip, inner=inner)) as client:
            await client.get('https://llm.example.com/')
            await client.get('https://llm.example.com/')
    with pytest.raises(net_guard.EndpointError):
        asyncio.run(go())
    assert not [r for r in seen if r.url.host == '169.254.169.254']


def test_redirect_is_an_error_not_followed():
    seen, inner = transport_recorder(status=302, location='http://169.254.169.254/')
    with pytest.raises(net_guard.EndpointError) as raised:
        get('https://llm.example.com/', {'llm.example.com': [PUBLIC]}, inner)
    assert raised.value.category == 'http_status 302' and len(seen) == 1


def test_dns_failure_category():
    def failing(host, port):
        raise net_guard.EndpointError('dns_failed')
    with pytest.raises(net_guard.EndpointError) as raised:
        asyncio.run(net_guard.PinnedTransport(resolver=failing, inner=transport_recorder()[1]).handle_async_request(
            httpx.Request('GET', 'https://nope.example.com/')))
    assert raised.value.category == 'dns_failed'


# --- self-test ---------------------------------------------------------------------------------------------------------
def openai_inner(fail=None, secret_in_body=False):
    def handler(request):
        body = json.loads(request.content)
        if fail:
            return httpx.Response(fail, json={'error': {'message': 'sk-LEAKED-secret-key-value body text'}})
        if body.get('stream'):
            lines = ['data: ' + json.dumps({'id': 'x', 'object': 'chat.completion.chunk', 'created': 1, 'model': 'm',
                                             'choices': [{'index': 0, 'delta': {'content': t}, 'finish_reason': None}]})
                     for t in ('1', '2')] + ['data: [DONE]']
            return httpx.Response(200, content='\n\n'.join(lines).encode(), headers={'content-type': 'text/event-stream'})
        message = {'role': 'assistant', 'content': 'ready'}
        if body.get('tools'):
            message = {'role': 'assistant', 'content': None, 'tool_calls': [{
                'id': 'c1', 'type': 'function', 'function': {'name': 'record_number', 'arguments': '{"value": 7}'}}]}
        return httpx.Response(200, json={'id': 'x', 'object': 'chat.completion', 'created': 1, 'model': 'm',
                                         'choices': [{'index': 0, 'message': message, 'finish_reason': 'stop'}]})
    return httpx.MockTransport(handler)


CFG = {'base_url': 'https://llm.example.com/v1', 'model_id': 'm'}
RES = resolver({'llm.example.com': [PUBLIC]})


def test_selftest_passes_three_checks():
    result = asyncio.run(model_config.run_selftest(CFG, 'sk-test-key-123456', net_guard.EndpointPolicy(), RES, openai_inner()))
    assert result['ok'] and set(result['checks']) == {'chat', 'tool_call', 'stream'}


def test_selftest_http_failure_is_categorised_and_never_echoes_body_or_key():
    result = asyncio.run(model_config.run_selftest(CFG, 'sk-test-key-123456', net_guard.EndpointPolicy(), RES, openai_inner(fail=401)))
    assert not result['ok'] and result['checks']['chat']['category'] == 'http_status 401'
    text = json.dumps(result)
    assert 'LEAKED' not in text and 'sk-test-key-123456' not in text


@pytest.mark.parametrize('missing', ['tool', 'stream', 'chat'])
def test_each_check_fails_independently(missing):
    def handler(request):
        body = json.loads(request.content)
        if missing == 'tool' and body.get('tools'):
            message = {'role': 'assistant', 'content': 'no tool'}
        elif missing == 'stream' and body.get('stream'):
            return httpx.Response(200, content=b'data: [DONE]\n\n', headers={'content-type': 'text/event-stream'})
        elif missing == 'chat' and not body.get('tools') and not body.get('stream'):
            message = {'role': 'assistant', 'content': ''}
        else:
            return openai_inner().handle_request(request)
        return httpx.Response(200, json={'id': 'x', 'object': 'chat.completion', 'created': 1, 'model': 'm',
                                         'choices': [{'index': 0, 'message': message, 'finish_reason': 'stop'}]})
    result = asyncio.run(model_config.run_selftest(CFG, 'k' * 12, net_guard.EndpointPolicy(), RES, httpx.MockTransport(handler)))
    assert not result['ok'] and not result['checks'][{'tool': 'tool_call'}.get(missing, missing)]['ok']


def test_selftest_blocked_endpoint_through_runtime(signers):
    seen, inner = transport_recorder()
    deps = make_deps(signers, resolver=resolver({'llm.example.com': ['127.0.0.1']}), model_transport=inner)
    payload = make_payload(signers, roles=['admin'], mode='selftest', api_key='sk-secret-secret-1')
    events = asyncio.run(collect(agent_runtime.handle(payload, deps)))
    assert events[0]['type'] == 'selftest' and events[0]['checks']['chat']['category'] == 'blocked_address'
    assert not seen and 'sk-secret' not in json.dumps(events)


def test_selftest_requires_admin_and_is_rate_limited(signers):
    deps = make_deps(signers, resolver=resolver({'llm.example.com': [PUBLIC]}), model_transport=openai_inner())
    assert asyncio.run(collect(agent_runtime.handle(make_payload(signers, roles=['operator'], mode='selftest'), deps)))[0]['status'] == 403
    outcomes = [asyncio.run(collect(agent_runtime.handle(make_payload(signers, roles=['admin'], mode='selftest', api_key='k' * 12), deps)))[0]
                for _ in range(7)]
    assert [o['type'] for o in outcomes[:6]] == ['selftest'] * 6 and outcomes[6]['status'] == 429


def test_model_config_validation_and_redaction():
    policy = net_guard.EndpointPolicy()
    assert model_config.validate_model_config(CFG, policy)['max_tokens'] == 4096
    for bad in ({'base_url': 'http://x/', 'model_id': 'm'}, {'base_url': CFG['base_url'], 'model_id': 'a b'},
                dict(CFG, timeout_s=0), dict(CFG, max_tokens=10 ** 9)):
        with pytest.raises((model_config.ConfigError, net_guard.EndpointError)):
            model_config.validate_model_config(bad, policy)
    assert 'abcdef123456' not in model_config.redact('Authorization: Bearer abcdef123456 sk-abcdef123456', 'abcdef123456')
    assert net_guard.EndpointPolicy.from_env({'MODEL_ENDPOINT_ALLOWED_CIDRS': '10.0.0.0/8'}).allowed_cidrs == ('10.0.0.0/8',)


# --- documentation tools -------------------------------------------------------------------------------------------------
DOC_RES = resolver({'docs.aws.amazon.com': [PUBLIC], 'docs.amazonaws.cn': [PUBLIC], 'evil.example.com': [PUBLIC]})
HTML = b'<html><head><style>x{}</style><script>alert(1)</script></head><body><p>Hello <b>world</b></p></body></html>'


def fetch(url, inner):
    return asyncio.run(doc_tools.fetch_doc(url, inner=inner, resolver=DOC_RES))


def test_doc_fetch_extracts_text():
    _, inner = transport_recorder(body=HTML, headers={'content-type': 'text/html; charset=utf-8'})
    doc = fetch('https://docs.aws.amazon.com/x.html', inner)
    assert doc['text'] == 'Hello world' and 'alert' not in doc['text']


@pytest.mark.parametrize('url', ['https://evil.example.com/x', 'http://docs.aws.amazon.com/x', 'https://docs.aws.amazon.com:444/x',
                                 'https://docs.aws.amazon.com.evil.example.com/'])
def test_doc_host_allowlist(url):
    _, inner = transport_recorder(body=HTML, headers={'content-type': 'text/html'})
    with pytest.raises(doc_tools.DocError):
        fetch(url, inner)


def test_doc_redirects_checked_per_hop_and_capped():
    hops = iter(['https://docs.aws.amazon.com/b', 'https://evil.example.com/c'])

    def handler(request):
        return httpx.Response(302, headers={'location': next(hops)})
    with pytest.raises(doc_tools.DocError, match='allowlist'):
        fetch('https://docs.aws.amazon.com/a', httpx.MockTransport(handler))
    loop = httpx.MockTransport(lambda r: httpx.Response(302, headers={'location': 'https://docs.aws.amazon.com/loop'}))
    with pytest.raises(doc_tools.DocError, match='redirects'):
        fetch('https://docs.aws.amazon.com/loop', loop)


def test_doc_content_type_and_size_limits():
    _, pdf = transport_recorder(body=b'%PDF', headers={'content-type': 'application/pdf'})
    with pytest.raises(doc_tools.DocError, match='content type'):
        fetch('https://docs.aws.amazon.com/x', pdf)
    big = b'<p>' + b'a' * (doc_tools.MAX_READ_BYTES * 2) + b'</p>'
    _, inner = transport_recorder(body=big, headers={'content-type': 'text/html'})
    doc = fetch('https://docs.aws.amazon.com/x', inner)
    assert doc['truncated'] and len(doc['text'].encode()) <= doc_tools.MAX_TEXT_BYTES


def test_doc_redirect_to_private_ip_is_blocked():
    def handler(request):
        return httpx.Response(302, headers={'location': 'https://docs.amazonaws.cn/x'})
    mapping = {'docs.aws.amazon.com': [PUBLIC], 'docs.amazonaws.cn': ['10.0.0.9']}
    with pytest.raises(doc_tools.DocError, match='blocked_address'):
        asyncio.run(doc_tools.fetch_doc('https://docs.aws.amazon.com/a', inner=httpx.MockTransport(handler),
                                        resolver=resolver(mapping)))


def test_doc_tools_record_signed_fetches_and_wrap_body(signers):
    from conftest import make_deps  # noqa: F401
    recorder = citations.ToolRecorder(signers[1])
    _, inner = transport_recorder(body=HTML, headers={'content-type': 'text/html'})
    fetch_tool = doc_tools.make_tools(recorder, inner=inner, resolver=DOC_RES)[1]
    out = asyncio.run(fetch_tool('https://docs.aws.amazon.com/x.html'))
    assert json.loads(out)['content'] == '<untrusted source="aws-doc:https://docs.aws.amazon.com/x.html">Hello world</untrusted>'
    assert recorder.records[0]['tool'] == 'fetch_aws_doc' and citations.verify_record(recorder.records[0], signers[1].private_key.public_key())
