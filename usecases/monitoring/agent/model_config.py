"""Model configuration, SSRF-safe model client and connectivity self-test (design 5).

The same pinned transport (net_guard.PinnedTransport) serves normal model calls and the self-test, so the checks in 5.3
run on every connection, not only when the configuration is saved. The API key is only ever held in memory and is
scrubbed from anything that could reach logs or the portal.
"""

import json
import re
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, Optional

import httpx

import net_guard

MODEL_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$')
DEFAULT_TIMEOUT_S = 60
MAX_TIMEOUT_S = 120
DEFAULT_MAX_TOKENS = 4096
MAX_MAX_TOKENS = 32768
SELFTEST_PER_MINUTE = 6


class ConfigError(ValueError):
    pass


def validate_model_config(cfg: dict, policy: net_guard.EndpointPolicy) -> dict:
    """Return the cleaned non-secret config or raise ``ConfigError``/``EndpointError`` (no network access)."""
    if not isinstance(cfg, dict):
        raise ConfigError('model config missing')
    net_guard.validate_url(str(cfg.get('base_url', '')), policy)
    model_id = str(cfg.get('model_id', ''))
    if not MODEL_ID.fullmatch(model_id):
        raise ConfigError('bad model id')
    try:
        timeout = float(cfg.get('timeout_s', DEFAULT_TIMEOUT_S))
        max_tokens = int(cfg.get('max_tokens', DEFAULT_MAX_TOKENS))
    except (TypeError, ValueError):
        raise ConfigError('bad timeout or max_tokens')
    if not 1 <= timeout <= MAX_TIMEOUT_S or not 64 <= max_tokens <= MAX_MAX_TOKENS:
        raise ConfigError('timeout or max_tokens out of range')
    return {'base_url': str(cfg['base_url']), 'model_id': model_id, 'timeout_s': timeout, 'max_tokens': max_tokens}


def redact(text: str, *secrets: Optional[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, '***')
    return re.sub(r'(?i)(bearer\s+|sk-)[A-Za-z0-9._-]{8,}', r'\1***', text)


def make_http_client(cfg: dict, policy: net_guard.EndpointPolicy, resolver=net_guard.system_resolver,
                     inner: Optional[httpx.AsyncBaseTransport] = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=net_guard.PinnedTransport(policy, resolver, inner=inner),
                             follow_redirects=False, timeout=httpx.Timeout(cfg['timeout_s'], connect=10.0))


def make_openai_client(cfg: dict, api_key: str, http_client: httpx.AsyncClient):
    from openai import AsyncOpenAI
    return AsyncOpenAI(base_url=cfg['base_url'], api_key=api_key, http_client=http_client, max_retries=0,
                       timeout=cfg['timeout_s'])


def make_strands_model(cfg: dict, api_key: str, policy: net_guard.EndpointPolicy,
                       resolver=net_guard.system_resolver, inner=None):
    """Strands OpenAI provider over the SSRF-safe client."""
    from strands.models.openai import OpenAIModel
    client = make_openai_client(cfg, api_key, make_http_client(cfg, policy, resolver, inner))
    return OpenAIModel(client=client, model_id=cfg['model_id'], params={'max_tokens': cfg['max_tokens']})


class RateLimiter:
    """Sliding window per key, in process memory (the portal enforces the shared limit; this is a second guard)."""

    def __init__(self, limit: int = SELFTEST_PER_MINUTE, window: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.limit, self.window, self.clock = limit, window, clock
        self.hits: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = self.clock()
        hits = self.hits[key]
        while hits and now - hits[0] > self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            return False
        hits.append(now)
        return True


_TEST_TOOL = {'type': 'function', 'function': {
    'name': 'record_number', 'description': 'Record a number.',
    'parameters': {'type': 'object', 'properties': {'value': {'type': 'integer'}}, 'required': ['value'],
                   'additionalProperties': False}}}


async def _check_chat(client, cfg):
    response = await client.chat.completions.create(
        model=cfg['model_id'], messages=[{'role': 'user', 'content': 'Reply with the single word: ready'}],
        max_tokens=min(cfg['max_tokens'], 64))
    content = (response.choices[0].message.content or '').strip()
    if not content:
        raise ValueError('empty')


async def _check_tool(client, cfg):
    response = await client.chat.completions.create(
        model=cfg['model_id'], max_tokens=min(cfg['max_tokens'], 128), tools=[_TEST_TOOL],
        tool_choice={'type': 'function', 'function': {'name': 'record_number'}},
        messages=[{'role': 'user', 'content': 'Call record_number with value 7.'}])
    calls = response.choices[0].message.tool_calls or []
    if len(calls) != 1 or calls[0].function.name != 'record_number':
        raise ValueError('no tool call')
    args = json.loads(calls[0].function.arguments)
    if set(args) != {'value'} or not isinstance(args['value'], int) or isinstance(args['value'], bool):
        raise ValueError('bad arguments')


async def _check_stream(client, cfg):
    stream = await client.chat.completions.create(
        model=cfg['model_id'], messages=[{'role': 'user', 'content': 'Count from 1 to 5.'}],
        max_tokens=min(cfg['max_tokens'], 128), stream=True)
    chunks = 0
    async for chunk in stream:
        if chunk.choices and chunk.choices[0].delta and chunk.choices[0].delta.content:
            chunks += 1
    if chunks < 1:
        raise ValueError('no incremental content')


async def run_selftest(cfg: dict, api_key: str, policy: net_guard.EndpointPolicy, resolver=net_guard.system_resolver,
                       inner=None) -> dict:
    """Three checks (design 5.2). Failure output carries a category only: never a response body or the key."""
    cfg = validate_model_config(cfg, policy)
    results = {}
    http = make_http_client(cfg, policy, resolver, inner)
    client = make_openai_client(cfg, api_key, http)
    try:
        for name, check in (('chat', _check_chat), ('tool_call', _check_tool), ('stream', _check_stream)):
            try:
                await check(client, cfg)
                results[name] = {'ok': True}
            except ValueError:
                results[name] = {'ok': False, 'category': 'bad_response'}
            except Exception as exc:  # noqa: BLE001 - mapped to a fixed category, nothing from the exception is echoed
                results[name] = {'ok': False, 'category': net_guard.classify_exception(exc)}
    finally:
        await http.aclose()
    return {'ok': all(r['ok'] for r in results.values()), 'checks': results}
