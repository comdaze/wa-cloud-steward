"""Per-request agent (design 3.1, 3.3, 4, 6.1): verify the token, build the role-specific tool set, run Strands.

Nothing about the caller is stored at module level: every request builds its own tools, hook, recorder and Agent, so two
concurrent requests with different roles cannot see each other's tools (design 3.3).

Events yielded (dicts): ``text``, ``tool`` (phase start/end), ``result`` (structured answer plus signed doc records),
``proposal``, ``selftest``, ``error`` (``status`` 403/400/429/500, ``code``; no model call happens after a 403).
"""

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Callable, Dict, List, Optional

import pydantic

import citations
import doc_tools
import invocation_token
import mcp_connection
import model_config
import net_guard
import prompts
import proposal
import skill_bundle
import untrusted

logger = logging.getLogger(__name__)

MAX_MESSAGES = 60
MAX_MESSAGE_CHARS = 60000
MAX_DRAFT_ROUNDS = proposal.MAX_VALIDATOR_ROUNDS
MCP_TOOLS = 'mcp'
DOC_TOOLS = ('search_aws_docs', 'fetch_aws_doc')
PROPOSAL_TOOLS = ('validate_iac', 'draft_proposal')


@dataclass
class RuntimeDeps:
    """Everything environment-specific, injected so tests need neither AWS nor a network."""
    audience: str
    public_key_provider: Callable[[], Any]
    record_signer: invocation_token.Signer
    endpoint_policy: net_guard.EndpointPolicy = field(default_factory=net_guard.EndpointPolicy)
    mcp_client_factory: Optional[Callable[[str], Any]] = None  # conversation_id -> strands MCPClient
    model_factory: Optional[Callable[[dict, str], Any]] = None  # (cleaned model cfg, api key) -> strands Model
    stored_key_reader: Callable[[], str] = lambda: ''  # Secrets Manager model-api-key (only the weekly selftest)
    validator: Callable[[str, str, str], dict] = lambda text, kind, region: {'status': 'unchecked'}
    library: Dict = field(default_factory=dict)
    skill: Dict = field(default_factory=lambda: {'prompt': '', 'digest': None, 'git_ref': 'unknown'})
    doc_transport: Any = None  # test hook: httpx transport under the documentation tools
    model_transport: Any = None  # test hook: httpx transport under the model client
    resolver: Callable = net_guard.system_resolver
    selftest_limiter: model_config.RateLimiter = field(default_factory=model_config.RateLimiter)
    digest_state: Dict[str, str] = field(default_factory=dict)  # per process: cold-start digest check result


@dataclass
class RequestState:
    claims: invocation_token.Claims
    recorder: citations.ToolRecorder
    processor: mcp_connection.ResultProcessor
    draft: Optional[proposal.ProposalDraft] = None
    draft_rounds: int = 0
    last_draft_result: Optional[dict] = None
    tool_names: List[str] = field(default_factory=list)


def tool_groups(roles, mode: str) -> set:
    """Which tool groups a caller gets (design 3.3). Pure function of the verified claims."""
    groups = {MCP_TOOLS, 'docs', 'read_more'}
    if mode == 'proposal' and set(roles) & {'operator', 'admin'}:
        groups.add('proposal')
    return groups


def _proposal_tools(state: RequestState, deps: RuntimeDeps, region_hint: str):
    from strands import tool

    @tool
    def validate_iac(artifact_type: str, content: str) -> str:
        """Check a CloudFormation template with cfn-lint and cfn-guard. Other artifact types are not checked.

        Args:
            artifact_type: cli, cloudformation, cdk or terraform.
            content: The artifact text.
        """
        if artifact_type != 'cloudformation':
            return json.dumps({'status': 'unchecked', 'note': artifact_type + ' is not validated'})
        result = deps.validator(content[:proposal.MAX_ARTIFACT_CHARS], 'cloudformation', region_hint)
        return json.dumps(untrusted.wrap_tool_result(result, 'validator', extra_keys=('message',)), ensure_ascii=False)

    @tool
    def draft_proposal(draft: proposal.ProposalDraft) -> str:
        """Submit the remediation proposal. Returns errors to fix, or accepted. At most 3 calls.

        Args:
            draft: The full proposal. Use a template_id from the library in execution when one fits.
        """
        state.draft_rounds += 1
        if state.draft_rounds > MAX_DRAFT_ROUNDS:
            return json.dumps({'accepted': False, 'errors': ['no more draft_proposal rounds']})
        try:  # Strands hands the argument over as a plain dict; validate it here with the full model
            draft = proposal.ProposalDraft.model_validate(draft)
        except pydantic.ValidationError as exc:
            return json.dumps({'accepted': False, 'errors': ['{}: {}'.format('/'.join(map(str, e['loc'])), e['msg'][:120])
                                                              for e in exc.errors()[:20]]})
        outcome = proposal.finalize(draft, library=deps.library, validator=deps.validator)
        state.last_draft_result = outcome
        if outcome['submittable']:
            state.draft = draft
            return json.dumps({'accepted': True, 'risk_level': outcome['risk']['risk_level'],
                               'partition_status': outcome['partition_status']})
        errors = list(outcome['validation']['errors'])
        errors += ['artifact {} failed validation'.format(a['type']) for a in outcome['validation']['artifacts']
                   if a['status'] == 'failed']
        if outcome['partition_status'] is None:
            errors.append('partition status cannot be determined: use a library template that supports partition {} '
                          'or remove hard-coded partition literals'.format(draft.target.partition))
        return json.dumps({'accepted': False, 'errors': errors[:20]})

    return [validate_iac, draft_proposal]


def build_tools(state: RequestState, deps: RuntimeDeps, mcp_tools: list, region_hint: str = 'us-east-1') -> list:
    groups = tool_groups(state.claims.roles, state.claims.mode)
    tools: list = []
    if MCP_TOOLS in groups:
        tools.extend(mcp_tools)
    if 'docs' in groups:
        tools.extend(doc_tools.make_tools(state.recorder, inner=deps.doc_transport, resolver=deps.resolver))
    if 'read_more' in groups:
        tools.append(state.processor.tool())
    if 'proposal' in groups:
        tools.extend(_proposal_tools(state, deps, region_hint))
    return tools


def _to_history(messages: Any):
    if (not isinstance(messages, list) or not messages or len(messages) > MAX_MESSAGES
            or messages[-1].get('role') != 'user'):
        raise ValueError('messages must end with a user message')
    history = []
    for message in messages:
        if (not isinstance(message, dict) or message.get('role') not in ('user', 'assistant')
                or not isinstance(message.get('content'), str) or len(message['content']) > MAX_MESSAGE_CHARS):
            raise ValueError('bad message')
        history.append({'role': message['role'], 'content': [{'text': message['content']}]})
    return history[:-1], messages[-1]['content']


async def handle(payload: dict, deps: RuntimeDeps, now: Optional[float] = None) -> AsyncIterator[dict]:
    """Entry point used by the Runtime app and by tests. Never logs ``payload``."""
    try:
        claims = invocation_token.verify_token(payload.get('token'), payload, public_key=deps.public_key_provider(),
                                               audience=deps.audience, now=now)
    except invocation_token.TokenError as exc:
        yield {'type': 'error', 'status': 403, 'code': exc.code}
        return
    except Exception:  # noqa: BLE001 - e.g. public key unavailable: fail closed
        logger.exception('token verification failed')
        yield {'type': 'error', 'status': 403, 'code': 'verification_unavailable'}
        return
    if claims.mode == 'selftest':
        async for event in _selftest(payload, claims, deps):
            yield event
        return
    async for event in _converse(payload, claims, deps):
        yield event


async def _selftest(payload: dict, claims: invocation_token.Claims, deps: RuntimeDeps):
    if not deps.selftest_limiter.allow(claims.sub):
        yield {'type': 'error', 'status': 429, 'code': 'selftest_rate_limited'}
        return
    cfg = payload.get('model') or {}
    key = deps.stored_key_reader() if cfg.get('use_stored_key') else str(payload.get('api_key') or '')
    try:
        if not key:
            raise model_config.ConfigError('no api key')
        result = await model_config.run_selftest(cfg, key, deps.endpoint_policy, deps.resolver, deps.model_transport)
    except net_guard.EndpointError as exc:
        result = {'ok': False, 'checks': {'endpoint': {'ok': False, 'category': exc.category}}}
    except model_config.ConfigError:
        result = {'ok': False, 'checks': {'config': {'ok': False, 'category': 'bad_config'}}}
    yield {'type': 'selftest', **result}


async def _converse(payload: dict, claims: invocation_token.Claims, deps: RuntimeDeps):
    from strands import Agent
    try:
        history, prompt = _to_history(payload.get('messages'))
        cfg = model_config.validate_model_config(payload.get('model'), deps.endpoint_policy)
    except (ValueError, net_guard.EndpointError, model_config.ConfigError) as exc:
        yield {'type': 'error', 'status': 400, 'code': 'bad_request', 'detail': str(exc)[:120]}
        return
    api_key = deps.stored_key_reader()
    state = RequestState(claims=claims, recorder=citations.ToolRecorder(deps.record_signer),
                         processor=mcp_connection.ResultProcessor())
    client = deps.mcp_client_factory(claims.conv) if deps.mcp_client_factory else None
    mcp_tools: list = []
    try:
        if client is not None:
            await asyncio.to_thread(client.start)
            mcp_tools = await asyncio.to_thread(_list_tools, client)
            await _digest_check(client, deps)
        tools = build_tools(state, deps, mcp_tools, (payload.get('context') or {}).get('region', 'us-east-1'))
        state.tool_names = sorted(t.tool_name for t in tools)
        model = (deps.model_factory or _default_model_factory(deps))(cfg, api_key)
        agent = Agent(model=model, tools=tools, messages=history, callback_handler=None, hooks=[state.processor],
                      system_prompt=prompts.build_system_prompt(payload.get('locale', 'en'), claims.mode,
                                                                deps.skill['prompt']),
                      load_tools_from_directory=False)
        seen, final = set(), None
        async for event in agent.stream_async(prompt, structured_output_model=citations.AgentAnswer):
            if 'data' in event:
                yield {'type': 'text', 'delta': event['data']}
            tool_use = event.get('current_tool_use')
            if tool_use and tool_use.get('toolUseId') and tool_use['toolUseId'] not in seen:
                seen.add(tool_use['toolUseId'])
                yield {'type': 'tool', 'phase': 'start', 'name': tool_use.get('name'), 'id': tool_use['toolUseId']}
            message = event.get('message')
            if message and message.get('role') == 'user':
                for block in message.get('content', []):
                    if 'toolResult' in block:
                        yield {'type': 'tool', 'phase': 'end', 'id': block['toolResult']['toolUseId'],
                               'status': block['toolResult'].get('status')}
            if 'result' in event:
                final = event['result']
        answer = getattr(final, 'structured_output', None)
        if isinstance(answer, citations.AgentAnswer):
            records = state.recorder.finalize(answer.citations)
            yield {'type': 'result', 'structured': answer.model_dump(), 'records': records}
        else:
            yield {'type': 'result', 'structured': None, 'note': 'no structured citations',
                   'text': str(final)[:20000] if final is not None else ''}
        if claims.mode == 'proposal':
            yield {'type': 'proposal', 'draft': state.draft.model_dump() if state.draft else None,
                   'rounds': state.draft_rounds, 'last_check': state.last_draft_result and {
                       k: state.last_draft_result[k] for k in ('risk', 'partition_status', 'validation', 'submittable')}}
    except Exception as exc:  # noqa: BLE001 - the stream must end with a typed error, never a stack trace
        logger.error('agent failed: %s', model_config.redact(type(exc).__name__, api_key))
        yield {'type': 'error', 'status': 500, 'code': 'agent_failed', 'category': net_guard.classify_exception(exc)}
    finally:
        if client is not None:
            await asyncio.to_thread(client.stop, None, None, None)


def _list_tools(client) -> list:
    tools, token = [], None
    while True:
        page = client.list_tools_sync(token)
        tools.extend(page)
        token = getattr(page, 'pagination_token', None)
        if not token:
            return tools


async def _digest_check(client, deps: RuntimeDeps) -> None:
    if 'result' in deps.digest_state:
        return

    def read(uri: str) -> str:
        result = client.read_resource_sync(uri)
        return ''.join(getattr(c, 'text', '') for c in result.contents)
    deps.digest_state['result'] = await asyncio.to_thread(skill_bundle.check_digest, deps.skill, read)


def _default_model_factory(deps: RuntimeDeps):
    return lambda cfg, key: model_config.make_strands_model(cfg, key, deps.endpoint_policy, deps.resolver,
                                                              deps.model_transport)
