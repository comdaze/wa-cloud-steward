"""MCP connection and tool-result handling (design 4.1).

* Direct SigV4 connection to the phase 2 MCP Runtime with ``mcp-proxy-for-aws``'s library transport (no stdio proxy).
  Strands' ``MCPClient(transport_callable=...)`` accepts that transport, and the transport takes static ``headers``.
  One client is built per request and each request belongs to one conversation, so the per-conversation
  ``X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`` header needs no transport wrapper.
* Only the phase 2 tool names (design 4.3) are exposed to the model, whatever else the server lists.
* ``ResultProcessor`` (a Strands hook) keeps one copy of each result (``structuredContent`` preferred over
  ``content``), wraps account-controlled text (3.5) and cuts results above 16k tokens, keeping the rest behind a
  handle that the local read-only ``read_more`` tool pages through.
"""

import hashlib
import json
import logging
import uuid
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote

import untrusted

logger = logging.getLogger(__name__)

SESSION_HEADER = 'X-Amzn-Bedrock-AgentCore-Runtime-Session-Id'
MAX_RESULT_TOKENS = 16000
# Phase 2 design 4.3 tool contract.
MCP_TOOL_NAMES = (
    'list_accounts', 'list_organizational_units', 'get_posture', 'query_findings', 'get_finding_history', 'get_trend',
    'list_runs', 'get_run', 'read_summary_report', 'read_remediation_report', 'read_wa_status', 'explain_check',
    'list_exceptions')


def session_id_for(conversation_id: str) -> str:
    """Runtime session id for one conversation: stable across its requests, different between conversations.

    Hashed so the id does not expose the portal's conversation id in CloudTrail; the portal computes the same value
    when it writes the audit mapping. Length 54, characters [a-z0-9-] (AgentCore wants 33+ characters; unverified, design 10).
    """
    return 'ssmon-' + hashlib.sha256(conversation_id.encode('utf-8')).hexdigest()[:48]


def runtime_url(runtime_arn: str, region: str) -> str:
    domain = 'amazonaws.com.cn' if region.startswith('cn-') else 'amazonaws.com'
    return 'https://bedrock-agentcore.{}.{}/runtimes/{}/invocations?qualifier=DEFAULT'.format(
        region, domain, quote(runtime_arn, safe=''))


def make_client(url: str, region: str, conversation_id: str, *, credentials=None, timeout: float = 60,
                tool_names=MCP_TOOL_NAMES, extra_headers: Optional[Dict[str, str]] = None):
    """Return a Strands ``MCPClient`` bound to this conversation's Runtime session."""
    from mcp_proxy_for_aws.client import aws_iam_streamablehttp_client
    from strands.tools.mcp import MCPClient

    headers = {SESSION_HEADER: session_id_for(conversation_id), **(extra_headers or {})}

    def transport():
        return aws_iam_streamablehttp_client(
            endpoint=url, aws_service='bedrock-agentcore', aws_region=region, credentials=credentials,
            headers=headers, timeout=timeout)

    return MCPClient(transport, startup_timeout=30, tool_filters={'allowed': list(tool_names)})


def estimate_tokens(text: str) -> int:
    """Conservative estimate without a tokenizer: ASCII ~4 chars/token, every other character ~1 token."""
    ascii_chars = sum(1 for c in text if ord(c) < 128)
    return ascii_chars // 4 + (len(text) - ascii_chars) + 1


def _largest_list(data: Any):
    if isinstance(data, dict):
        best = None
        for key, value in data.items():
            if isinstance(value, list) and value and (best is None or len(value) > len(data[best])):
                best = key
        return best
    return None


def _wrap_unkeyed(value: Any, source: str) -> Any:
    """Wrap the strings reached from the top of a result through lists only: no field name says what they are."""
    if isinstance(value, str):
        return untrusted.wrap(value, source, max_chars=len(value))
    if isinstance(value, list):
        return [_wrap_unkeyed(item, source) for item in value]
    return value


class ResultProcessor:
    """Strands HookProvider: post-process MCP tool results before the model sees them."""

    def __init__(self, max_tokens: int = MAX_RESULT_TOKENS, mcp_tool_names=MCP_TOOL_NAMES):
        self.max_tokens = max_tokens
        self.mcp_tool_names = frozenset(mcp_tool_names)
        self.handles: Dict[str, dict] = {}

    # --- hook registration -------------------------------------------------------------------------------------
    def register_hooks(self, registry, **kwargs) -> None:
        from strands.hooks import AfterToolCallEvent
        registry.add_callback(AfterToolCallEvent, self._after_tool)

    def _after_tool(self, event) -> None:
        name = (event.tool_use or {}).get('name')
        if name not in self.mcp_tool_names or not isinstance(event.result, dict):
            return
        # Also when the tool raised: the executor's error result carries str(exception), which can echo the
        # arguments, and the model may have copied those from account data.
        event.result = self.process(event.result, name)

    # --- processing --------------------------------------------------------------------------------------------
    def process(self, result: dict, tool_name: str) -> dict:
        """Return a result with exactly one copy of the payload, wrapped and within the token budget."""
        if result.get('status') == 'error' or result.get('isError'):
            texts = [c.get('text', '') for c in result.get('content', []) if 'text' in c]
            # An error can echo an argument the model copied from account data: it is untrusted text too.
            return {'toolUseId': result['toolUseId'], 'status': 'error',
                    'content': [{'text': untrusted.wrap(' '.join(texts), 'mcp-error:' + tool_name, 1000)}]}
        if result.get('structuredContent') is not None:
            payload = result['structuredContent']
        else:
            texts = [c['text'] for c in result.get('content', []) if 'text' in c]
            text = '\n'.join(texts)
            try:
                payload = json.loads(text)
            except ValueError:
                payload = text
        if isinstance(payload, str):
            # No field names to go by (plain text or a JSON string): the whole result is untrusted text.
            payload = {'text': untrusted.wrap(payload, 'mcp:' + tool_name, max_chars=len(payload))}
        payload = untrusted.wrap_tool_result(_wrap_unkeyed(payload, 'mcp:' + tool_name), 'mcp:' + tool_name)
        body = json.dumps(payload, ensure_ascii=False, separators=(',', ':'))
        if estimate_tokens(body) > self.max_tokens:
            payload = self._truncate(payload)
            body = json.dumps(payload, ensure_ascii=False, separators=(',', ':'))
        return {'toolUseId': result['toolUseId'], 'status': 'success', 'content': [{'text': body}]}

    def _truncate(self, payload: Any) -> Any:
        handle = uuid.uuid4().hex[:16]
        key = _largest_list(payload)
        if key is None:
            text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
            kept = self._fit_text(text, 0)
            self.handles[handle] = {'kind': 'text', 'data': text}
            return {'text': text[:kept], '_truncated': {'handle': handle, 'next_offset': kept, 'total_chars': len(text),
                                                        'how_to_continue': 'call read_more with this handle and offset'}}
        items = payload[key]
        base = {k: v for k, v in payload.items() if k != key}
        count = self._fit_items(items, base, key, 0)
        self.handles[handle] = {'kind': 'list', 'data': items, 'key': key}
        out = dict(base)
        out[key] = items[:count]
        out['_truncated'] = {'handle': handle, 'list': key, 'next_offset': count, 'total_items': len(items),
                             'how_to_continue': 'call read_more with this handle and offset'}
        return out

    def _fit_items(self, items: list, base: dict, key: str, start: int) -> int:
        budget = self.max_tokens - estimate_tokens(json.dumps(base, ensure_ascii=False)) - 200
        used, count = 0, 0
        for item in items[start:]:
            cost = estimate_tokens(json.dumps(item, ensure_ascii=False, separators=(',', ':')))
            if used + cost > budget:
                break
            used += cost
            count += 1
        return start + max(count, 1 if items[start:] else 0)  # always make progress

    def _fit_text(self, text: str, start: int) -> int:
        end = start + self.max_tokens * 2
        while end > start + 1 and estimate_tokens(text[start:end]) > self.max_tokens - 200:
            end = start + (end - start) * 3 // 4
        return min(end, len(text))

    def read_more(self, handle: str, offset: int) -> dict:
        entry = self.handles.get(handle)
        if entry is None:
            return {'error': 'unknown handle'}
        offset = max(int(offset), 0)
        if entry['kind'] == 'text':
            end = self._fit_text(entry['data'], offset)
            # A part starts where the last one stopped, often inside a wrapped value whose opening tag the model
            # saw in the previous part: wrap the part as a whole so no account text arrives outside a wrapper.
            part = entry['data'][offset:end]
            return {'text': untrusted.wrap(part, 'mcp:read_more', max_chars=len(part)),
                    'next_offset': end if end < len(entry['data']) else None}
        items = entry['data']
        end = self._fit_items(items, {}, entry['key'], offset)
        return {entry['key']: items[offset:end], 'next_offset': end if end < len(items) else None,
                'total_items': len(items)}

    def tool(self):
        """The local read-only continuation tool (registered for every role)."""
        from strands import tool
        processor = self

        @tool
        def read_more(handle: str, offset: int) -> str:
            """Read the next part of a tool result that was cut because it was too large.

            Args:
                handle: The handle from the _truncated field of the earlier result.
                offset: The next_offset value from the previous part.
            """
            result = untrusted.wrap_tool_result(processor.read_more(handle, offset), 'mcp:read_more')
            return json.dumps(result, ensure_ascii=False, separators=(',', ':'))

        return read_more
