"""AWS documentation tools (design 4.1): ``search_aws_docs`` and ``fetch_aws_doc``.

Limits: only docs.aws.amazon.com and docs.amazonaws.cn, https, port 443; at most 3 redirects with the host and IP
checks repeated on every hop; only text/html, text/markdown and application/xhtml+xml bodies; at most 512 KB read and
32 KB of text returned; the body is untrusted and is wrapped before the model sees it.
"""

import json
import re
from html.parser import HTMLParser
from typing import Callable, List, Optional

import httpx

import net_guard
import untrusted

DOC_HOSTS = ('docs.aws.amazon.com', 'docs.amazonaws.cn')
# shortcut: the search endpoint is the one the AWS documentation MCP server uses and its response shape is not
# documented; parsing is defensive and a failure returns an "unavailable" error. Verify at deployment (design 10).
SEARCH_URL = 'https://proxy.search.docs.aws.amazon.com/search'
SEARCH_HOST = 'proxy.search.docs.aws.amazon.com'
MAX_REDIRECTS = 3
MAX_READ_BYTES = 512 * 1024
MAX_TEXT_BYTES = 32 * 1024
ACCEPTED_TYPES = ('text/html', 'text/markdown', 'application/xhtml+xml')
POLICY = net_guard.EndpointPolicy(allowed_ports=(443,))


class DocError(Exception):
    pass


class _TextExtractor(HTMLParser):
    SKIP = {'script', 'style', 'noscript', 'template', 'svg', 'nav', 'footer', 'header'}
    BREAK = {'p', 'br', 'li', 'tr', 'div', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'pre', 'section', 'table'}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self._skip += 1
        elif tag in self.BREAK:
            self.parts.append('\n')

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        elif tag in self.BREAK:
            self.parts.append('\n')

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    text = ''.join(parser.parts)
    return re.sub(r'\n\s*\n+', '\n\n', re.sub(r'[ \t\r\f\v]+', ' ', text)).strip()


def _client(inner, resolver, hosts) -> httpx.AsyncClient:
    transport = net_guard.PinnedTransport(POLICY, resolver, inner=inner, allowed_hosts=hosts,
                                          allow_redirect_responses=True)
    return httpx.AsyncClient(transport=transport, follow_redirects=False, timeout=httpx.Timeout(15.0),
                             headers={'User-Agent': 'service-screener-monitor-agent', 'Accept': ','.join(ACCEPTED_TYPES)})


async def fetch_doc(url: str, *, inner=None, resolver=net_guard.system_resolver) -> dict:
    """Fetch one documentation page. Returns {'url', 'final_url', 'text', 'truncated', 'content_type'}."""
    current = url
    async with _client(inner, resolver, DOC_HOSTS) as client:
        for hop in range(MAX_REDIRECTS + 1):
            try:
                net_guard.validate_url(current, POLICY, DOC_HOSTS)
            except net_guard.EndpointError:
                raise DocError('host is not on the documentation allowlist')
            try:
                async with client.stream('GET', current) as response:
                    if 300 <= response.status_code < 400:
                        location = response.headers.get('location')
                        if not location or hop == MAX_REDIRECTS:
                            raise DocError('too many redirects')
                        current = str(httpx.URL(current).join(location))
                        continue
                    if response.status_code != 200:
                        raise DocError('documentation unavailable (HTTP {})'.format(response.status_code))
                    content_type = response.headers.get('content-type', '').split(';')[0].strip().lower()
                    if content_type not in ACCEPTED_TYPES:
                        raise DocError('content type {!r} is not accepted'.format(content_type))
                    body = b''
                    async for chunk in response.aiter_bytes():
                        body += chunk
                        if len(body) >= MAX_READ_BYTES:
                            body = body[:MAX_READ_BYTES]
                            break
            except net_guard.EndpointError as exc:
                raise DocError('documentation unavailable ({})'.format(exc.category))
            except httpx.HTTPError as exc:
                raise DocError('documentation unavailable ({})'.format(net_guard.classify_exception(exc)))
            raw = body.decode(response.encoding or 'utf-8', errors='replace')
            text = html_to_text(raw) if content_type != 'text/markdown' else raw
            encoded = text.encode('utf-8')
            truncated = len(encoded) > MAX_TEXT_BYTES
            text = encoded[:MAX_TEXT_BYTES].decode('utf-8', errors='ignore')
            return {'url': url, 'final_url': current, 'text': text, 'truncated': truncated,
                    'content_type': content_type}
    raise DocError('too many redirects')


async def search_docs(query: str, *, limit: int = 8, inner=None, resolver=net_guard.system_resolver,
                      search_url: str = SEARCH_URL) -> List[dict]:
    query = str(query).strip()[:200]
    if not query:
        raise DocError('empty query')
    host = net_guard.validate_url(search_url, POLICY)[0]
    try:
        async with _client(inner, resolver, (host,) + DOC_HOSTS) as client:
            response = await client.post(search_url, json={'textQuery': {'input': query}, 'contentSources': ['docs'],
                                                           'queryContext': {'searchIntent': 'general'}})
        if response.status_code != 200:
            raise DocError('documentation search unavailable (HTTP {})'.format(response.status_code))
        data = json.loads(response.content[:MAX_READ_BYTES])
    except net_guard.EndpointError as exc:
        raise DocError('documentation search unavailable ({})'.format(exc.category))
    except (httpx.HTTPError, ValueError) as exc:
        raise DocError('documentation search unavailable ({})'.format(net_guard.classify_exception(exc)))
    results = []
    for item in (data.get('suggestions') or data.get('results') or [])[:50]:
        node = item.get('textExcerptSuggestion', item) if isinstance(item, dict) else {}
        link = node.get('link') or node.get('url')
        if not link:
            continue
        try:
            net_guard.validate_url(link, POLICY, DOC_HOSTS)
        except net_guard.EndpointError:
            continue
        results.append({'url': link, 'title': node.get('title', ''), 'summary': node.get('summary', '')})
        if len(results) >= limit:
            break
    return results


def make_tools(recorder, *, inner=None, resolver: Callable = net_guard.system_resolver):
    """Strands tools bound to one request's recorder. Nothing is shared between requests."""
    from strands import tool

    @tool
    async def search_aws_docs(query: str) -> str:
        """Search the AWS documentation. Returns candidate pages; fetch one with fetch_aws_doc before citing it.

        Args:
            query: Search words, at most 200 characters.
        """
        try:
            results = await search_docs(query, inner=inner, resolver=resolver)
        except DocError as exc:
            return 'ERROR: ' + str(exc)
        body = json.dumps(untrusted.wrap_tool_result(
            results, 'aws-docs-search', extra_keys=('title', 'summary')), ensure_ascii=False)
        recorder.record('search_aws_docs', {'query': query}, body, urls=[])
        return body

    @tool
    async def fetch_aws_doc(url: str) -> str:
        """Fetch one AWS documentation page (docs.aws.amazon.com or docs.amazonaws.cn) as text.

        Args:
            url: Full https URL of the page.
        """
        try:
            doc = await fetch_doc(url, inner=inner, resolver=resolver)
        except DocError as exc:
            return 'ERROR: ' + str(exc)
        wrapped = untrusted.wrap(doc['text'], 'aws-doc:' + doc['final_url'], max_chars=MAX_TEXT_BYTES)
        recorder.record('fetch_aws_doc', {'url': url}, doc['text'], urls=[doc['url'], doc['final_url']],
                        document_text=doc['text'])
        return json.dumps({'url': doc['final_url'], 'truncated': doc['truncated'], 'content': wrapped},
                          ensure_ascii=False)

    return [search_aws_docs, fetch_aws_doc]
