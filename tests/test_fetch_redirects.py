"""
Remote fetches keep their host pin on every redirect (AWS Security Agent
scan-6962d4fb LOW, content enrichment follows redirects): requests and urllib
follow redirects by default, so a trusted URL that redirected elsewhere had its
final, untrusted body parsed as AWS content or as the WA framework TOC.
"""
import sys
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils.ContentEnrichment.base_interfaces import ContentFetchError  # noqa: E402
from utils.ContentEnrichment.content_aggregator import ContentAggregator  # noqa: E402
from frameworks.WA.catalog import _DocsOnlyRedirects  # noqa: E402

FEED = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
<item><title>New feature</title><link>https://aws.amazon.com/about-aws/whats-new/x</link>
<description>d</description></item></channel></rss>"""


class _Response:
    def __init__(self, status=200, location=None, content=FEED):
        self.status_code = status
        self.headers = {'Location': location} if location else {}
        self.content = content
        self.is_redirect = location is not None

    def raise_for_status(self):
        pass


class _Session:
    def __init__(self, responses):
        self.responses = responses
        self.requested = []

    def get(self, url, timeout=None, allow_redirects=True):
        assert allow_redirects is False
        self.requested.append(url)
        return self.responses[url]


def _aggregator(responses):
    aggregator = ContentAggregator.__new__(ContentAggregator)
    aggregator.session = _Session(responses)
    return aggregator


def test_redirect_to_an_untrusted_host_is_never_requested():
    start = 'https://aws.amazon.com/blogs/feed/'
    aggregator = _aggregator({start: _Response(301, 'https://evil.example/feed')})
    with pytest.raises(ContentFetchError, match='untrusted location'):
        aggregator.fetch_content(start)
    assert aggregator.session.requested == [start]


def test_redirect_to_plain_http_is_refused():
    start = 'https://aws.amazon.com/blogs/feed/'
    aggregator = _aggregator({start: _Response(302, 'http://aws.amazon.com/blogs/feed/')})
    with pytest.raises(ContentFetchError):
        aggregator.fetch_content(start)


def test_relative_redirect_within_the_trusted_host_is_followed():
    start = 'https://aws.amazon.com/blogs/feed'
    final = 'https://aws.amazon.com/blogs/feed/'
    aggregator = _aggregator({start: _Response(301, '/blogs/feed/'), final: _Response()})
    items = aggregator.fetch_content(start)
    assert aggregator.session.requested == [start, final]
    assert items


def test_redirect_loops_stop():
    start = 'https://aws.amazon.com/a'
    aggregator = _aggregator({start: _Response(302, start)})
    with pytest.raises(ContentFetchError, match='Too many redirects'):
        aggregator.fetch_content(start)


@pytest.mark.parametrize('target', [
    'https://evil.example/wellarchitected/latest/framework/toc-contents.json',
    'http://docs.aws.amazon.com/wellarchitected/latest/framework/toc-contents.json',
])
def test_wa_documentation_redirects_may_not_leave_docs_aws_amazon_com(target):
    request = urllib.request.Request('https://docs.aws.amazon.com/wellarchitected/latest/framework/toc-contents.json')
    with pytest.raises(ValueError, match='redirected outside'):
        _DocsOnlyRedirects().redirect_request(request, None, 301, 'Moved', {}, target)


def test_wa_documentation_redirect_within_docs_is_allowed():
    request = urllib.request.Request('https://docs.aws.amazon.com/wellarchitected/latest/framework/a.html')
    follow = _DocsOnlyRedirects().redirect_request(
        request, None, 301, 'Moved', {}, 'https://docs.aws.amazon.com/wellarchitected/latest/framework/b.html')
    assert follow.full_url.endswith('/b.html')


def test_wa_fetches_use_the_pinned_opener():
    for path in ('frameworks/WA/catalog.py', 'utils/WAReview.py'):
        assert 'urllib.request.urlopen(' not in (ROOT / path).read_text(encoding='utf-8'), path
