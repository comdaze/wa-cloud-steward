"""
Security Agent LOW findings (scan-a7ec13d5):

- f-9f4a048d: the STS GlobalEndpointTokenVersion reset ran only if validation succeeded.
- f-e83030df: a batch manifest output_name of '..' escaped the run directory.
- f-47b798ac: --others mpe.id was spliced into the marker stack template.
- f-82b3b801: content-enrichment items skipped the link security check.
- f-76171125: RDS account-level answers were cached without the Region.
- f-93d321b2: the SQS wildcard-principal check crashed on a single-object
  Statement and accepted any Condition as scoping.
- f-750acf40: the scan lock followed a planted symlink.
- f-10b823fe: the suppressed card reused the non-suppressed card's count.
- f-2b0d33a9: the IAM role-last-used cache trusted any file and its mtime.
"""
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'skills' / 'aws-service-screener' / 'scripts'
sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import constants as _C  # noqa: E402
from utils.Config import Config  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


def test_sts_token_version_is_reset_even_when_validation_raises():
    source = (ROOT / 'main.py').read_text(encoding='utf-8')
    block = source[source.index('cav.setIamGlobalEndpointTokenVersion()'):]
    assert block.index('try:') < block.index('cav.runValidation()') < block.index('finally:') \
        < block.index('cav.resetIamGlobalEndpointTokenVersion()')


@pytest.mark.parametrize('name', ['..', '.', '.hidden'])
def test_batch_output_name_cannot_escape_the_run_directory(tmp_path, name):
    import run_batch
    manifest = tmp_path / 'accounts.csv'
    manifest.write_text('profile,account_id,partition,regions,output_name\n'
                        'p1,111122223333,aws-cn,cn-north-1,{}\n'.format(name), encoding='utf-8')
    with pytest.raises(ValueError, match='invalid output_name'):
        run_batch.load_manifest(manifest)


def test_run_account_refuses_an_escaping_row(tmp_path):
    import run_batch
    row = {'output_name': '../outside', 'account_id': '111122223333', 'profile': 'p1', 'partition': 'aws-cn',
           'regions': ['cn-north-1'], 'organization_id': '', 'organizational_unit': ''}
    with pytest.raises(RuntimeError, match='escapes the run directory'):
        run_batch.run_account(row, ROOT, SCRIPTS / 'run_scan.py', sys.executable, tmp_path / 'batch')


def test_marker_stack_description_rejects_template_syntax():
    from utils.CfnTrail import CfnTrail

    class Session:
        def client(self, *args, **kwargs):
            return object()

    Config.set('ssBoto', Session())
    trail = CfnTrail()
    trail.getRegion = lambda: 'cn-north-1'
    trail.boto3init(' --mpeid:abc-123')
    assert trail.additionalDesc == ' --mpeid:abc-123'
    with pytest.raises(ValueError, match='Marker stack description'):
        trail.boto3init("'\nResources:\n  X: {Type: AWS::IAM::Role}")
    main = (ROOT / 'main.py').read_text(encoding='utf-8')
    assert "re.fullmatch(r'[A-Za-z0-9._-]{1,64}', str(mpeid))" in main


def test_content_items_with_untrusted_links_are_dropped():
    from utils.ContentEnrichment.content_processor import ContentProcessor
    from utils.ContentEnrichment.models import ContentItem

    def item(url):
        return ContentItem(id='1', title='New feature', summary='Details', url=url,
                           publish_date=datetime.now(), category='best-practices', source='aws',
                           tags=[], relevance_score=0.0, is_new=True)

    processor = ContentProcessor()
    assert processor.process_single_item(item('https://aws.amazon.com/about-aws/whats-new/x')) is not None
    for url in ('javascript:alert(1)', 'http://aws.amazon.com/x', 'https://evil.example/x',
                'https://aws.amazon.com.evil.example/x'):
        assert processor.process_single_item(item(url)) is None, url


def test_rds_account_level_cache_keys_include_account_and_region():
    from services.rds.drivers.RdsCommon import RdsCommon

    class Client:
        class meta:
            region_name = 'cn-northwest-1'

    driver = RdsCommon.__new__(RdsCommon)
    driver.rdsClient = Client()
    Config.set('stsInfo', {'Account': '111122223333'})
    assert driver._regionScopedCacheKey('rds::EventSubscriptions') == \
        'rds::EventSubscriptions::111122223333::cn-northwest-1'


def _sqs(policy):
    from services.sqs.drivers.SqsQueueDriver import SqsQueueDriver
    driver = SqsQueueDriver.__new__(SqsQueueDriver)
    driver.results = {}
    driver.attributes = {'Policy': json.dumps(policy) if not isinstance(policy, str) else policy}
    driver._checkWildcardPrincipalDetection()
    return driver.results['WildcardPrincipalDetection'][0]


def test_sqs_wildcard_principal_check_uses_shared_policy_rules():
    public = {'Effect': 'Allow', 'Principal': '*', 'Action': 'sqs:SendMessage', 'Resource': '*'}
    # A single-object Statement no longer crashes and is still public.
    assert _sqs({'Statement': public}) == -1
    # Conditions that restrict nothing keep the finding.
    assert _sqs({'Statement': [dict(public, Condition={'StringNotEquals': {'aws:SourceAccount': '0'}})]}) == -1
    assert _sqs({'Statement': [dict(public, Condition={'StringEquals': {'aws:SourceArn': '*'}})]}) == -1
    # A concrete scoping condition downgrades it to a warning.
    assert _sqs({'Statement': [dict(public, Condition={'ArnEquals': {
        'aws:SourceArn': 'arn:aws-cn:sns:cn-north-1:111122223333:t'}})]}) == 0
    # Deny statements with a wildcard principal restrict access, they do not open it.
    assert _sqs({'Statement': [dict(public, Effect='Deny')]}) == 1
    assert _sqs('{not json') == -1


def test_scan_lock_does_not_follow_a_planted_symlink(tmp_path):
    from utils.ScanLock import ScanLock
    victim = tmp_path / 'victim.txt'
    victim.write_text('keep me', encoding='utf-8')
    victim.chmod(0o644)
    (tmp_path / '.service-screener.lock').symlink_to(victim)
    with pytest.raises(OSError):
        ScanLock(tmp_path).acquire()
    assert victim.read_text(encoding='utf-8') == 'keep me'
    assert victim.stat().st_mode & 0o777 == 0o644


def test_suppressed_card_counts_only_suppressed_resources(monkeypatch):
    from services.Reporter import Reporter
    reporter = Reporter.__new__(Reporter)
    reporter.service = 's3'
    reporter.config = {'BucketVersioning': {
        '^description': '{$COUNT} buckets have versioning off', 'shortDesc': 'Enable versioning',
        'criticality': 'M', 'category': 'R', 'ref': [], 'remediation': 'aws s3api x --bucket {ResourceName}'}}
    reporter.summary = {'BucketVersioning': ['Bucket::a', 'Bucket::b', 'Bucket::c']}
    reporter.summaryRegion = {'BucketVersioning': {'cn-north-1': ['Bucket::a', 'Bucket::b', 'Bucket::c']}}
    reporter.suppressedSummary = {'BucketVersioning': ['Bucket::z']}
    reporter.suppressedSummaryRegion = {'BucketVersioning': {'cn-north-1': ['Bucket::z']}}
    reporter.detail = {}
    reporter.cardSummary = {}
    monkeypatch.setattr(Reporter, '_checkCategory', lambda self, check: 'R')
    monkeypatch.setattr(Reporter, '_checkCriticality', lambda self, check: 'M')
    reporter.findingsCount = 0
    try:
        reporter.getSummary()
    except Exception:
        pass  # only the two cards are under test; dashboard counters need full scan state
    card = reporter.cardSummary['BucketVersioning']
    suppressed = reporter.suppressedCardSummary.get('BucketVersioning') if hasattr(reporter, 'suppressedCardSummary') else None
    assert '<u>3</u>' in card['^description']
    assert suppressed is not None and '<u>1</u>' in suppressed['^description']
    assert list(suppressed['__remediationByResource']['cn-north-1']) == ['Bucket::z']
    assert '{$COUNT}' in reporter.config['BucketVersioning']['^description']


def _cache_env(tmp_path, monkeypatch):
    from utils.IamRoleLastUsedCache import IamRoleLastUsedCache
    monkeypatch.setattr(_C, 'IAM_ROLE_CACHE_DIR', str(tmp_path / 'cache'))
    return IamRoleLastUsedCache


def test_role_cache_round_trip_is_private_and_account_bound(tmp_path, monkeypatch):
    cache = _cache_env(tmp_path, monkeypatch)
    used = datetime(2026, 11, 1, tzinfo=timezone.utc)
    cache.save('111122223333', {'app': {'LastUsedDate': used, 'Region': 'cn-north-1'}})
    path = Path(cache._cacheFilePath('111122223333'))
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert cache.load('111122223333') == {'app': {'LastUsedDate': used, 'Region': 'cn-north-1'}}
    # A file copied into another account's slot is ignored.
    other = Path(cache._cacheFilePath('222233334444'))
    other.parent.mkdir(mode=0o700)
    other.write_bytes(path.read_bytes())
    other.chmod(0o600)
    assert cache.load('222233334444') == {}


def test_role_cache_rejects_tampered_or_stale_files(tmp_path, monkeypatch):
    cache = _cache_env(tmp_path, monkeypatch)
    cache.save('111122223333', {'app': {}})
    path = Path(cache._cacheFilePath('111122223333'))
    path.chmod(0o666)
    assert cache.load('111122223333') == {}
    path.chmod(0o600)
    payload = json.loads(path.read_text(encoding='utf-8'))
    payload['generated_at'] = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat()
    path.write_text(json.dumps(payload), encoding='utf-8')
    os.utime(path)  # a fresh mtime must not extend the TTL
    assert cache.load('111122223333') == {}
    path.write_text(json.dumps({'app': {}}), encoding='utf-8')  # old unversioned format
    assert cache.load('111122223333') == {}


def test_get_partition_falls_back_for_unknown_regions():
    from utils.AwsPartition import get_global_region, get_partition
    assert get_partition('GLOBAL') == 'aws'
    assert get_global_region('GLOBAL') == 'us-east-1'
