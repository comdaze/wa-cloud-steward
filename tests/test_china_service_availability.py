"""Services or features absent from AWS China must become coverage gaps.

They must not produce findings, passes, or minutes of connection retries.
"""

import socket
from types import SimpleNamespace

import botocore
import pytest

from utils import ServiceAvailability
from utils.Config import Config
from utils.SummaryReport import _coverage_gaps, render_markdown


MISSING_HOSTS = {
    'bedrock.cn-north-1.amazonaws.com.cn',
    'bedrock-agent.cn-north-1.amazonaws.com.cn',
    'cognito-idp.cn-north-1.amazonaws.com.cn',
    'macie2.cn-north-1.amazonaws.com.cn',
}


def _client(host):
    return SimpleNamespace(meta=SimpleNamespace(endpoint_url='https://{}'.format(host)))


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    for variable in ServiceAvailability.PROXY_VARIABLES:
        monkeypatch.delenv(variable, raising=False)
    ServiceAvailability.reset_cache()
    ServiceAvailability.drain_gaps()

    def getaddrinfo(host, *args, **kwargs):
        if host in MISSING_HOSTS:
            raise socket.gaierror(socket.EAI_NONAME, 'nodename nor servname provided')
        if host == 'flaky.example.com':
            raise socket.gaierror(socket.EAI_AGAIN, 'temporary failure')
        return [('ok',)]

    monkeypatch.setattr(ServiceAvailability.socket, 'getaddrinfo', getaddrinfo)
    Config.set('CURRENT_REGION', 'cn-north-1')
    yield
    ServiceAvailability.reset_cache()
    ServiceAvailability.drain_gaps()


def test_dns_probe_distinguishes_missing_from_transient(monkeypatch):
    assert ServiceAvailability.is_endpoint_available(_client('bedrock.cn-north-1.amazonaws.com.cn')) is False
    assert ServiceAvailability.is_endpoint_available(_client('ec2.cn-north-1.amazonaws.com.cn')) is True
    # A resolver hiccup must never hide a service that exists.
    assert ServiceAvailability.is_endpoint_available(_client('flaky.example.com')) is True
    # Behind an HTTPS proxy local DNS is not authoritative.
    ServiceAvailability.reset_cache()
    monkeypatch.setenv('HTTPS_PROXY', 'http://proxy:3128')
    assert ServiceAvailability.is_endpoint_available(_client('bedrock.cn-north-1.amazonaws.com.cn')) is True


def test_bedrock_without_control_plane_reports_gaps_not_findings():
    from services.bedrock.Bedrock import Bedrock

    bedrock = Bedrock.__new__(Bedrock)
    bedrock.region = 'cn-north-1'
    bedrock.bedrockClient = _client('bedrock.cn-north-1.amazonaws.com.cn')
    bedrock.agentClient = _client('bedrock-agent.cn-north-1.amazonaws.com.cn')
    bedrock.serviceQuotaClient = _client('servicequotas.cn-north-1.amazonaws.com.cn')
    bedrock.iamClient = None
    bedrock.agentcoreControlClient = None
    bedrock.agentcoreUnavailableReason = 'service endpoint unavailable'
    bedrock.bedrockAvailable = ServiceAvailability.is_endpoint_available(bedrock.bedrockClient)
    bedrock.agentAvailable = ServiceAvailability.is_endpoint_available(bedrock.agentClient)
    bedrock.quotaAvailable = True

    objs = bedrock.advise()

    # Previously: High "no guardrails" / "invocation logging disabled" findings.
    assert 'Bedrock::Account' not in objs
    assert 'Bedrock::ServiceLimits' not in objs
    features = {gap['feature'] for gap in ServiceAvailability.drain_gaps()}
    assert 'Bedrock account checks (model invocation logging, guardrails)' in features
    assert 'Bedrock agent and knowledge base checks' in features
    assert 'Bedrock AgentCore checks' in features


def test_wafv2_survives_missing_cognito():
    from services.wafv2.Wafv2 import Wafv2

    waf = Wafv2.__new__(Wafv2)
    waf.region = 'cn-north-1'
    waf.cognitoClient = _client('cognito-idp.cn-north-1.amazonaws.com.cn')
    assets = {'crossService': {'cognito': []}}
    waf._collectCognitoCoverage(assets)  # used to raise and drop every WAFv2 result
    assert assets['crossService']['cognito'] == []
    assert ServiceAvailability.drain_gaps()[0]['feature'] == 'WAFv2 Cognito user pool coverage check'


def test_wafv2_probe_arns_use_scanned_partition():
    from services.wafv2.Wafv2 import Wafv2

    Config.set('AWS_PARTITION', 'aws-cn')
    try:
        assert Wafv2.__new__(Wafv2)._partition() == 'aws-cn'
    finally:
        Config.set('AWS_PARTITION', 'aws')


def test_s3_transfer_acceleration_unsupported_is_not_a_finding():
    from services.s3.drivers.S3Bucket import S3Bucket

    class Client:
        def get_bucket_accelerate_configuration(self, Bucket):
            raise botocore.exceptions.ClientError(
                {'Error': {'Code': 'UnsupportedArgument', 'Message': 'not supported'}},
                'GetBucketAccelerateConfiguration',
            )

    bucket = S3Bucket.__new__(S3Bucket)
    bucket.bucket = 'example'
    bucket.s3Client = Client()
    bucket.results = {}
    bucket._checkTransferAcceleration()
    assert 'TransferAcceleration' not in bucket.results
    assert ServiceAvailability.drain_gaps()[0]['feature'] == 'S3 Transfer Acceleration check'


def test_s3_transfer_acceleration_still_flags_unconfigured_buckets():
    from services.s3.drivers.S3Bucket import S3Bucket

    bucket = S3Bucket.__new__(S3Bucket)
    bucket.bucket = 'example'
    bucket.s3Client = SimpleNamespace(get_bucket_accelerate_configuration=lambda Bucket: {})
    bucket.results = {}
    bucket._checkTransferAcceleration()
    assert bucket.results['TransferAcceleration'] == [-1, 'Off']


def test_iam_bedrock_key_check_skips_when_keys_cannot_be_listed():
    from services.iam.drivers.IamUser import IamUser

    user = IamUser.__new__(IamUser)
    user.user = {'user': 'BedrockAPIKey-abcd'}
    user._bedrockCredentialMap = None
    user.results = {}
    user._checkBedrockLongTermApiKey()
    # Previously: "No active key (unused Bedrock API key user)" without evidence.
    assert user.results == {}


def test_summary_groups_and_renders_coverage_gaps():
    gaps = _coverage_gaps([
        {'service': 'bedrock', 'feature': 'Bedrock account checks', 'reason': 'endpoint missing', 'region': 'cn-north-1'},
        {'service': 'bedrock', 'feature': 'Bedrock account checks', 'reason': 'endpoint missing', 'region': 'cn-northwest-1'},
        {'service': 'cognito', 'feature': 'all cognito checks', 'reason': 'endpoint missing', 'region': 'cn-north-1'},
    ])
    assert gaps[0] == {
        'service': 'bedrock', 'feature': 'Bedrock account checks', 'reason': 'endpoint missing',
        'regions': ['cn-north-1', 'cn-northwest-1'],
    }
    summary = {
        'generated_at': 'now', 'scan': {'account_id': '1', 'regions': [], 'services': 0, 'resources': 0,
                                        'rules': 0, 'exceptions': 0, 'suppressed': 0},
        'finding_profile': {'by_severity': {c: 0 for c in 'HMLI?'}, 'by_category': {c: 0 for c in 'SROPCT?'}},
        'top_findings': [], 'services': [],
        'well_architected': {
            'automated_evidence_counts': {'PASS': 0, 'FAIL': 0, 'NO_AUTOMATED_EVIDENCE': 0},
            'review_requirement_counts': {'MANUAL_ASSESSMENT': 0, 'VALIDATE_AUTOMATED_EVIDENCE': 0},
            'interview_domain_counts': {'Architecture': 0, 'Process': 0, 'Business': 0},
            'human_review_ledger': [],
        },
        'coverage_gaps': gaps, 'limitations': [],
    }
    markdown = render_markdown(summary)
    assert '## Coverage gaps' in markdown
    assert '`cn-north-1`, `cn-northwest-1`' in markdown


def test_arn_prefix_checks_accept_china_partition():
    from utils.AwsPartition import normalize_arn, scanned_partition

    # CloudWatch alarm actions, AWS-managed policy detection, and Backup PITR
    # prefixes used to match only arn:aws:, so China resources looked absent.
    assert normalize_arn('arn:aws-cn:sns:cn-north-1:111122223333:alerts').startswith('arn:aws:sns:')
    assert normalize_arn('arn:aws-cn:iam::aws:policy/ReadOnlyAccess').startswith('arn:aws:iam::aws:')
    assert normalize_arn('arn:aws:s3:::bucket') == 'arn:aws:s3:::bucket'
    Config.set('AWS_PARTITION', 'aws-cn')
    try:
        assert scanned_partition() == 'aws-cn'
    finally:
        Config.set('AWS_PARTITION', 'aws')


def test_cost_clients_use_china_endpoints_and_skip_cost_optimization_hub(monkeypatch):
    from utils.CustomPage.Pages.COH.sources.base_client import BaseOptimizationClient

    created = []

    class Session:
        def client(self, service, region_name):
            created.append((service, region_name))
            return _client('{}.{}.amazonaws.com.cn'.format(service, region_name))

    Config.set('AWS_PARTITION', 'aws-cn')
    Config.set('GLOBAL_REGION', 'cn-north-1')
    Config.set('ssBoto', Session())
    try:
        # Cost Optimization Hub is not offered in AWS China: no client, a clear reason.
        coh = BaseOptimizationClient('cost-optimization-hub')
        assert coh._get_client('us-east-1') is None
        assert coh.last_error == 'Cost Optimization Hub is not offered in the AWS China Regions'
        assert BaseOptimizationClient('savingsplans')._get_client('us-east-1') is not None
    finally:
        Config.set('AWS_PARTITION', 'aws')
        Config.set('GLOBAL_REGION', 'us-east-1')
        Config.set('ssBoto', None)
    assert created == [('savingsplans', 'cn-north-1')]


def test_trusted_advisor_access_denied_in_china_is_a_coverage_gap():
    from utils.CustomPage.Pages.TA.TA import TA

    class Client:
        def list_recommendations(self, **kwargs):
            raise botocore.exceptions.ClientError(
                {'Error': {'Code': 'AccessDeniedException, AccessDeniedException',
                           'Message': 'Unable to determine service/operation name to be authorized'}},
                'ListRecommendations',
            )

    Config.set('AWS_PARTITION', 'aws-cn')
    Config.set('GLOBAL_REGION', 'cn-north-1')
    try:
        ta = TA.__new__(TA)
        ta.taError, ta.taFindings = '', {}
        assert ta._build_with_trustedadvisor_api(Client()) == {}
        assert 'Business or Enterprise Support plan' in ta.taError
        ta._recordCoverageGap()
    finally:
        Config.set('AWS_PARTITION', 'aws')
        Config.set('GLOBAL_REGION', 'us-east-1')
    [gap] = ServiceAvailability.drain_gaps()
    assert (gap['service'], gap['region']) == ('trustedadvisor', 'cn-north-1')
    assert gap['reason'].startswith('TA unable to generate. Unable to determine')


def test_cost_optimization_hub_is_skipped_in_china_and_reports_errors_elsewhere():
    from utils.CustomPage.Pages.COH.sources.cost_optimization_hub_client import CostOptimizationHubClient

    class Client:
        def get_paginator(self, name):
            raise botocore.exceptions.ClientError(
                {'Error': {'Code': 'AccessDeniedException', 'Message': ''}}, 'ListRecommendations')

    Config.set('AWS_PARTITION', 'aws-cn')
    try:
        china = CostOptimizationHubClient()
        assert china.list_recommendations(region='us-east-1') == []
        assert china.last_error == 'Cost Optimization Hub is not offered in the AWS China Regions'
        assert china.clients == {}
    finally:
        Config.set('AWS_PARTITION', 'aws')

    commercial = CostOptimizationHubClient()
    commercial.clients['us-east-1'] = Client()
    commercial._retry_with_backoff = lambda operation: operation()
    assert commercial.list_recommendations(region='us-east-1') == []
    assert commercial.last_error.startswith('AccessDeniedException from Cost Optimization Hub in us-east-1')
