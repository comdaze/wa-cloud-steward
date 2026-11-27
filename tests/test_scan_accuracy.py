"""
Check results that were lost, leaked or misjudged (AWS Security Agent scan-6962d4fb):
- f-0445241f: S3.advise() reset objs and dropped the account-level S3Control
  results (S3AccountPublicAccessBlock, StorageLens), which frameworks then
  rendered as compliant.
- f-91e812ca: CloudwatchTrails kept metric-filter patterns in a class
  attribute, so one trail's filters satisfied the CIS checks of the next.
- f-090c7939: the dashboard counters were never cleared between accounts and
  resetDashboard rebound the dict that ExcelBuilder had imported.
- f-c463a740: a partial wildcard such as "arn:*" or "o-*" counted as a
  scoping condition value.
- f-bb44cd51: S3 ACL checks ignored FULL_CONTROL and AuthenticatedUsers grants.
- f-480a22f2: WAFv2 resumed resources by WebACL name, which is unique only per
  scope, so a same-named CloudFront ACL reused a regional ACL's results.
- f-bbc3e215: Policy.hasSecurityConditions matched condition key names as
  substrings of str(condition), so decoy or inverted values counted.
"""
import ast
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils.Config import Config  # noqa: E402
import utils.Config as cfg  # noqa: E402
from utils import PolicyPrincipal  # noqa: E402
import utils.Policy as policyModule  # noqa: E402
from services.Evaluator import reporterCheckIds  # noqa: E402
from services.Reporter import Reporter  # noqa: E402
import services.s3.S3 as s3module  # noqa: E402
from services.s3.drivers.S3Bucket import S3Bucket  # noqa: E402
from services.s3.drivers.S3Control import S3Control  # noqa: E402
from services.cloudwatch.drivers.CloudwatchTrails import CloudwatchTrails  # noqa: E402
import services.wafv2.Wafv2 as wafmodule  # noqa: E402
from services.wafv2.drivers.Wafv2Common import Wafv2Common  # noqa: E402

# Evaluator.__del__ writes to __fork/error.txt, which only exists in a full scan run.
pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCOUNT = '111122223333'


def _client_error(code, op='Op'):
    return botocore.exceptions.ClientError({'Error': {'Code': code, 'Message': code}}, op)


@pytest.fixture
def sts():
    previous = Config.get('stsInfo', None)
    Config.set('stsInfo', {'Account': ACCOUNT})
    yield
    Config.set('stsInfo', previous)


# --- S3 account-level results ------------------------------------------------

def test_s3_advise_keeps_the_account_level_results(monkeypatch):
    class FakeControl:
        def __init__(self, client):
            pass

        def run(self, service):
            pass

        def getInfo(self):
            return {'results': {'S3AccountPublicAccessBlock': [-1, 'Off']}, 'info': {}}

    monkeypatch.setattr(s3module, 'S3Control', FakeControl)
    monkeypatch.setattr(s3module.ServiceAvailability, 'is_endpoint_available', lambda client: False)
    monkeypatch.setattr(s3module.ServiceAvailability, 'record_unavailable_endpoint', lambda *a, **k: None)
    monkeypatch.setattr(s3module, '_pi', lambda *a, **k: None)
    previous = Config.get('stsInfo', None)
    service = s3module.S3.__new__(s3module.S3)
    service.s3Control = service.s3Client = service.macieV2Client = MagicMock()
    service.region = 'us-east-1'
    service.getResources = lambda: []
    try:
        Config.set('stsInfo', {'Account': '111111111111'})
        objs = service.advise()
        again = service.advise()
        # f-401ccbe7: the next account of a sequential multi-account scan gets its own result.
        Config.set('stsInfo', {'Account': '222222222222'})
        other = service.advise()
    finally:
        Config.set('stsInfo', previous)
        for acct in ('111111111111', '222222222222'):
            Config.set('S3_HasAccountScanned::' + acct, False)
    assert objs['Account::Control']['results']['S3AccountPublicAccessBlock'] == [-1, 'Off']
    assert 'Account::Control' not in again
    assert 'Account::Control' in other


def _control(**responses):
    client = MagicMock()
    for name, value in responses.items():
        if isinstance(value, Exception):
            getattr(client, name).side_effect = value
        elif isinstance(value, list):
            getattr(client, name).side_effect = value
        else:
            getattr(client, name).return_value = value
    obj = S3Control(client)
    return obj, client


@pytest.mark.parametrize('settings, expected', [
    ({k: True for k in ('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets')}, [1, 'On']),
    ({k: False for k in ('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets')}, [-1, 'Off']),
    ({'BlockPublicAcls': True, 'IgnorePublicAcls': True, 'BlockPublicPolicy': True, 'RestrictPublicBuckets': False},
     [-1, 'Off: RestrictPublicBuckets']),
])
def test_s3_account_public_access_block_verdicts(sts, settings, expected):
    obj, _ = _control(get_public_access_block={'PublicAccessBlockConfiguration': settings})
    obj._checkAccountPublicAccessBlock()
    assert obj.results['S3AccountPublicAccessBlock'] == expected


def test_s3_account_public_access_block_not_configured_is_off(sts):
    obj, _ = _control(get_public_access_block=_client_error('NoSuchPublicAccessBlockConfiguration'))
    obj._checkAccountPublicAccessBlock()
    assert obj.results['S3AccountPublicAccessBlock'] == [-1, 'Off']


@pytest.mark.parametrize('method, api', [
    ('_checkAccountPublicAccessBlock', 'get_public_access_block'),
    ('_checkStorageLens', 'list_storage_lens_configurations'),
])
def test_s3_account_checks_raise_on_unreadable_settings(sts, method, api):
    # Raising makes Evaluator record a coverage gap instead of a pass or a false "Off".
    obj, _ = _control(**{api: _client_error('AccessDenied')})
    with pytest.raises(botocore.exceptions.ClientError):
        getattr(obj, method)()
    assert obj.results == {}


def test_s3_storage_lens_reads_every_page(sts):
    pages = [
        {'StorageLensConfigurationList': [{'Id': 'a', 'IsEnabled': False}], 'NextToken': 't'},
        {'StorageLensConfigurationList': [{'Id': 'b', 'IsEnabled': True}]},
    ]
    obj, client = _control(list_storage_lens_configurations=pages)
    obj._checkStorageLens()
    assert obj.results['StorageLens'][0] == 1
    assert client.list_storage_lens_configurations.call_args_list[1].kwargs['NextToken'] == 't'


# --- Framework maps -----------------------------------------------------------

def _mappedChecks(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _mappedChecks(value)
    elif isinstance(node, list):
        for value in node:
            yield from _mappedChecks(value)


def test_every_framework_mapped_check_exists_in_its_reporter():
    # A mapped check the scanner never defines would render as compliant.
    missing = []
    for path in sorted((ROOT / 'frameworks').glob('*/map.json')):
        mapping = json.loads(path.read_text(encoding='utf-8')).get('mapping', {})
        for ref in set(_mappedChecks(mapping)):
            serv, _, check = ref.partition('.')
            if not check or check == '$length':
                continue
            if check not in reporterCheckIds(serv):
                missing.append('{}: {}'.format(path.parent.name, ref))
    assert missing == []


# --- Shared class-level state -------------------------------------------------

def test_cloudwatch_trail_filters_do_not_leak_to_the_next_trail():
    first = CloudwatchTrails(('trail-a', 'arn', 'group-a'), 'group-a', MagicMock())
    second = CloudwatchTrails(('trail-b', 'arn', 'group-b'), 'group-b', MagicMock())
    first.logClient.describe_metric_filters.return_value = {'metricFilters': [
        {'filterPattern': '{ ($.eventName = ConsoleLogin) }'}]}
    second.logClient.describe_metric_filters.return_value = {'metricFilters': []}
    first.getAllMetrics()
    second.getAllMetrics()
    assert second.logMetricsFilterPattern == []
    second.regexFindCISPatterns()
    assert second.results and all(value[0] == -1 for value in second.results.values())


_MUTATORS = {'append', 'extend', 'update', 'add', 'insert', 'pop', 'remove', 'clear', 'setdefault'}


def test_no_service_or_driver_mutates_a_class_level_container():
    # Instances in one worker process share class attributes, so a list or dict
    # filled through self.<name> leaks data between resources or services.
    offenders = []
    for path in sorted((ROOT / 'services').rglob('*.py')):
        tree = ast.parse(path.read_text(encoding='utf-8'))
        for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
            shared = {target.id for stmt in cls.body if isinstance(stmt, ast.Assign)
                      and isinstance(stmt.value, (ast.List, ast.Dict, ast.Set))
                      for target in stmt.targets if isinstance(target, ast.Name)}
            if not shared:
                continue
            rebound, mutated = set(), set()
            for node in ast.walk(cls):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                                and target.value.id == 'self'):
                            rebound.add(target.attr)
                        if (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute)
                                and isinstance(target.value.value, ast.Name)
                                and target.value.value.id in ('self', 'cls')):
                            mutated.add(target.value.attr)
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in _MUTATORS and isinstance(node.func.value, ast.Attribute)
                        and isinstance(node.func.value.value, ast.Name)
                        and node.func.value.value.id in ('self', 'cls', cls.name)):
                    mutated.add(node.func.value.attr)
            for name in sorted((shared & mutated) - rebound):
                offenders.append('{}:{}.{}'.format(path.relative_to(ROOT), cls.name, name))
    assert offenders == []


def test_reset_dashboard_clears_the_shared_dict_in_place():
    shared = cfg.dashboard
    shared['MAP'] = {'s3': {'H': 3}}
    Reporter.resetDashboard(None)
    assert cfg.dashboard is shared and shared == {}


def test_main_clears_the_dashboard_for_every_account():
    tree = ast.parse((ROOT / 'main.py').read_text(encoding='utf-8'))
    loops = [n for n in ast.walk(tree) if isinstance(n, ast.For)
             and isinstance(n.iter, ast.Call) and isinstance(n.iter.func, ast.Attribute)
             and isinstance(n.iter.func.value, ast.Name) and n.iter.func.value.id == 'rolesCred']
    assert loops, 'account loop over rolesCred not found'
    calls = {ast.unparse(n) for n in ast.walk(loops[0]) if isinstance(n, ast.Call)}
    assert 'cfg.dashboard.clear()' in calls


# --- Condition values that do not narrow the caller ----------------------------

@pytest.mark.parametrize('condition', [
    {'StringLike': {'aws:PrincipalArn': 'arn:*'}},
    {'ArnLike': {'aws:PrincipalArn': 'arn:aws:iam::*:role/Deploy'}},
    {'ArnLike': {'aws:SourceArn': 'arn:aws:sns:*:*:topic'}},
    {'StringLike': {'aws:PrincipalOrgID': 'o-*'}},
    {'StringLike': {'aws:SourceAccount': '1111*'}},
    {'StringLike': {'aws:PrincipalOrgPaths': 'o-*/r-ab12/*'}},
    {'StringLike': {'aws:SourceVpce': 'vpce-*'}},
    {'ArnLike': {'aws:SourceArn': 'arn:aws:s3:::*'}},
    {'StringEquals': {'aws:SourceAccount': [ACCOUNT, '*']}},
])
def test_partial_wildcards_do_not_scope(condition):
    assert PolicyPrincipal.conditionScopes(condition) is False
    assert PolicyPrincipal.statementIsPublic(
        {'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject', 'Condition': condition}) is True


@pytest.mark.parametrize('condition', [
    {'ArnLike': {'aws:PrincipalArn': 'arn:aws:iam::{}:role/*'.format(ACCOUNT)}},
    {'ArnLike': {'aws:SourceArn': 'arn:aws-cn:sns:*:{}:*'.format(ACCOUNT)}},
    {'ArnEquals': {'aws:SourceArn': 'arn:aws:s3:::my-bucket'}},
    {'StringLike': {'aws:PrincipalOrgPaths': 'o-abc123defg/r-ab12/*'}},
    {'StringEquals': {'aws:PrincipalOrgID': 'o-abc123defg'}},
    {'StringEquals': {'aws:SourceVpce': 'vpce-0a1b2c3d4e5f60718'}},
    {'StringEquals': {'aws:SourceAccount': [ACCOUNT, '444455556666']}},
])
def test_concrete_values_still_scope(condition):
    assert PolicyPrincipal.conditionScopes(condition) is True


# --- S3 ACL grants -----------------------------------------------------------

def _acl_bucket(grants, ignore_public_acls=False):
    client = MagicMock()
    client.get_public_access_block.return_value = {'PublicAccessBlockConfiguration': {
        'BlockPublicAcls': True, 'IgnorePublicAcls': ignore_public_acls,
        'BlockPublicPolicy': True, 'RestrictPublicBuckets': True}}
    client.get_bucket_acl.return_value = {'Grants': grants}
    client.get_bucket_policy.side_effect = _client_error('NoSuchBucketPolicy', 'GetBucketPolicy')
    bucket = S3Bucket('b', client)
    bucket._checkAccess()
    return bucket.results


ALL_USERS = 'http://acs.amazonaws.com/groups/global/AllUsers'
AUTHENTICATED = 'http://acs.amazonaws.com/groups/global/AuthenticatedUsers'


@pytest.mark.parametrize('uri', [ALL_USERS, AUTHENTICATED])
def test_full_control_grant_is_public_read_and_write(uri):
    res = _acl_bucket([{'Grantee': {'Type': 'Group', 'URI': uri}, 'Permission': 'FULL_CONTROL'}])
    assert res['PublicReadAccessBlock'] == [-1, 'NotProhibited']
    assert res['PublicWriteAccessBlock'] == [-1, 'NotProhibited']


def test_write_acp_grant_is_public_write():
    res = _acl_bucket([{'Grantee': {'Type': 'Group', 'URI': ALL_USERS}, 'Permission': 'WRITE_ACP'}])
    assert res['PublicWriteAccessBlock'] == [-1, 'NotProhibited']
    assert res['PublicReadAccessBlock'] == [1, 'Prohibited']


def test_ignore_public_acls_neutralises_public_grants():
    res = _acl_bucket([{'Grantee': {'Type': 'Group', 'URI': ALL_USERS}, 'Permission': 'FULL_CONTROL'}],
                      ignore_public_acls=True)
    assert res['PublicReadAccessBlock'] == [1, 'Prohibited']
    assert res['PublicWriteAccessBlock'] == [1, 'Prohibited']


def test_owner_only_grants_are_not_public():
    res = _acl_bucket([{'Grantee': {'Type': 'CanonicalUser', 'ID': 'abc'}, 'Permission': 'FULL_CONTROL'}])
    assert res['PublicReadAccessBlock'] == [1, 'Prohibited']


# --- WAFv2 resource identity ---------------------------------------------------

def _acl(scope, aclId, name='shared'):
    return {'_name': name, '_id': aclId, '_scope': scope, '_arn': 'arn:{}:{}'.format(scope, aclId)}


def test_wafv2_resume_id_distinguishes_scopes():
    regional = Wafv2Common(_acl('REGIONAL', 'r1'), MagicMock())
    cloudfront = Wafv2Common(_acl('CLOUDFRONT', 'c1'), MagicMock())
    assert regional._resumeId != cloudfront._resumeId
    # The service filters pending resources with the same identity.
    assert regional._resumeId == wafmodule.Wafv2._resumeIdFor('REGIONAL', 'r1', 'shared')
    assert cloudfront._resumeId == wafmodule.Wafv2._resumeIdFor('CLOUDFRONT', 'c1', 'shared')


def test_wafv2_same_named_acls_get_separate_report_entries(monkeypatch):
    monkeypatch.setattr(wafmodule.Wafv2Common, 'run', lambda self, service: None)
    monkeypatch.setattr(wafmodule, '_pi', lambda *a, **k: None)
    service = wafmodule.Wafv2.__new__(wafmodule.Wafv2)
    service.wafClient = MagicMock()
    service.getResources = lambda: [_acl('REGIONAL', 'r1'), _acl('CLOUDFRONT', 'c1')]
    objs = service.advise()
    assert sorted(objs) == ['Wafv2::CLOUDFRONT::shared', 'Wafv2::shared']


# --- IAM sensitive-action conditions ---------------------------------------------

@pytest.mark.parametrize('condition', [
    {'StringEquals': {'aws:PrincipalTag/note': 'aws:MultiFactorAuthPresent aws:SourceIp aws:SecureTransport'}},
    {'Bool': {'aws:MultiFactorAuthPresent': 'false', 'aws:SecureTransport': 'false'}},
    {'BoolIfExists': {'aws:MultiFactorAuthPresent': 'true'}},
    {'IpAddress': {'aws:SourceIp': '0.0.0.0/0'}},
    {'IpAddress': {'aws:SourceIp': ['10.0.0.0/8', '::/0']}},
    {'NotIpAddress': {'aws:SourceIp': '10.0.0.0/8'}},
    {'NumericGreaterThan': {'aws:MultiFactorAuthAge': '3600'}},
])
def test_decoy_or_inverted_conditions_enforce_nothing(condition):
    assert policyModule.conditionEnforcedControls(condition) == {
        'hasMFA': False, 'hasIpRestriction': False, 'hasSecureTransport': False}


def test_real_conditions_are_recognised():
    condition = {
        'Bool': {'aws:MultiFactorAuthPresent': 'true', 'aws:SecureTransport': True},
        'IpAddress': {'aws:SourceIp': ['10.0.0.0/8', '2001:db8::/32']},
    }
    assert policyModule.conditionEnforcedControls(condition) == {
        'hasMFA': True, 'hasIpRestriction': True, 'hasSecureTransport': True}
    assert policyModule.conditionEnforcedControls({'NumericLessThan': {'aws:MultiFactorAuthAge': '3600'}})['hasMFA'] is True


def test_missing_conditions_reports_a_decoy_condition():
    policy = policyModule.Policy({'Statement': [{
        'Effect': 'Allow', 'Action': 'iam:CreateUser', 'Resource': '*',
        'Condition': {'Bool': {'aws:MultiFactorAuthPresent': 'false'}},
    }]})
    missing = policy.getMissingConditions(['iam:CreateUser'])
    assert missing and 'MFA' in missing[0]['missing']
