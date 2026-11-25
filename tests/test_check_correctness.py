"""
Checks that silently passed (Security Agent MEDIUM findings):

- f-d05f7200: eight checks wrote the string '-1' or a count, which never
  matches the integer -1 failure sentinel.
- f-652e1feb: a customer-managed policy granting Action "*" produced no
  FullAdminAccess finding unless it was named AdministratorAccess.
- f-eff34093: an all-traffic (Protocol -1) NACL entry from anywhere was skipped.
- f-89d6d795: SNS, Backup, Secrets Manager and ECR accepted any Condition as
  scoping, including negated operators and wildcard values.
- f-c244f62e: S3 SSEWithKMS could never fail.
- f-81381e0a: a security-group rule without ports (GRE, ESP) raised KeyError
  and aborted every sensitive-port check of the group.
"""
import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils.Config import Config  # noqa: E402
from services.iam.drivers.IamCommon import IamCommon  # noqa: E402
from services.ec2.drivers.Ec2ElbClassic import Ec2ElbClassic  # noqa: E402
from services.ec2.drivers.Ec2NACL import Ec2NACL  # noqa: E402
from services.ec2.drivers.Ec2SecGroup import Ec2SecGroup  # noqa: E402
from services.s3.drivers.S3Bucket import S3Bucket  # noqa: E402
from services.sns.drivers.SnsCommon import SnsCommon  # noqa: E402
from services.backup.drivers.BackupVault import BackupVault  # noqa: E402
from services.ecr.drivers.EcrCommon import EcrCommon  # noqa: E402
from services.secretsmanager.drivers.SecretsmanagerCommon import SecretsmanagerCommon  # noqa: E402

# Evaluator.__del__ writes to __fork/error.txt, which only exists in a full scan run.
pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


def _bare(cls, **attrs):
    obj = cls.__new__(cls)
    obj.results = {}
    for key, value in attrs.items():
        setattr(obj, key, value)
    return obj


def test_no_driver_writes_a_non_integer_failure_status():
    bad = re.compile(r"""self\.results\[[^\]]+\]\s*=\s*\[\s*(?:['"]-1['"]|len\()""")
    offenders = [
        f"{path.relative_to(ROOT)}:{n}"
        for path in (ROOT / 'services').rglob('*.py')
        for n, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1)
        if bad.search(line)
    ]
    # IamAccount writes the list on the following line; check it explicitly.
    iam = (ROOT / 'services/iam/drivers/IamAccount.py').read_text(encoding='utf-8')
    offenders += re.findall(r"self\.results\['(?:missingPolicyConditions|scpBestPractices)'\] = \[\s*len\(", iam)
    assert offenders == []


def test_classic_elb_insecure_listener_is_a_failure():
    elb = _bare(Ec2ElbClassic, elb={'LoadBalancerName': 'lb', 'ListenerDescriptions': [
        {'Listener': {'Protocol': 'HTTP'}}]})
    elb._checkListenerPortEncrypt()
    elb._checkClassicLoadBalancer()
    assert elb.results['ELBListenerInsecure'][0] == -1
    assert elb.results['ELBClassicLB'][0] == -1


def test_renamed_full_admin_managed_policy_is_reported():
    arn = 'arn:aws-cn:iam::111122223333:policy/BreakGlass'
    Config.set('iam::mpolicy::' + arn, None)
    doc = {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': '*', 'Resource': '*'}]}
    first = _bare(IamCommon)
    first.evaluateManagePolicy([{'PolicyName': 'BreakGlass', 'PolicyArn': arn}], {arn: doc})
    assert first.results['FullAdminAccess'] == [-1, 'BreakGlass']
    # The second entity with the same policy is served from the per-ARN cache.
    second = _bare(IamCommon)
    second.evaluateManagePolicy([{'PolicyName': 'BreakGlass', 'PolicyArn': arn}], {})
    assert second.results['FullAdminAccess'] == [-1, 'BreakGlass']
    Config.set('iam::mpolicy::' + arn, None)


def test_nacl_all_traffic_from_anywhere_is_flagged():
    nacl = _bare(Ec2NACL, nacl={'NetworkAclId': 'acl-1', 'Entries': [
        {'RuleAction': 'allow', 'Egress': False, 'CidrBlock': '0.0.0.0/0', 'Protocol': '-1'}]})
    nacl._checkNACLIngressSensitivePort()
    assert nacl.results['NACLSensitivePort'] == [-1, 'acl-1']


def _perm(protocol, cidr='0.0.0.0/0', ports=None):
    perm = {'IpProtocol': protocol, 'IpRanges': [{'CidrIp': cidr}], 'Ipv6Ranges': []}
    if ports:
        perm['FromPort'], perm['ToPort'] = ports
    return perm


def test_portless_protocol_rule_does_not_hide_open_ssh():
    group = {'GroupId': 'sg-1', 'GroupName': 'app', 'IpPermissions': [
        _perm('47'), _perm('tcp', ports=(22, 22))], 'IpPermissionsEgress': []}
    sg = _bare(Ec2SecGroup, secGroup=group)
    sg._checkSensitivePortOpenToAll()
    sg._checkEncryptionInTransit()
    sg._checkTCPAllPortOpen()
    assert sg.results['SGSensitivePortOpenToAll'][0] == -1


def test_open_range_on_one_rule_does_not_flag_ports_of_another():
    group = {'GroupId': 'sg-1', 'GroupName': 'app', 'IpPermissions': [
        _perm('tcp', ports=(443, 443)), _perm('tcp', cidr='10.0.0.0/8', ports=(22, 22))],
        'IpPermissionsEgress': []}
    sg = _bare(Ec2SecGroup, secGroup=group)
    sg._checkSensitivePortOpenToAll()
    assert 'SGSensitivePortOpenToAll' not in sg.results


def _s3(algorithm):
    bucket = _bare(S3Bucket, bucket='b')
    bucket.getBucketEncryption = lambda: {'ServerSideEncryptionConfiguration': {'Rules': [
        {'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': algorithm}}]}}
    bucket._checkEncrypted()
    return bucket.results


def test_s3_sse_with_kms_fails_for_sse_s3():
    assert _s3('AES256')['SSEWithKMS'][0] == -1
    assert _s3('aws:kms')['SSEWithKMS'][0] == 1
    assert _s3('aws:kms:dsse')['SSEWithKMS'][0] == 1


NOT_SCOPING = [
    {'StringNotEquals': {'aws:PrincipalAccount': '000000000000'}},
    {'StringEqualsIfExists': {'aws:PrincipalOrgID': 'o-abcdefghij'}},
    {'ForAllValues:StringEquals': {'aws:PrincipalOrgID': 'o-abcdefghij'}},
    {'StringEquals': {'aws:SourceArn': '*'}},
    {'StringLike': {'aws:PrincipalArn': ['*']}},
    {'Bool': {'aws:SecureTransport': 'true'}},
]
SCOPING = {'StringEquals': {'aws:PrincipalOrgID': 'o-abcdefghij'}}


@pytest.mark.parametrize('cls', [SnsCommon, BackupVault, EcrCommon])
@pytest.mark.parametrize('condition', NOT_SCOPING)
def test_driver_conditions_that_restrict_nothing_are_not_scoping(cls, condition):
    assert _bare(cls)._conditionScopes(condition) is False


@pytest.mark.parametrize('cls', [SnsCommon, BackupVault, EcrCommon])
def test_driver_concrete_scoping_condition_still_counts(cls):
    assert _bare(cls)._conditionScopes(SCOPING) is True


def test_secretsmanager_condition_rules():
    keys = SecretsmanagerCommon.SCOPING_CONDITION_KEYS
    for condition in NOT_SCOPING:
        assert SecretsmanagerCommon._conditionHasAnyKey(condition, keys) is False
    assert SecretsmanagerCommon._conditionHasAnyKey(SCOPING, keys) is True
    tag = {'StringEquals': {'secretsmanager:ResourceTag/team': 'payments'}}
    assert SecretsmanagerCommon._conditionHasAnyKey(tag, keys) is True
    # aws:PrincipalAccount scopes the public check but not the cross-account check.
    account = {'StringEquals': {'aws:PrincipalAccount': '111122223333'}}
    assert SecretsmanagerCommon._conditionHasAnyKey(account, keys) is True
    assert SecretsmanagerCommon._conditionHasAnyKey(
        account, SecretsmanagerCommon.CROSS_ACCOUNT_CONDITION_KEYS) is False
