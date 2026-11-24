import boto3
import pytest
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError

from services.cloudtrail.drivers.CloudtrailAccount import CloudtrailAccount
from utils.Config import Config


class _EntitiesPaginator:
    def __init__(self, attached_arn, missing=False):
        self.attached_arn, self.missing = attached_arn, missing

    def paginate(self, PolicyArn):
        if self.missing:
            raise ClientError({'Error': {'Code': 'NoSuchEntity', 'Message': 'no policy'}}, 'ListEntitiesForPolicy')
        attached = PolicyArn == self.attached_arn
        yield {'PolicyUsers': [{'UserName': 'auditor'}] if attached else [],
               'PolicyRoles': [{'RoleName': 'ops'}] if attached else [],
               'PolicyGroups': []}


class _GuardDuty:
    def __init__(self, detectors):
        self.detectors = detectors

    def list_detectors(self):
        return {'DetectorIds': list(self.detectors)}

    def get_detector(self, DetectorId):
        return {'Status': self.detectors[DetectorId]}


class _SecurityHub:
    def describe_hub(self):
        raise ClientError({'Error': {'Code': 'InvalidAccessException', 'Message': 'not subscribed'}}, 'DescribeHub')


class _Iam:
    def __init__(self, policy_arn, missing=False):
        self.policy_arn, self.missing = policy_arn, missing

    def get_paginator(self, name):
        assert name == 'list_entities_for_policy'
        return _EntitiesPaginator(self.policy_arn, self.missing)


class _Organizations:
    class exceptions:
        class AWSOrganizationsNotInUseException(Exception):
            pass

    def __init__(self, management_account):
        self.management_account = management_account

    def describe_organization(self):
        return {'Organization': {'MasterAccountId': self.management_account}}


class _Sts:
    def get_caller_identity(self):
        return {'Account': '111122223333'}


class _CloudTrail:
    def __init__(self, trails):
        self.trails = trails

    def describe_trails(self):
        return {'trailList': self.trails}


class _Session:
    """Stands in for the scanner's boto3 session and records every client it creates."""

    def __init__(self, clients):
        self.clients = clients
        self.created = []

    def client(self, name, config=None):
        self.created.append((name, getattr(config, 'region_name', None)))
        return self.clients[name]


@pytest.fixture(autouse=True)
def _no_default_clients(monkeypatch):
    # The checks must never fall back to the default credential chain.
    def refuse(*args, **kwargs):
        raise AssertionError('boto3.client() called with the default credential chain')
    monkeypatch.setattr(boto3, 'client', refuse)


def _driver(session, trails=()):
    return CloudtrailAccount(_CloudTrail(list(trails)), len(trails), session, BotoConfig(region_name='cn-north-1'))


def _session(management_account='111122223333', detectors=None, policy_arn='arn:aws-cn:iam::aws:policy/ReadOnlyAccess'):
    return _Session({
        'guardduty': _GuardDuty(detectors or {}),
        'securityhub': _SecurityHub(),
        'iam': _Iam(policy_arn),
        'organizations': _Organizations(management_account),
        'sts': _Sts(),
    })


def test_clients_come_from_the_scanner_session_and_region():
    session = _session()
    _driver(session)
    assert sorted(session.created) == sorted((name, 'cn-north-1') for name in CloudtrailAccount.EXTRA_CLIENTS)


def test_guardduty_and_security_hub_checks_run():
    driver = _driver(_session(detectors={}))
    driver._checkGuardDutyIntegration()
    driver._checkSecurityHubIntegration()
    assert driver.results['GuardDutyIntegration'][0] == -1
    assert driver.results['SecurityHubIntegration'] == [-1, 'Security Hub not enabled']


def test_enabled_guardduty_detector_passes():
    driver = _driver(_session(detectors={'d-1': 'ENABLED'}))
    driver._checkGuardDutyIntegration()
    assert 'GuardDutyIntegration' not in driver.results


def _with_partition(partition, action):
    previous = Config.get('AWS_PARTITION', None)
    Config.set('AWS_PARTITION', partition)
    try:
        return action()
    finally:
        Config.set('AWS_PARTITION', previous)


def test_iam_full_access_check_uses_the_china_policy_arn():
    driver = _driver(_session(policy_arn='arn:aws-cn:iam::aws:policy/AWSCloudTrail_FullAccess'))
    _with_partition('aws-cn', driver._checkIAMFullAccessRestriction)
    assert driver.results['IAMFullAccessRestriction'] == [0, '2 principals with full access: User: auditor, Role: ops']

    # A commercial-partition ARN never matches in aws-cn.
    other = _driver(_session(policy_arn='arn:aws:iam::aws:policy/AWSCloudTrail_FullAccess'))
    _with_partition('aws-cn', other._checkIAMFullAccessRestriction)
    assert 'IAMFullAccessRestriction' not in other.results


def test_iam_full_access_check_tolerates_a_missing_policy(capsys):
    session = _session()
    session.clients['iam'] = _Iam('unused', missing=True)
    driver = _driver(session)
    _with_partition('aws-cn', driver._checkIAMFullAccessRestriction)
    assert 'IAMFullAccessRestriction' not in driver.results
    assert 'Unable to check' not in capsys.readouterr().out


def test_organization_trail_check_in_the_management_account():
    driver = _driver(_session(management_account='111122223333'), trails=[{'IsOrganizationTrail': False}])
    driver._checkOrganizationTrailEnabled()
    assert driver.results['OrganizationTrailEnabled'][0] == -1

    with_trail = _driver(_session(management_account='111122223333'), trails=[{'IsOrganizationTrail': True}])
    with_trail._checkOrganizationTrailEnabled()
    assert 'OrganizationTrailEnabled' not in with_trail.results


def test_organization_trail_check_skips_member_accounts():
    driver = _driver(_session(management_account='999999999999'), trails=[{'IsOrganizationTrail': False}])
    driver._checkOrganizationTrailEnabled()
    assert 'OrganizationTrailEnabled' not in driver.results


def test_missing_client_is_reported_not_raised(capsys):
    class Broken(_Session):
        def client(self, name, config=None):
            if name == 'guardduty':
                raise ValueError('no endpoint')
            return super().client(name, config)

    driver = _driver(Broken(_session().clients))
    driver._checkGuardDutyIntegration()
    assert 'GuardDutyIntegration' not in driver.results
    assert 'guardduty client unavailable: no endpoint' in capsys.readouterr().out
