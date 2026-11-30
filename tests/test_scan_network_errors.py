"""
A stalled connection during the IAM bulk fetch (2026-11-29: 63 minutes, then
ConnectionClosedError) ended the whole scan, because Screener caught only
ClientError and EndpointConnectionError from a service, and the IAM service
let the transport error escape its prefetch.
"""
import ast
import sys
from pathlib import Path
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import services.iam.Iam as iam_module  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


def _closed():
    return botocore.exceptions.ConnectionClosedError(endpoint_url='https://iam.cn-north-1.amazonaws.com.cn/')


def test_iam_falls_back_to_per_entity_calls_after_a_transport_error(monkeypatch):
    service = iam_module.Iam.__new__(iam_module.Iam)
    service._authDetails = None
    service._policyDocumentMap = None

    def failing_prefetch():
        service._authDetails = {'roles': [{'RoleName': 'partial'}], 'users': [], 'groups': [], 'policies': []}
        raise _closed()

    service._prefetchAll = failing_prefetch
    service._prefetchBedrockApiKeys = lambda: None
    seen = {}

    def get_users():
        seen['authDetails'] = service._authDetails
        service.getUserFlag = False
        return []

    service.getUsers = get_users
    monkeypatch.setattr(iam_module, '_warn', lambda *a, **k: None)
    assert service.advise() == {}
    # Partial bulk data is discarded, so the getters use the per-entity APIs.
    assert seen['authDetails'] is None and service._policyDocumentMap is None


def test_screener_turns_transport_errors_into_a_coverage_gap():
    tree = ast.parse((ROOT / 'Screener.py').read_text(encoding='utf-8'))
    method = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'scanByService')
    handled = [ast.unparse(h.type) for n in ast.walk(method) if isinstance(n, ast.Try) for h in n.handlers if h.type]
    assert 'botocore.exceptions.BotoCoreError' in handled
    # EndpointConnectionError keeps its own message and comes first.
    assert handled.index('botocore.exceptions.EndpointConnectionError') < handled.index('botocore.exceptions.BotoCoreError')


def test_bedrock_key_users_are_found_without_bulk_data():
    # 2026-11-30: after the prefetch fallback, this helper still read
    # self._authDetails as a dict and ended the IAM scan of the global account.
    service = iam_module.Iam.__new__(iam_module.Iam)
    service._authDetails = None
    service._bedrockCredentialMap = {'BedrockAPIKey-abc': [{'UserName': 'BedrockAPIKey-abc'}]}
    service.tags = []
    rows = service._getBedrockKeyUsersMissingFromReport([{'user': 'alice'}])
    assert [row['user'] for row in rows] == ['BedrockAPIKey-abc']


def test_iam_service_never_reads_bulk_data_without_a_guard():
    source = (ROOT / 'services' / 'iam' / 'Iam.py').read_text(encoding='utf-8')
    method = source.split('def _getBedrockKeyUsersMissingFromReport', 1)[1].split('\n    def ', 1)[0]
    assert 'self._authDetails.get(' not in method


def test_iam_fallback_is_disclosed_as_a_coverage_gap(monkeypatch):
    # Security Agent scan-e35c1f84: the fallback degraded policy checks silently.
    from utils import ServiceAvailability
    ServiceAvailability.drain_gaps()
    service = iam_module.Iam.__new__(iam_module.Iam)
    service._authDetails = None
    service._policyDocumentMap = None

    def failing_prefetch():
        raise _closed()

    service._prefetchAll = failing_prefetch
    service._prefetchBedrockApiKeys = lambda: None

    def get_users():
        service.getUserFlag = False
        return []

    service.getUsers = get_users
    monkeypatch.setattr(iam_module, '_warn', lambda *a, **k: None)
    service.advise()
    [gap] = ServiceAvailability.drain_gaps()
    assert gap['service'] == 'iam' and gap['checks'] == [] and 'incomplete' in gap['reason']


def test_bulk_roles_get_max_session_duration_from_list_roles():
    # GetAccountAuthorizationDetails omits MaxSessionDuration, so roleLongSession
    # never fired in normal (bulk) scans; per-entity scans found 2 such roles.
    service = iam_module.Iam.__new__(iam_module.Iam)
    service._authDetails = None
    client = MagicMock()

    def paginator(name):
        pages = {
            'get_account_authorization_details': [{'RoleDetailList': [{'RoleName': 'long'}, {'RoleName': 'short'}]}],
            'list_roles': [{'Roles': [{'RoleName': 'long', 'MaxSessionDuration': 43200},
                                      {'RoleName': 'short', 'MaxSessionDuration': 3600}]}],
        }[name]
        p = MagicMock()
        p.paginate.return_value = pages
        return p

    client.get_paginator.side_effect = paginator
    service.iamClient = client
    service._prefetchAll()
    durations = {r['RoleName']: r['MaxSessionDuration'] for r in service._authDetails['roles']}
    assert durations == {'long': 43200, 'short': 3600}


def test_role_long_session_check_needs_the_duration():
    from services.iam.drivers.IamRole import IamRole
    role = IamRole.__new__(IamRole)
    role.results = {}
    role.role = {'RoleName': 'r'}
    with pytest.raises(RuntimeError):
        role._checkLongSessionDuration()
    role.role = {'RoleName': 'r', 'MaxSessionDuration': 43200}
    role._checkLongSessionDuration()
    assert role.results['roleLongSession'][0] == -1


def _sso_trust(provider='arn:aws-cn:iam::456370280007:saml-provider/AWSSSO_4704b3bf84f0dbcc_DO_NOT_DELETE',
               actions=('sts:AssumeRoleWithSAML', 'sts:TagSession')):
    # Shape of a real Identity Center permission-set role trust policy.
    return {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Federated': provider}, 'Action': list(actions),
        'Condition': {'StringEquals': {'SAML:aud': 'https://signin.amazonaws.cn/saml'}}}]}


def _sso_role(**overrides):
    role = {'RoleName': 'AWSReservedSSO_ReadOnly_0123456789abcdef', 'MaxSessionDuration': 43200,
            'Path': '/aws-reserved/sso.amazonaws.com/cn-north-1/', 'AssumeRolePolicyDocument': _sso_trust()}
    role.update(overrides)
    return role


def _long_session_result(role_detail):
    from services.iam.drivers.IamRole import IamRole
    role = IamRole.__new__(IamRole)
    role.results = {}
    role.role = role_detail
    role._checkLongSessionDuration()
    return role.results.get('roleLongSession')


def test_identity_center_roles_are_not_flagged_for_their_fixed_12_hours():
    # Identity Center always sets MaxSessionDuration=43200 on permission-set roles;
    # the permission set (PT1H here) is the real limit, so flagging them misleads.
    assert _long_session_result(_sso_role()) is None
    # The policy can also arrive URL-encoded, as in the raw IAM API response.
    from urllib.parse import quote
    import json as _json
    assert _long_session_result(_sso_role(AssumeRolePolicyDocument=quote(_json.dumps(_sso_trust())))) is None
    assert _long_session_result({'RoleName': 'Admin', 'MaxSessionDuration': 43200, 'Path': '/'})[0] == -1


@pytest.mark.parametrize('overrides', [
    {'Path': '/'},                                              # name only
    {'RoleName': 'LongRunningBatch'},                           # reserved path, other name
    {'AssumeRolePolicyDocument': None},                         # trust unknown
    {'AssumeRolePolicyDocument': _sso_trust(provider='arn:aws:iam::111122223333:saml-provider/Okta')},
    {'AssumeRolePolicyDocument': _sso_trust(actions=('sts:AssumeRole',))},
    {'AssumeRolePolicyDocument': {'Statement': _sso_trust()['Statement'] + [
        {'Effect': 'Allow', 'Principal': {'AWS': 'arn:aws:iam::111122223333:root'}, 'Action': 'sts:AssumeRole'}]}},
])
def test_identity_center_look_alikes_are_still_evaluated(overrides):
    # A role that only imitates the Identity Center path or name keeps the check.
    assert _long_session_result(_sso_role(**overrides))[0] == -1


def test_identity_center_roles_are_reported_as_a_coverage_gap(monkeypatch):
    from utils import ServiceAvailability
    service = iam_module.Iam.__new__(iam_module.Iam)
    ServiceAvailability.drain_gaps()
    service._noteIdentityCenterRoles([{'RoleName': 'Admin', 'Path': '/'}])
    assert ServiceAvailability.drain_gaps() == []
    service._noteIdentityCenterRoles([
        _sso_role(RoleName='AWSReservedSSO_A_1'), _sso_role(RoleName='AWSReservedSSO_B_2'),
        _sso_role(RoleName='LookAlike'),
    ])
    gaps = ServiceAvailability.drain_gaps()
    assert len(gaps) == 1
    assert gaps[0]['service'] == 'iam' and gaps[0]['checks'] == ['roleLongSession']
    assert gaps[0]['reason'].startswith('2 IAM Identity Center permission-set role(s) not evaluated')


def test_bedrock_api_keys_are_not_queried_in_aws_china(monkeypatch):
    from utils import ServiceAvailability
    from utils.Config import Config
    monkeypatch.setattr(Config, 'get', staticmethod(lambda key, default=None: 'aws-cn' if key == 'AWS_PARTITION' else default))
    service = iam_module.Iam.__new__(iam_module.Iam)
    service.iamClient = MagicMock()
    # A terminating page, so a regression fails the assertion instead of looping.
    service.iamClient.list_service_specific_credentials.return_value = {'ServiceSpecificCredentials': [], 'IsTruncated': False}
    ServiceAvailability.drain_gaps()
    service._prefetchBedrockApiKeys()
    service.iamClient.list_service_specific_credentials.assert_not_called()
    assert service._bedrockCredentialMap is None
    gaps = ServiceAvailability.drain_gaps()
    assert len(gaps) == 1 and 'not offered in the aws-cn partition' in gaps[0]['reason']
    assert gaps[0]['checks'] == ['bedrockApiKeyNoExpiry', 'bedrockApiKeyUnusedUser', 'bedrockLongTermApiKey']
