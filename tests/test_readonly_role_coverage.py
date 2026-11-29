"""
Scanning with the read-only member role (2026-11-29 organization scan) showed
three checks that never ran but read as passed:
- glue:GetConnections is not in ReadOnlyAccess, so no Glue connection was
  listed and SslEnabled never ran;
- cur:DescribeReportDefinitions is not in ReadOnlyAccess (enableCURReport);
- member accounts cannot read the organization's SCPs (SCPEnabled,
  scpBestPractices).
They are now coverage gaps, the member role grants the two missing reads, and
Glue connections are always listed with HidePassword=True.
"""
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils import ServiceAvailability  # noqa: E402
from utils.Config import Config  # noqa: E402
import services.glue.Glue as glue_module  # noqa: E402
from services.iam.drivers.IamAccount import IamAccount  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


def _denied(op, message='User is not authorized'):
    return botocore.exceptions.ClientError({'Error': {'Code': 'AccessDeniedException', 'Message': message}}, op)


@pytest.fixture(autouse=True)
def clean_gaps():
    ServiceAvailability.drain_gaps()
    yield
    ServiceAvailability.drain_gaps()


def _glue(client):
    service = glue_module.Glue.__new__(glue_module.Glue)
    service.glueClient = client
    service.tags = []
    service.region = 'us-east-1'
    return service


def _empty_paginator(*args, **kwargs):
    paginator = MagicMock()
    paginator.paginate.return_value = [{}]
    return paginator


def test_denied_glue_connections_are_a_gap_with_their_checks(monkeypatch):
    monkeypatch.setattr(glue_module, '_pi', lambda *a, **k: None)
    client = MagicMock()
    client.get_data_catalog_encryption_settings.return_value = {'DataCatalogEncryptionSettings': {}}
    client.get_paginator.side_effect = _empty_paginator
    client.get_ml_transforms.return_value = {'Transforms': []}
    client.get_connections.side_effect = _denied('GetConnections')
    resources = _glue(client).getResources()
    assert resources['connections'] == []
    [gap] = ServiceAvailability.drain_gaps()
    assert gap['service'] == 'glue' and gap['feature'] == 'Glue connections checks'
    assert gap['checks'] == ['SslEnabled'] and gap['reason'].startswith('AccessDeniedException')


def test_glue_connections_are_listed_without_passwords(monkeypatch):
    monkeypatch.setattr(glue_module, '_pi', lambda *a, **k: None)
    client = MagicMock()
    client.get_data_catalog_encryption_settings.return_value = {'DataCatalogEncryptionSettings': {}}
    client.get_paginator.side_effect = _empty_paginator
    client.get_ml_transforms.return_value = {'Transforms': []}
    client.get_connections.side_effect = [
        {'ConnectionList': [{'Name': 'a'}], 'NextToken': 't'},
        {'ConnectionList': [{'Name': 'b'}]},
    ]
    resources = _glue(client).getResources()
    assert [c['Name'] for c in resources['connections']] == ['a', 'b']
    assert all(call.kwargs.get('HidePassword') is True for call in client.get_connections.call_args_list)
    source = (ROOT / 'services/glue/Glue.py').read_text(encoding='utf-8')
    calls = re.findall(r'get_connections\(([^)]*)\)', source, re.S)
    assert calls and all('HidePassword=True' in call for call in calls)


def test_retired_dev_endpoints_are_not_a_gap():
    service = _glue(MagicMock())
    service._recordListingGap('dev endpoints', _denied('GetDevEndpoints', 'GetDevEndpoints operation is currently disabled.'))
    assert ServiceAvailability.drain_gaps() == []


def _iam(**clients):
    account = IamAccount.__new__(IamAccount)
    account.results = {}
    account.organizationIsEnabled = True
    for name, client in clients.items():
        setattr(account, name, client)
    return account


def test_denied_cur_is_a_gap_not_a_pass():
    previous = Config.get('AWS_PARTITION', 'aws')
    Config.set('AWS_PARTITION', 'aws')
    try:
        cur = MagicMock()
        cur.describe_report_definitions.side_effect = _denied('DescribeReportDefinitions')
        account = _iam(curClient=cur)
        account._checkCURReport()
    finally:
        Config.set('AWS_PARTITION', previous)
    assert account.results == {}
    [gap] = ServiceAvailability.drain_gaps()
    assert gap['checks'] == ['enableCURReport'] and 'cur:DescribeReportDefinitions' in gap['reason']


def test_cur_in_china_is_a_gap_not_a_pass():
    previous = Config.get('AWS_PARTITION', 'aws')
    Config.set('AWS_PARTITION', 'aws-cn')
    try:
        account = _iam(curClient=MagicMock())
        account._checkCURReport()
    finally:
        Config.set('AWS_PARTITION', previous)
    [gap] = ServiceAvailability.drain_gaps()
    assert gap['checks'] == ['enableCURReport'] and 'aws-cn' in gap['reason']


def test_other_cur_errors_raise():
    cur = MagicMock()
    cur.describe_report_definitions.side_effect = botocore.exceptions.ClientError(
        {'Error': {'Code': 'ThrottlingException', 'Message': 'slow down'}}, 'DescribeReportDefinitions')
    previous = Config.get('AWS_PARTITION', 'aws')
    Config.set('AWS_PARTITION', 'aws')
    try:
        with pytest.raises(botocore.exceptions.ClientError):
            _iam(curClient=cur)._checkCURReport()
    finally:
        Config.set('AWS_PARTITION', previous)


@pytest.mark.parametrize('method, check', [('_checkSCPEnabled', 'SCPEnabled'), ('_checkScpBestPractices', 'scpBestPractices')])
def test_member_accounts_record_scp_checks_as_not_evaluated(method, check):
    org = MagicMock()
    org.list_roots.side_effect = _denied('ListRoots')
    paginator = MagicMock()
    paginator.paginate.side_effect = _denied('ListPolicies')
    org.get_paginator.return_value = paginator
    account = _iam(orgClient=org)
    getattr(account, method)()
    assert account.results == {}
    [gap] = ServiceAvailability.drain_gaps()
    assert gap['checks'] == [check] and 'management' in gap['reason']


def test_member_role_templates_grant_only_the_missing_reads():
    for path in ('usecases/organization-scan/service-screener-role.yml', 'usecases/crossAccounts/crossAccountRoleCF.yml'):
        template = (ROOT / path).read_text(encoding='utf-8')
        extra = template.split('- PolicyName: ServiceScreenerExtraReads', 1)[1]
        actions = re.findall(r'^\s+- ([a-z0-9-]+:[A-Za-z*]+)\s*$', extra, re.M)
        assert actions == ['glue:GetConnections', 'cur:DescribeReportDefinitions'], path
        assert ':catalog' in extra and ':connection/*' in extra
    stack = (ROOT / 'usecases/scheduler/src/infra/service_screener_automation/service_screener_automation_stack.py').read_text(encoding='utf-8')
    assert 'actions=["glue:GetConnections"]' in stack and 'actions=["cur:DescribeReportDefinitions"]' in stack
