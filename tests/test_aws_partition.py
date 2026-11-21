from unittest.mock import MagicMock

import botocore.exceptions

from utils.AwsPartition import get_global_region, get_partition, resolve_session_region
from utils.AwsRegionSelector import AwsRegionSelector
from utils.Config import Config
from utils.CrossAccountsValidator import CrossAccountsValidator


def test_partition_and_global_region_resolution():
    assert get_partition('us-west-2') == 'aws'
    assert get_global_region('us-west-2') == 'us-east-1'
    assert get_partition('cn-northwest-1') == 'aws-cn'
    assert get_global_region('cn-northwest-1') == 'cn-north-1'


def test_explicit_region_selects_matching_partition_home():
    assert resolve_session_region('cn-northwest-1,cn-north-1', 'us-west-2') == 'cn-north-1'
    assert resolve_session_region('eu-west-1', 'cn-north-1') == 'us-east-1'
    assert resolve_session_region('ALL', 'cn-northwest-1') == 'cn-north-1'


def test_region_selector_falls_back_to_ec2_when_account_api_is_unavailable():
    session = MagicMock()
    session.region_name = 'cn-north-1'
    account = MagicMock()
    account.get_paginator.side_effect = botocore.exceptions.EndpointConnectionError(
        endpoint_url='https://account.cn-north-1.amazonaws.com.cn'
    )
    ec2 = MagicMock()
    ec2.describe_regions.return_value = {
        'Regions': [
            {'RegionName': 'cn-northwest-1'},
            {'RegionName': 'cn-north-1'},
        ]
    }
    session.client.side_effect = lambda service, config=None: account if service == 'account' else ec2

    Config.init()
    Config.set('ssBoto', session)

    assert AwsRegionSelector.get_all_enabled_regions(minimal=True) == [
        'cn-north-1',
        'cn-northwest-1',
    ]
    ec2.describe_regions.assert_called_once_with(AllRegions=False)


def test_cross_account_role_arn_uses_session_partition():
    session = MagicMock()
    session.region_name = 'cn-north-1'
    session.client.return_value = MagicMock()
    validator = CrossAccountsValidator(session)

    assert validator.getRoleArn('123456789012', 'ScannerRole') == (
        'arn:aws-cn:iam::123456789012:role/ScannerRole'
    )
    validator.checkIfNonDefaultRegionsInParams('cn-north-1,cn-northwest-1')
    assert validator.REQUIRES_V2TOKEN is False
