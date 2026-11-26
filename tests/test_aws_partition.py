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


# --- Security Agent finding f-28efb065: remediation values used the aws partition everywhere ---

def test_remediation_arns_and_queue_urls_follow_the_region_partition():
    from utils import RemediationResolver as R
    account = '111122223333'
    assert R.resolve('aws sns set-topic-attributes --topic-arn {ResourceArn}', 'Topic::t',
                     region='cn-north-1', accountId=account, service='sns') == (
        'aws sns set-topic-attributes --topic-arn arn:aws-cn:sns:cn-north-1:111122223333:t', [])
    assert R.resolve('aws sqs set-queue-attributes --queue-url {ResourceId}', 'Queue::q',
                     region='cn-northwest-1', accountId=account, service='sqs') == (
        'aws sqs set-queue-attributes --queue-url https://sqs.cn-northwest-1.amazonaws.com.cn/111122223333/q', [])
    assert R.buildArn('stepfunctions', 'sm', 'cn-north-1', account) == \
        'arn:aws-cn:states:cn-north-1:111122223333:stateMachine/sm'
    # Commercial Regions are unchanged.
    assert R.buildArn('sns', 't', 'us-east-1', account) == 'arn:aws:sns:us-east-1:111122223333:t'
    assert R.buildQueueUrl('q', 'us-east-1', account) == 'https://sqs.us-east-1.amazonaws.com/111122223333/q'


def test_remediation_values_stay_placeholders_when_the_partition_is_unknown():
    from utils import RemediationResolver as R
    assert R.partitionForRegion('GLOBAL') is None
    assert R.buildArn('sns', 't', 'GLOBAL', '111122223333') is None
    assert R.buildQueueUrl('q', 'GLOBAL', '111122223333') is None
    command, unresolved = R.resolve('aws sns delete-topic --topic-arn {ResourceArn}', 'Topic::t',
                                    region='GLOBAL', accountId='111122223333', service='sns')
    assert command == 'aws sns delete-topic --topic-arn {ResourceArn}' and unresolved == ['ResourceArn']


def test_sqs_queue_url_slot_is_never_filled_with_a_bare_name():
    # Security Agent finding f-27715d1a.
    from utils import RemediationResolver as R
    command = 'aws sqs set-queue-attributes --queue-url {ResourceId} --attributes {ResourceName}'
    for region, account in (('GLOBAL', '111122223333'), ('cn-north-1', None), (None, '111122223333')):
        resolved, unresolved = R.resolve(command, 'Queue::q', region=region, accountId=account, service='sqs')
        assert '--queue-url {ResourceId}' in resolved and 'ResourceId' in unresolved, (region, account)
    # Other services still use the name for {ResourceId}.
    assert R.resolve('aws sns x --name {ResourceId}', 'Topic::t', region='GLOBAL', service='sns') == (
        'aws sns x --name t', [])
