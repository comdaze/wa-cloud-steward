import re
from datetime import datetime, timezone

import services.cloudformation.Cloudformation as cfn_module
from services.cloudformation.Cloudformation import Cloudformation
from utils.CfnTrail import MARKER_DESCRIPTION_PREFIX, CfnTrail, is_marker_stack

MARKER_DESCRIPTION = '[aws-gh-ss-v2] Service Screener V2None'


def test_marker_stack_needs_generated_name_and_marker_description():
    assert is_marker_stack({'StackName': 'ssv2-0123456789ab', 'Description': MARKER_DESCRIPTION})
    assert is_marker_stack({'StackName': 'ssv2-0123456789ab', 'Description': '[aws-gh-ss-v2] Service Screener V2 --mpeid:x'})
    # A customer stack that only resembles the marker is still scanned.
    assert not is_marker_stack({'StackName': 'ssv2-0123456789ab', 'Description': 'Payments service'})
    assert not is_marker_stack({'StackName': 'ssv2-0123456789ab'})
    assert not is_marker_stack({'StackName': 'ssv2-payments', 'Description': MARKER_DESCRIPTION})
    assert not is_marker_stack({'StackName': 'app-ssv2-0123456789ab', 'Description': MARKER_DESCRIPTION})


def test_created_marker_stack_is_recognised():
    captured = {}

    class Client:
        def create_stack(self, **kwargs):
            captured.update(kwargs)

    marker = CfnTrail()
    marker.cfClient = Client()
    marker.createStack()
    description = re.search(r"^Description: '(.*)'$", captured['TemplateBody'], re.M).group(1)
    assert description == MARKER_DESCRIPTION
    assert description.startswith(MARKER_DESCRIPTION_PREFIX)
    assert is_marker_stack({'StackName': captured['StackName'], 'Description': description})


class _Paginator:
    def __init__(self, stacks):
        self.stacks = stacks

    def paginate(self):
        yield {'Stacks': self.stacks}


class _Client:
    def __init__(self, stacks):
        self.stacks = stacks
        self.policy_calls = []

    def get_paginator(self, name):
        assert name == 'describe_stacks'
        return _Paginator(self.stacks)

    def get_stack_policy(self, StackName):
        self.policy_calls.append(StackName)
        return {}


def _service(stacks):
    service = Cloudformation.__new__(Cloudformation)
    service.region = 'cn-north-1'
    service.tags = []
    service.cfnClient = _Client(stacks)
    return service


def _stack(name, description='Customer stack'):
    return {'StackName': name, 'StackStatus': 'CREATE_COMPLETE', 'Description': description,
            'CreationTime': datetime.now(timezone.utc)}


def test_discovery_skips_marker_stacks_and_reports_leftovers(monkeypatch):
    warnings = []
    monkeypatch.setattr(cfn_module, '_warn', lambda message, *args, **kwargs: warnings.append(message))
    service = _service([
        _stack('ssv2-0123456789ab', MARKER_DESCRIPTION),
        _stack('ssv2-ba9876543210', MARKER_DESCRIPTION),
        _stack('payments'),
        _stack('ssv2-0123456789cd'),  # marker-like name, customer description
    ])

    names = [stack['StackName'] for stack in service.getResources()]

    assert names == ['payments', 'ssv2-0123456789cd']
    assert service.cfnClient.policy_calls == names
    assert any('found 2 Service Screener marker stacks' in message for message in warnings)


def test_single_marker_stack_is_skipped_silently(monkeypatch):
    warnings = []
    monkeypatch.setattr(cfn_module, '_warn', lambda message, *args, **kwargs: warnings.append(message))
    service = _service([_stack('ssv2-0123456789ab', MARKER_DESCRIPTION), _stack('payments')])

    assert [stack['StackName'] for stack in service.getResources()] == ['payments']
    assert not any('marker stacks' in message for message in warnings)
