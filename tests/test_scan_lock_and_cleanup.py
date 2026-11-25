import os

from botocore.exceptions import ClientError
import pytest

from utils.CfnTrail import CfnTrail
from utils.ScanLock import ScanLock, ScanLockError


def test_scan_lock_rejects_concurrent_owner(tmp_path):
    first = ScanLock(tmp_path)
    second = ScanLock(tmp_path)

    with first:
        with pytest.raises(ScanLockError, match='Another Service Screener process'):
            second.acquire()


def test_inherited_scan_lock_does_not_relock(tmp_path, monkeypatch):
    parent = ScanLock(tmp_path)
    with parent:
        monkeypatch.setenv('SERVICE_SCREENER_LOCK_HELD', '1')
        inherited = ScanLock(tmp_path)
        with inherited:
            assert inherited.handle is None


def test_inherited_claim_without_a_holder_locks_normally(tmp_path, monkeypatch):
    # Security Agent finding f-e8d45510: the variable alone must not skip the lock.
    monkeypatch.setenv('SERVICE_SCREENER_LOCK_HELD', '1')
    claimed = ScanLock(tmp_path)
    with claimed:
        assert claimed.handle is not None
        monkeypatch.delenv('SERVICE_SCREENER_LOCK_HELD')
        with pytest.raises(ScanLockError, match='Another Service Screener process'):
            ScanLock(tmp_path).acquire()


def test_marker_stack_cleanup_reports_success():
    class Client:
        def delete_stack(self, **kwargs):
            assert kwargs['StackName'] == 'ssv2-test'

    marker = CfnTrail()
    marker.cfClient = Client()
    marker.stackName = 'ssv2-test'

    assert marker.deleteStack() is True


def test_marker_stack_cleanup_reports_failure():
    class Client:
        def delete_stack(self, **kwargs):
            raise ClientError(
                {'Error': {'Code': 'AccessDenied', 'Message': 'denied'}},
                'DeleteStack',
            )

    marker = CfnTrail()
    marker.cfClient = Client()
    marker.stackName = 'ssv2-test'

    assert marker.deleteStack() is False
