import pytest

from utils.Tools import checkIsPrivateIp


def test_check_is_private_ip_classifies_addresses_and_cidr():
    assert checkIsPrivateIp('10.0.0.1/24') is True
    assert checkIsPrivateIp('8.8.8.8') is False
    assert checkIsPrivateIp('0.0.0.0/0') is False


def test_check_is_private_ip_reports_the_invalid_value():
    with pytest.raises(ValueError, match='Invalid IP address format: not-an-ip'):
        checkIsPrivateIp('not-an-ip')
