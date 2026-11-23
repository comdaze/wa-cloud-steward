from datetime import datetime, timedelta, timezone

from services.kms.drivers.KmsCommon import KmsCommon


class FailingKmsClient:
    def list_grants(self, **kwargs):
        raise RuntimeError('not authorized')


def test_key_usage_does_not_treat_unknown_grants_as_no_grants(monkeypatch):
    warnings = []
    monkeypatch.setattr(
        'services.kms.drivers.KmsCommon._warn', warnings.append
    )
    driver = KmsCommon.__new__(KmsCommon)
    driver.kmsClient = FailingKmsClient()
    driver.kms = {
        'KeyId': 'key-id',
        'Arn': 'arn:aws-cn:kms:cn-north-1:111122223333:key/key-id',
        'KeyState': 'Disabled',
        'CreationDate': datetime.now(timezone.utc) - timedelta(days=400),
    }
    driver.results = {}

    driver._checkKeyUsage()

    assert 'KeyUnused' not in driver.results
    assert warnings
    assert 'Unable to inspect grants' in warnings[0]
