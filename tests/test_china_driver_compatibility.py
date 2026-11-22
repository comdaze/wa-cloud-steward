from botocore.config import Config as BotoConfig

from services.cloudtrail.drivers.CloudtrailCommon import CloudtrailCommon
from services.iam.drivers.IamAccount import IamAccount
from services.lambda_.drivers.LambdaCommon import LambdaCommon
from utils.Config import Config


class FakeSession:
    def __init__(self):
        self.calls = []

    def client(self, service_name, config=None):
        client = object()
        self.calls.append((service_name, config.region_name, client))
        return client


class FailingCurClient:
    def describe_report_definitions(self):
        raise AssertionError('CUR must not be called in the aws-cn partition')


def test_lambda_runtime_check_skips_greengrass_runtime_arn():
    Config.init()
    Config.set('lambdaRunTimeList', {'shapes': {'Runtime': {'enum': []}}})
    driver = LambdaCommon.__new__(LambdaCommon)
    driver.lambda_ = {
        'PackageType': 'Zip',
        'Runtime': 'arn:aws-cn:greengrass:::runtime/function/executable',
    }
    driver.results = {}

    driver._check_runtime()

    assert driver.results == {}


def test_lambda_auxiliary_clients_use_scan_session_and_region():
    Config.init()
    session = FakeSession()
    driver = LambdaCommon.__new__(LambdaCommon)
    driver.ssBoto = session
    driver.bConfig = BotoConfig(region_name='cn-northwest-1')

    first = driver._get_regional_client('sqs')
    second = driver._get_regional_client('sqs')

    assert first is second
    assert session.calls == [('sqs', 'cn-northwest-1', first)]


def test_cloudtrail_auxiliary_clients_use_trail_home_region():
    Config.init()
    session = FakeSession()
    driver = CloudtrailCommon.__new__(CloudtrailCommon)
    driver.ssBoto = session
    driver.trailRegion = 'cn-northwest-1'

    client = driver._get_regional_client('logs')

    assert session.calls == [('logs', 'cn-northwest-1', client)]


def test_cur_check_is_skipped_in_china_partition():
    Config.init()
    Config.set('AWS_PARTITION', 'aws-cn')
    driver = IamAccount.__new__(IamAccount)
    driver.curClient = FailingCurClient()
    driver.results = {}

    driver._checkCURReport()

    assert driver.results == {}
