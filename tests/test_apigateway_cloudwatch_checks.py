"""
API Gateway CloudWatch checks (AWS Security Agent f-22, scan-6962d4fb LOW):
the REST driver built `boto3.client('cloudwatch')` without the scan session or
Region, so in AWS China the call failed, the error was swallowed and both checks
read as passed; in cross-account scans they evaluated the scanner's own
account. A dashboard whose name merely contained "apigateway" also satisfied
PerformanceMonitoring for every API.
"""
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import services.apigateway.Apigateway as apigateway_module  # noqa: E402
from services.apigateway.drivers.ApiGatewayRest import ApiGatewayRest  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

API = {'id': 'abc123', 'name': 'PetStore'}


def _driver(cloudwatch, stages=({'stageName': 'prod'},)):
    api_client = MagicMock()
    api_client.get_stages.return_value = {'item': list(stages)}
    return ApiGatewayRest(dict(API), api_client, cloudwatch)


@pytest.fixture
def no_default_client(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('a default boto3 client was created')
    monkeypatch.setattr('boto3.client', forbidden)


def test_alarm_check_uses_the_session_client(no_default_client):
    cloudwatch = MagicMock()
    cloudwatch.describe_alarms_for_metric.return_value = {'MetricAlarms': []}
    driver = _driver(cloudwatch)
    driver._checkCloudWatchAlarms()
    assert driver.results['CloudWatchAlarms'][0] == -1
    assert cloudwatch.describe_alarms_for_metric.call_count == 4


def test_alarm_with_actions_passes(no_default_client):
    cloudwatch = MagicMock()
    cloudwatch.describe_alarms_for_metric.return_value = {'MetricAlarms': [{'AlarmActions': ['arn:sns']}]}
    driver = _driver(cloudwatch)
    driver._checkCloudWatchAlarms()
    assert 'CloudWatchAlarms' not in driver.results


@pytest.mark.parametrize('method', ['_checkCloudWatchAlarms', '_checkPerformanceMonitoring'])
def test_cloudwatch_errors_raise_instead_of_passing(no_default_client, method):
    # Raising lets Evaluator record a coverage gap ("not evaluated").
    cloudwatch = MagicMock()
    cloudwatch.describe_alarms_for_metric.side_effect = botocore.exceptions.ClientError(
        {'Error': {'Code': 'AccessDenied', 'Message': 'no'}}, 'DescribeAlarmsForMetric')
    driver = _driver(cloudwatch)
    with pytest.raises(botocore.exceptions.ClientError):
        getattr(driver, method)()
    assert driver.results == {}


def test_missing_client_is_not_a_pass(no_default_client):
    driver = _driver(None)
    with pytest.raises(RuntimeError):
        driver._checkPerformanceMonitoring()


def _dashboards(bodies):
    cloudwatch = MagicMock()
    cloudwatch.describe_alarms_for_metric.return_value = {'MetricAlarms': []}
    names = list(bodies)
    cloudwatch.list_dashboards.side_effect = [
        {'DashboardEntries': [{'DashboardName': n} for n in names[:1]], 'NextToken': 't'},
        {'DashboardEntries': [{'DashboardName': n} for n in names[1:]]},
    ]
    cloudwatch.get_dashboard.side_effect = lambda DashboardName: {'DashboardBody': bodies[DashboardName]}
    return cloudwatch


def test_dashboard_named_apigateway_does_not_cover_every_api(no_default_client):
    other = json.dumps({'widgets': [{'properties': {'metrics': [['AWS/ApiGateway', 'Latency', 'ApiName', 'Other']]}}]})
    driver = _driver(_dashboards({'apigateway-overview': other, 'ops': '{"widgets": []}'}))
    driver._checkPerformanceMonitoring()
    assert driver.results['PerformanceMonitoring'][0] == -1


def test_dashboard_charting_this_api_passes_on_a_later_page(no_default_client):
    mine = json.dumps({'widgets': [{'properties': {'metrics': [['AWS/ApiGateway', 'Latency', 'ApiName', 'PetStore']]}}]})
    driver = _driver(_dashboards({'ops': '{"widgets": []}', 'team': mine}))
    driver._checkPerformanceMonitoring()
    assert 'PerformanceMonitoring' not in driver.results


def test_service_passes_its_cloudwatch_client(monkeypatch):
    created = []

    class Recorder:
        def __init__(self, api, api_client, cloudwatch_client=None):
            created.append(cloudwatch_client)

        def run(self, service):
            pass

        def getInfo(self):
            return {}

    monkeypatch.setattr(apigateway_module, 'ApiGatewayRest', Recorder)
    monkeypatch.setattr(apigateway_module, '_pi', lambda *a, **k: None)
    service = apigateway_module.Apigateway.__new__(apigateway_module.Apigateway)
    service.apiClient = MagicMock()
    service.apiv2Client = MagicMock()
    service.cloudwatchClient = sentinel = object()
    service.apis, service.apisv2, service.domainNames = [], [], []
    service.getApis = lambda: None
    service.getDomainNames = lambda: None
    service.getRestApis = lambda: setattr(service, 'apis', [dict(API)])
    service.advise()
    assert created == [sentinel]


def test_no_driver_creates_a_default_client_without_a_region():
    offenders = []
    for path in sorted((ROOT / 'services').rglob('*.py')):
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith('#') or 'boto3.client(' not in stripped:
                continue
            if 'region_name=' not in stripped and 'config=' not in stripped:
                offenders.append('{}:{}'.format(path.relative_to(ROOT), number))
    assert offenders == []


# Security Agent scan-f0ace9cb (LOW): the dashboard body was matched as raw text.
def _body(*widgets):
    return json.dumps({'widgets': list(widgets)})


def _metric(*rows):
    return {'type': 'metric', 'properties': {'metrics': list(rows)}}


@pytest.mark.parametrize('body', [
    _body({'type': 'text', 'properties': {'markdown': 'AWS/ApiGateway "PetStore" runbook'}}),
    _body(_metric(['AWS/ApiGateway', 'Latency', 'ApiName', 'PetStoreV2'])),
    _body(_metric(['AWS/Lambda', 'Errors', 'FunctionName', 'PetStore'])),
    _body({'type': 'metric', 'properties': {'title': 'AWS/ApiGateway PetStore', 'metrics': []}}),
    'not json',
])
def test_dashboards_that_do_not_chart_this_api_do_not_count(body):
    assert ApiGatewayRest._bodyChartsApi(body, 'PetStore') is False


@pytest.mark.parametrize('body', [
    _body(_metric(['AWS/ApiGateway', 'Latency', 'ApiName', 'PetStore', {'stat': 'p99'}])),
    _body(_metric(['AWS/ApiGateway', '5XXError', 'ApiName', 'Other'], ['.', 'Latency', '.', 'PetStore'])),
    _body(_metric(['AWS/ApiGateway', 'Count', 'ApiName', 'PetStore', 'Stage', 'prod'])),
    json.dumps({'widgets': [_metric(['AWS/ApiGateway', 'Latency', 'ApiName', 'P\u00e9tStore'])]}, ensure_ascii=True),
])
def test_metric_widgets_of_this_api_count(body):
    name = 'P\u00e9tStore' if 'u00e9' in body else 'PetStore'
    assert ApiGatewayRest._bodyChartsApi(body, name) is True
