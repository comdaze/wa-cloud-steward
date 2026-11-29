"""
Cost page coverage (AWS Security Agent scan-6962d4fb LOW): only Cost
Optimization Hub errors became coverage gaps. Cost Explorer rightsizing and
Savings Plans recommendations turned AccessDenied (and every other error) into
an empty list, the collector counted that as a successful source, and the page
reported "All cost optimization sources collected successfully".
"""
import sys
from pathlib import Path

import botocore.exceptions
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils import ServiceAvailability  # noqa: E402
from utils.Config import Config  # noqa: E402
from utils.CustomPage.Pages.COH.COH import COH  # noqa: E402
from utils.CustomPage.Pages.COH.sources.cost_explorer_client import CostExplorerClient  # noqa: E402
from utils.CustomPage.Pages.COH.sources.savings_plans_client import SavingsPlansClient  # noqa: E402


def _denied(operation):
    def call(*args, **kwargs):
        raise botocore.exceptions.ClientError(
            {'Error': {'Code': 'AccessDeniedException', 'Message': 'User is not authorized'}}, operation)
    return call


class _CeClient:
    get_rightsizing_recommendation = staticmethod(_denied('GetRightsizingRecommendation'))
    get_savings_plans_purchase_recommendation = staticmethod(_denied('GetSavingsPlansPurchaseRecommendation'))


@pytest.fixture(autouse=True)
def clean_gaps():
    ServiceAvailability.drain_gaps()
    yield
    ServiceAvailability.drain_gaps()


def _client(cls):
    client = cls()
    client.clients[client.resolve_region(client.default_region)] = _CeClient()
    client._retry_with_backoff = lambda operation: operation()
    return client


def test_cost_explorer_denial_is_recorded():
    client = _client(CostExplorerClient)
    assert client.get_rightsizing_recommendations() == []
    assert client.last_error.startswith('AccessDeniedException from Cost Explorer GetRightsizingRecommendation')


def test_savings_plans_denial_is_recorded():
    client = _client(SavingsPlansClient)
    assert client.get_savings_plans_purchase_recommendations() == []
    assert client.last_error.startswith('AccessDeniedException from Cost Explorer GetSavingsPlansPurchaseRecommendation')


def test_a_later_successful_call_clears_the_error():
    client = _client(CostExplorerClient)
    client.get_rightsizing_recommendations()

    class Ok:
        def get_rightsizing_recommendation(self, **kwargs):
            return {'RightsizingRecommendations': []}

    client.clients[client.resolve_region(client.default_region)] = Ok()
    assert client.get_rightsizing_recommendations() == []
    assert client.last_error is None


def _page():
    page = COH.__new__(COH)
    page.coh_client = type('C', (), {'last_error': None, 'unsupported_reason': lambda self: None,
                                     'resolve_region': lambda self, r: r})()
    page.cost_explorer_client = _client(CostExplorerClient)
    page.savings_plans_client = _client(SavingsPlansClient)
    page.cache_enabled = False
    page.retry_enabled = False
    page.recommendations = []
    page.error_messages = []
    page.max_workers = 3
    page.circuit_breaker_state = {}
    page._is_circuit_breaker_closed = lambda source: True
    page._reset_circuit_breaker = lambda source: None
    page._record_circuit_breaker_failure = lambda source: None
    page._collect_coh_recommendations_with_retry = lambda: True
    return page


def test_denied_cost_sources_are_failures_and_coverage_gaps():
    page = _page()
    successful, failed = page._collect_data_parallel_with_graceful_degradation()
    assert successful == ['COH']
    assert sorted(failed) == ['Cost Explorer (error)', 'Savings Plans (error)']
    gaps = {(gap['service'], gap['feature']) for gap in ServiceAvailability.drain_gaps()}
    assert gaps == {('ce', 'Cost Explorer rightsizing recommendations'),
                    ('ce', 'Savings Plans purchase recommendations')}


def test_a_source_that_raises_is_also_a_coverage_gap():
    page = _page()

    def boom():
        raise RuntimeError('ThrottlingException')

    page._collect_coh_recommendations_with_retry = boom
    page._collect_data_parallel_with_graceful_degradation()
    gaps = {gap['feature']: gap['reason'] for gap in ServiceAvailability.drain_gaps()}
    assert gaps['Cost Optimization Hub recommendations'] == 'ThrottlingException'
