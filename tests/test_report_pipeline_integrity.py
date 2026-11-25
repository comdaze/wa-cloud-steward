"""
Report-pipeline integrity (Security Agent MEDIUM findings):

- f-597f7cf5: checkpoints keyed on non-unique display names let a second
  resource with the same name reuse the first one's results.
- f-09b2e05f: a resource whose checks raised was checkpointed as complete,
  and the failed checks were never disclosed as coverage gaps.
- f-70fab66c: framework pages showed never-evaluated and suppressed checks
  as compliant.
- f-abfa01e5: an unreachable Macie endpoint left no result and no gap.
- f-78048892: a failing check without reporter metadata crashed the report.
- f-5345ad08: the suppression disclosure re-parsed the file with a different
  schema than the one enforced.
"""
import json
import re
import sys
from pathlib import Path

import botocore.exceptions
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import constants as _C  # noqa: E402
from utils.Config import Config  # noqa: E402
from utils.Checkpoint import Checkpoint  # noqa: E402
from utils import ServiceAvailability  # noqa: E402
from utils.SuppressionsManager import SuppressionsManager  # noqa: E402
from services.Evaluator import Evaluator  # noqa: E402
from services.s3.drivers.S3Macie import S3Macie  # noqa: E402
from services.cognito.drivers.CognitoCommon import CognitoCommon  # noqa: E402
from services.emr.drivers.EmrCluster import EmrCluster  # noqa: E402
from services.backup.drivers.BackupPlan import BackupPlan  # noqa: E402
from frameworks.Framework import Framework  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


class Toy:
    """Stands in for the Service class; Evaluator.run only uses its __name__."""


class ToyDriver(Evaluator):
    calls = []

    def __init__(self, name, ident=None, fail=False, client_error=False):
        super().__init__()
        self._resourceName = name
        if ident:
            self._checkpointId = ident
        self.fail = fail
        self.client_error = client_error

    def _checkFirst(self):
        ToyDriver.calls.append(self._resourceName)
        self.results['First'] = [-1, self._resourceName]

    def _checkSecond(self):
        if self.client_error:
            raise botocore.exceptions.ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'no'}}, 'GetX')
        if self.fail:
            raise KeyError('FromPort')
        self.results['Second'] = [1, 'ok']


@pytest.fixture
def scan_env(tmp_path, monkeypatch):
    monkeypatch.setattr(_C, 'FORK_DIR', str(tmp_path))
    monkeypatch.setattr(Checkpoint, 'CHECKPOINT_DIR', str(tmp_path / 'checkpoint'))
    Checkpoint._cache.clear()
    Config.set('stsInfo', {'Account': '111122223333'})
    Config.set('CURRENT_REGION', 'cn-north-1')
    Config.set('scanned_toy', {'resources': 0, 'rules': 0, 'exceptions': 0})
    Config.set('Toy::rules', [])
    Config.set('ToyDriver::methods', [])
    ServiceAvailability.drain_gaps()
    ToyDriver.calls = []
    yield tmp_path
    Checkpoint._cache.clear()
    ServiceAvailability.drain_gaps()


def test_same_display_name_with_different_ids_are_both_evaluated(scan_env):
    ToyDriver('shared-name', ident='id-1').run(Toy)
    second = ToyDriver('shared-name', ident='id-2')
    second.run(Toy)
    assert ToyDriver.calls == ['shared-name', 'shared-name']
    assert second.results['First'] == [-1, 'shared-name']


def test_name_keyed_drivers_checkpoint_on_aws_ids():
    pool = CognitoCommon.__new__(CognitoCommon)
    CognitoCommon.__init__(pool, {'Id': 'cn-north-1_abc', 'Name': 'users'}, None)
    assert pool._checkpointId == 'cn-north-1_abc'
    cluster = EmrCluster.__new__(EmrCluster)
    EmrCluster.__init__(cluster, {'Id': 'j-1', 'Name': 'etl'}, None)
    assert cluster._checkpointId == 'j-1'
    plan = BackupPlan.__new__(BackupPlan)
    BackupPlan.__init__(plan, {'_id': 'plan-1', '_name': 'daily'}, None)
    assert plan._checkpointId == 'plan-1'
    source = (ROOT / 'services/route53/drivers/Route53HostedZone.py').read_text(encoding='utf-8')
    assert 'self._checkpointId = self._zoneId or self._zoneName' in source


@pytest.mark.parametrize('kwargs', [{'fail': True}, {'client_error': True}])
def test_failed_check_is_a_gap_and_is_not_checkpointed(scan_env, monkeypatch, kwargs):
    for sequential in (False, True):
        Config.set('sequential', sequential)
        Checkpoint._cache.clear()
        driver = ToyDriver('db-1', **kwargs)
        driver.run(Toy)
        assert not Checkpoint.isDone('111122223333', 'Toy', 'cn-north-1', 'ToyDriver', 'db-1')
        gaps = ServiceAvailability.drain_gaps()
        assert [g['feature'] for g in gaps] == ['Toy Second']
        assert Config.get('scanned_toy')['exceptions'] >= 1
    Config.set('sequential', False)


def test_complete_resource_is_checkpointed_and_old_partial_records_are_ignored(scan_env):
    ToyDriver('db-1').run(Toy)
    assert Checkpoint.isDone('111122223333', 'Toy', 'cn-north-1', 'ToyDriver', 'db-1')
    path = Path(Checkpoint._itemFilePath('111122223333', 'Toy', 'cn-north-1', 'ToyDriver'))
    with path.open('a', encoding='utf-8') as f:
        f.write(json.dumps({'id': 'legacy', 'results': {}, 'info': {}}) + '\n')
    Checkpoint._cache.clear()
    assert not Checkpoint.isDone('111122223333', 'Toy', 'cn-north-1', 'ToyDriver', 'legacy')
    assert Checkpoint.isDone('111122223333', 'Toy', 'cn-north-1', 'ToyDriver', 'db-1')


def _framework(data):
    framework = Framework.__new__(Framework)
    framework.data = data
    return framework


def test_framework_does_not_show_unevaluated_or_suppressed_checks_as_compliant():
    Config.set('SUPPRESSED_CHECKS', {'s3': ['BucketVersioning']})
    Config.set('COVERAGE_GAPS', [{'service': 'macie', 'feature': 'all macie checks', 'region': 'cn-north-1',
                                  'reason': 'endpoint unreachable'}])
    try:
        framework = _framework({'s3': {'summary': {}}, 'macie': {'summary': {}}})
        missing = framework.getContent('iam.rootMfaActive')
        suppressed = framework.getContent('s3.BucketVersioning')
        gap = framework.getContent('macie.Enabled')
        passed = framework.getContent('s3.BucketReplication')
        assert 'not scanned' in missing['unknown']
        assert 'Suppressed' in suppressed['unknown']
        assert 'endpoint unreachable' in gap['unknown']
        assert 'unknown' not in passed
        html, _links, comp = framework.formatCheckAndLinks([missing, passed])
        assert comp == 0
        assert "<dt class='text-warning'><i class='fas fa-question-circle'></i> [rootMfaActive]" in html
        assert framework.formatCheckAndLinks([passed])[2] == 1
        failing = {'c': 'X', 'd': 'd', 'l': '', 'r': {'cn-north-1': ['Bucket::b']}}
        assert framework.formatCheckAndLinks([missing, failing])[2] == -1
    finally:
        Config.set('SUPPRESSED_CHECKS', {})
        Config.set('COVERAGE_GAPS', [])


def test_unreachable_macie_endpoint_is_disclosed_as_a_gap():
    class Client:
        class exceptions:
            AccessDeniedException = type('AccessDeniedException', (Exception,), {})

        def list_findings(self):
            raise botocore.exceptions.EndpointConnectionError(endpoint_url='https://macie2.cn-north-1.amazonaws.com.cn')

    ServiceAvailability.drain_gaps()
    macie = S3Macie(Client())
    macie._checkMacieEnable()
    assert macie.results == {}
    assert [g['feature'] for g in ServiceAvailability.drain_gaps()] == ['S3 Macie check']


def test_every_failing_check_id_has_reporter_metadata():
    pattern = re.compile(r"self\.results\[['\"]([A-Za-z0-9_]+)['\"]\]\s*=\s*\[\s*-1\b")
    general = json.loads((ROOT / 'services/general.reporter.json').read_text(encoding='utf-8'))
    missing = []
    for service_dir in sorted(p for p in (ROOT / 'services').iterdir() if p.is_dir()):
        reporters = list(service_dir.glob('*.reporter.json'))
        if not reporters:
            continue
        known = set(general)
        for reporter in reporters:
            known |= set(json.loads(reporter.read_text(encoding='utf-8')))
        for source in service_dir.rglob('*.py'):
            for check in pattern.findall(source.read_text(encoding='utf-8')):
                if check not in known:
                    missing.append(f'{service_dir.name}.{check}')
    assert missing == []


def _suppressions(tmp_path, entries):
    path = tmp_path / 'suppressions.json'
    path.write_text(json.dumps({'suppressions': entries}), encoding='utf-8')
    manager = SuppressionsManager()
    assert manager.load_suppressions(str(path))
    return manager


def test_suppression_entries_the_enforcer_would_misread_are_not_applied(tmp_path):
    manager = _suppressions(tmp_path, [
        {'service': 's3', 'rule': 'BucketVersioning', 'resources': ['Bucket::x']},
        {'service': 's3', 'rule': 'BucketLogging', 'resource_id': []},
        {'service': 's3', 'rule': 'BucketLifecycle', 'resource_id': ['Bucket::y'], 'reason': 'archive'},
        {'service': 's3', 'rule': 'BucketReplication', 'reason': 'single Region'},
    ])
    assert not manager.is_suppressed('s3', 'BucketVersioning', 'Bucket::other')
    assert not manager.is_suppressed('s3', 'BucketLogging', 'Bucket::other')
    assert manager.is_suppressed('s3', 'BucketLifecycle', 'Bucket::y')
    assert not manager.is_suppressed('s3', 'BucketLifecycle', 'Bucket::z')
    assert manager.is_suppressed('s3', 'BucketReplication', 'Bucket::any')
    assert manager.disclosure() == {
        'serviceLevelSuppressions': [{'service': 's3', 'rule': 'BucketReplication', 'description': 'single Region'}],
        'resourceSuppressions': [{'service': 's3', 'rule': 'BucketLifecycle', 'resources': ['Bucket::y'],
                                  'reason': 'archive'}],
    }


def test_output_generator_discloses_the_enforced_suppressions(tmp_path):
    from utils.OutputGenerator import OutputGenerator
    manager = _suppressions(tmp_path, [{'service': 's3', 'rule': 'BucketVersioning', 'resources': ['Bucket::x']}])
    Config.set('suppressions_manager', manager)
    try:
        generator = OutputGenerator.__new__(OutputGenerator)
        assert generator._get_suppression_data() == {'serviceLevelSuppressions': [], 'resourceSuppressions': []}
    finally:
        Config.set('suppressions_manager', None)
