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
            self._resumeId = ident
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
    assert pool._resumeId == 'cn-north-1_abc'
    cluster = EmrCluster.__new__(EmrCluster)
    EmrCluster.__init__(cluster, {'Id': 'j-1', 'Name': 'etl'}, None)
    assert cluster._resumeId == 'j-1'
    plan = BackupPlan.__new__(BackupPlan)
    BackupPlan.__init__(plan, {'_id': 'plan-1', '_name': 'daily'}, None)
    assert plan._resumeId == 'plan-1'
    source = (ROOT / 'services/route53/drivers/Route53HostedZone.py').read_text(encoding='utf-8')
    assert 'self._resumeId = self._zoneId or self._zoneName' in source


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
        # Toy has no reporter.json, so the affected checks cannot be identified.
        assert gaps[0]['checks'] == []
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
    gaps = ServiceAvailability.drain_gaps()
    assert [(g['feature'], g['checks']) for g in gaps] == [('S3 Macie check', ['MacieToEnable'])]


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


# --- f-d17d381c: per-check gaps must reach the framework pages ---

class _ElbClient:
    def describe_load_balancer_attributes(self, **kwargs):
        raise botocore.exceptions.ClientError({'Error': {'Code': 'Throttling', 'Message': 'slow down'}},
                                              'DescribeLoadBalancerAttributes')


def test_failed_check_gap_names_the_check_ids_it_would_have_written(scan_env):
    from services.ec2.drivers.Ec2ElbClassic import Ec2ElbClassic
    Ec2 = type('Ec2', (), {})
    Config.set('Ec2::rules', [])
    Config.set('Ec2ElbClassic::methods', [])
    Config.set('scanned_ec2', {'resources': 0, 'rules': 0, 'exceptions': 0})
    elb = {'LoadBalancerName': 'lb-1', 'ListenerDescriptions': [], 'SecurityGroups': []}
    Ec2ElbClassic(elb, _ElbClient()).run(Ec2)
    gaps = ServiceAvailability.drain_gaps()
    assert [(g['service'], g['feature'], g['checks']) for g in gaps] == [
        ('ec2', 'Ec2 Attributes', ['ELBConnectionDraining', 'ELBCrossZone'])]


def test_framework_marks_checks_named_by_a_gap_as_not_evaluated():
    Config.set('COVERAGE_GAPS', [
        {'service': 'ec2', 'feature': 'Ec2 Attributes', 'region': 'cn-north-1',
         'reason': 'check raised an error', 'checks': ['ELBConnectionDraining', 'ELBCrossZone']},
        {'service': 's3', 'feature': 'S3 Macie check', 'region': 'cn-north-1',
         'reason': 'endpoint unreachable', 'checks': ['MacieToEnable']},
        # Feature gaps that name no checks (e.g. Transfer Acceleration) affect no other check.
        {'service': 's3', 'feature': 'S3 Transfer Acceleration check', 'region': 'cn-north-1',
         'reason': 'feature not supported'},
    ])
    try:
        framework = _framework({'ec2': {'summary': {}}, 's3': {'summary': {}}})
        assert 'Ec2 Attributes' in framework.getContent('ec2.ELBCrossZone')['unknown']
        assert 'S3 Macie check' in framework.getContent('s3.MacieToEnable')['unknown']
        assert 'unknown' not in framework.getContent('ec2.ELBListenerInsecure')
        assert 'unknown' not in framework.getContent('s3.BucketVersioning')
        assert framework.formatCheckAndLinks([framework.getContent('ec2.ELBCrossZone')])[2] == 0
    finally:
        Config.set('COVERAGE_GAPS', [])


def test_framework_marks_the_service_when_a_gap_cannot_name_its_checks():
    Config.set('COVERAGE_GAPS', [
        {'service': 'iam', 'feature': 'Iam RolePolicy', 'region': 'GLOBAL',
         'reason': 'check raised an error', 'checks': []},
    ])
    try:
        framework = _framework({'iam': {'summary': {}}, 'ec2': {'summary': {}}})
        assert 'May not have been evaluated' in framework.getContent('iam.FullAdminAccess')['unknown']
        assert 'unknown' not in framework.getContent('ec2.ELBCrossZone')
    finally:
        Config.set('COVERAGE_GAPS', [])


def test_gap_check_lists_are_recorded_sorted_and_deduplicated():
    ServiceAvailability.drain_gaps()
    ServiceAvailability.record_gap('f', 'r', region='cn-north-1', service='s3', checks=['B', 'A', 'B'])
    ServiceAvailability.record_gap('f', 'r', region='cn-north-1', service='s3', checks=['A', 'B'])
    assert ServiceAvailability.drain_gaps() == [
        {'region': 'cn-north-1', 'feature': 'f', 'reason': 'r', 'service': 's3', 'checks': ['A', 'B']}]


# --- f-f6568687: helper-written check IDs; f-6d0cde78: endpoint gaps carry the service ---

def test_check_ids_written_in_helper_methods_are_included():
    from services.Evaluator import checkIdsWrittenBy
    from services.iam.drivers.IamAccount import IamAccount
    from services.ec2.drivers.Ec2EbsVolume import Ec2EbsVolume
    from services.iam.drivers.IamRole import IamRole
    assert checkIdsWrittenBy(IamAccount, '_checkPasswordPolicy', 'iam') == [
        'passwordPolicy', 'passwordPolicyLength', 'passwordPolicyReuse', 'passwordPolicyWeak']
    assert 'EBSFastSnapshot' in checkIdsWrittenBy(Ec2EbsVolume, '_checkSnapshot', 'ec2')
    # evaluateManagePolicy is inherited from IamCommon.
    assert 'FullAdminAccess' in checkIdsWrittenBy(IamRole, '_checkRolePolicy', 'iam')


def test_unprovable_result_keys_fall_back_to_the_whole_service():
    from services.Evaluator import checkIdsWrittenBy
    from services.cloudwatch.drivers.CloudwatchTrails import CloudwatchTrails
    from services.lambda_.drivers.LambdaCommon import LambdaCommon
    # Keys looped from a class attribute, and keys built with str concatenation.
    assert checkIdsWrittenBy(CloudwatchTrails, '_checkHasLogMetrics', 'cloudwatch') == []
    assert checkIdsWrittenBy(LambdaCommon, '_check_function_in_used', 'lambda') == []


class _AnalysisDriver(Evaluator):
    KEYS = ['passwordPolicyLength']

    def _checkLiteral(self):
        self.results['passwordPolicy'] = [-1, '']
        self._writeFixed('passwordPolicyReuse')

    def _writeFixed(self, key):
        self.results[key] = [-1, '']

    def _checkLoopOverLiterals(self):
        for key in ('passwordPolicyWeak', 'passwordPolicyReuse'):
            self.results[key] = [-1, '']

    def _checkDynamic(self):
        for key in self.KEYS:
            self.results[key] = [-1, '']

    def _checkAlias(self):
        results = self.results
        results['passwordPolicyLength'] = [-1, '']

    def _checkSelfAlias(self):
        me = self
        me.results['passwordPolicyLength'] = [-1, '']

    def _checkUpdate(self):
        self.results.update({'passwordPolicyLength': [-1, '']})

    def _checkExternal(self):
        _writeElsewhere(self)

    def _checkStatic(self):
        if self._isStrong('abc'):
            self.results['passwordPolicy'] = [1, '']

    @staticmethod
    def _isStrong(value):
        return value.upper() == value

    def _checkPrivate(self):
        self.__private()

    def __private(self):
        self.results['passwordPolicyWeak'] = [-1, '']


def _writeElsewhere(driver):
    driver.results['passwordPolicyLength'] = [-1, '']


class _EscapeDriver(Evaluator):
    """Patterns from Security Agent findings f-800b4146, f-8371e68c, f-b2d6fc48, f-82bb40c5."""

    def _checkGetattrDispatch(self):
        self.results['passwordPolicy'] = [-1, '']
        getattr(self, '_writeLength')()

    def _writeLength(self):
        self.results['passwordPolicyLength'] = [-1, '']

    def _checkDictAlias(self):
        self.results['passwordPolicy'] = [-1, '']
        state = self.__dict__
        state['results']['passwordPolicyLength'] = [-1, '']

    def _checkVars(self):
        self.results['passwordPolicy'] = [-1, '']
        vars(self)['results']['passwordPolicyLength'] = [-1, '']

    def _checkDefaultedParameter(self):
        self.results['passwordPolicy'] = [-1, '']
        self._writeKey(self.dynamicKey)

    def _writeKey(self, key=None):
        if key is None:
            key = 'passwordPolicyReuse'
        self.results[key] = [-1, '']

    def _checkStaticWithInstance(self):
        self.results['passwordPolicy'] = [-1, '']
        self._staticWriter(self, 'x')

    @staticmethod
    def _staticWriter(driver, suffix):
        driver.results['passwordPolicyLength' + suffix] = [-1, '']

    def _checkCallback(self):
        self.results['passwordPolicy'] = [-1, '']
        for writer in [self._writeLength]:
            writer()

    def _checkConstantArgument(self):
        self._writeKey('passwordPolicyWeak')

    def _checkDefaultArgument(self):
        self._writeKey()


@pytest.mark.parametrize('method, expected', [
    ('_checkLiteral', ['passwordPolicy', 'passwordPolicyReuse']),
    ('_checkLoopOverLiterals', ['passwordPolicyReuse', 'passwordPolicyWeak']),
    ('_checkStatic', ['passwordPolicy']),
    ('_checkPrivate', ['passwordPolicyWeak']),
    ('_checkDynamic', []),
    ('_checkAlias', []),
    ('_checkSelfAlias', []),
    ('_checkUpdate', []),
    ('_checkExternal', []),
])
def test_analysis_never_returns_an_incomplete_list(method, expected):
    from services.Evaluator import checkIdsWrittenBy
    assert checkIdsWrittenBy(_AnalysisDriver, method, 'iam') == expected


@pytest.mark.parametrize('method, expected', [
    ('_checkGetattrDispatch', []),
    ('_checkDictAlias', []),
    ('_checkVars', []),
    ('_checkDefaultedParameter', []),
    ('_checkStaticWithInstance', []),
    ('_checkCallback', []),
    ('_checkConstantArgument', ['passwordPolicyReuse', 'passwordPolicyWeak']),
    ('_checkDefaultArgument', ['passwordPolicyReuse']),
])
def test_results_reached_through_escapes_make_the_list_unprovable(method, expected):
    from services.Evaluator import checkIdsWrittenBy
    assert checkIdsWrittenBy(_EscapeDriver, method, 'iam') == expected


def test_no_driver_check_returns_an_incomplete_id_list():
    """Every non-empty list includes all reporter IDs quoted in the method and its self-helpers."""
    import ast
    import importlib
    import inspect
    import textwrap
    from services.Evaluator import checkIdsWrittenBy, reporterCheckIds

    def quoted(cls, name, service, seen):
        fn = getattr(cls, name, None)
        if name in seen or not callable(fn):
            return set()
        seen.add(name)
        try:
            tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        except (OSError, TypeError, SyntaxError):
            return set()
        known = reporterCheckIds(service)
        ids = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value in known}
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == 'self':
                ids |= quoted(cls, n.func.attr, service, seen)
        return ids

    incomplete, empty, total = [], 0, 0
    for path in sorted((ROOT / 'services').glob('*/drivers/*.py')):
        service = path.parts[-3].rstrip('_')
        module = importlib.import_module('services.{}.drivers.{}'.format(path.parts[-3], path.stem))
        for name, cls in inspect.getmembers(module, inspect.isclass):
            if not issubclass(cls, Evaluator) or cls is Evaluator or cls.__module__ != module.__name__:
                continue
            for method in [m for m in dir(cls) if m.startswith('_check')]:
                total += 1
                got = set(checkIdsWrittenBy(cls, method, service))
                empty += not got
                if got and not got >= quoted(cls, method, service, set()):
                    incomplete.append('{}.{}.{}'.format(service, name, method))
    assert incomplete == []
    # Most checks keep a precise list; only run-time keys fall back to the service.
    assert total > 1000 and empty < 40


def test_unavailable_endpoint_gap_carries_its_service():
    class Client:
        class meta:
            endpoint_url = 'https://macie2.cn-north-1.amazonaws.com.cn'

    ServiceAvailability.drain_gaps()
    ServiceAvailability.record_unavailable_endpoint('S3 Macie check', Client(), 'cn-north-1',
                                                    checks=['MacieToEnable'], service='s3')
    gap, = ServiceAvailability.drain_gaps()
    assert (gap['service'], gap['checks']) == ('s3', ['MacieToEnable'])
    source = (ROOT / 'services/s3/S3.py').read_text(encoding='utf-8')
    assert "checks=['MacieToEnable'], service='s3'" in source


# --- Regression found by the end-to-end scans: `_checkpointId` was run as a check ---

def test_attributes_named_like_checks_are_never_called(scan_env):
    class Driver(ToyDriver):
        def __init__(self):
            super().__init__('db-1')
            self._checkCachedValue = 'not a method'

    Config.set('ToyDriver::methods', [])
    Config.set('Driver::methods', [])
    driver = Driver()
    driver.run(Toy)
    assert ServiceAvailability.drain_gaps() == []
    assert Config.get('scanned_toy')['exceptions'] == 0


def test_no_driver_stores_a_value_under_a_check_name():
    import ast
    offenders = []
    for path in sorted((ROOT / 'services').glob('*/drivers/*.py')):
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            targets = node.targets if isinstance(node, ast.Assign) else [getattr(node, 'target', None)] \
                if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else []
            for target in targets:
                if isinstance(target, ast.Attribute) and target.attr.startswith('_check'):
                    offenders.append('{}:{} {}'.format(path.relative_to(ROOT), node.lineno, target.attr))
    assert offenders == []
