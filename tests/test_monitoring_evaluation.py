"""api-evaluation.json and --suppress-file (monitoring phase 1, design 5.2 and 7)."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import constants as _C  # noqa: E402
from utils.Config import Config  # noqa: E402
from utils.Checkpoint import Checkpoint  # noqa: E402
from utils import ServiceAvailability  # noqa: E402
from utils.EvaluationReport import collect_evaluation, write_evaluation  # noqa: E402
from services import Evaluator as evaluator_module  # noqa: E402
from services.Evaluator import Evaluator  # noqa: E402
from Screener import Screener  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

SCRIPTS = ROOT / 'skills' / 'aws-service-screener' / 'scripts'


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Mon:
    """Stands in for the Service class."""


class MonDriver(Evaluator):
    def __init__(self, name, fail=False):
        super().__init__()
        self._resourceName = name
        self.fail = fail

    def _checkAlpha(self):
        self.results['Alpha'] = [-1, 'x']

    def _checkBeta(self):
        if self.fail:
            raise KeyError('boom')
        self.results['Beta'] = [-1, 'y']

    def _checkDynamic(self):
        key = 'Gam' + 'ma'
        self.results[key] = [-1, 'z']


@pytest.fixture
def scan_env(tmp_path, monkeypatch):
    monkeypatch.setattr(_C, 'FORK_DIR', str(tmp_path))
    monkeypatch.setattr(Checkpoint, 'CHECKPOINT_DIR', str(tmp_path / 'checkpoint'))
    monkeypatch.setitem(evaluator_module._reporterCheckIds, 'mon', frozenset({'Alpha', 'Beta', 'Gamma'}))
    evaluator_module._checkIdsCache.clear()
    Checkpoint._cache.clear()
    Config.set('stsInfo', {'Account': '111122223333'})
    Config.set('CURRENT_REGION', 'cn-north-1')
    Config.set('scanned_mon', {'resources': 0, 'rules': 0, 'exceptions': 0})
    Config.set('Mon::rules', [])
    Config.set('MonDriver::methods', [])
    Config.set('sequential', False)
    ServiceAvailability.drain_gaps()
    yield tmp_path
    Checkpoint._cache.clear()
    ServiceAvailability.drain_gaps()
    evaluator_module._checkIdsCache.clear()


def test_success_and_failure_are_recorded_per_resource(scan_env):
    ok = MonDriver('a')
    ok.run(Mon)
    bad = MonDriver('b', fail=True)
    bad.run(Mon)

    ok_eval = ok.getInfo()['evaluation']
    bad_eval = bad.getInfo()['evaluation']
    assert ok_eval['evaluated'] == ['Alpha', 'Beta']
    assert ok_eval['not_evaluated'] == []
    # _checkDynamic builds its key at run time: Gamma is not proven evaluated.
    assert 'Gamma' not in ok_eval['evaluated']
    assert ok_eval['unknown'] is False
    assert bad_eval['not_evaluated'] == ['Beta']
    assert 'Beta' not in bad_eval['evaluated']


def test_failed_unprovable_method_marks_resource_unknown(scan_env, monkeypatch):
    class DynamicFails(MonDriver):
        def _checkDynamic(self):
            raise KeyError('x')

    driver = DynamicFails('c')
    driver.run(Mon)
    assert driver.getInfo()['evaluation']['unknown'] is True


def test_rules_filter_limits_evaluated_checks(scan_env):
    Config.set('Mon::rules', ['alpha'])
    driver = MonDriver('a')
    driver.run(Mon)
    record = driver.getInfo()['evaluation']
    assert record == {'evaluated': ['Alpha'], 'not_evaluated': [], 'unknown': False}


def test_checkpoint_restore_marks_all_checks_evaluated(scan_env):
    Config.set('Mon::rules', ['alpha', 'beta'])
    MonDriver('a').run(Mon)
    assert Checkpoint.isDone('111122223333', 'Mon', 'cn-north-1', 'MonDriver', 'a')
    restored = MonDriver('a')
    restored.run(Mon)
    assert restored.getInfo()['evaluation']['evaluated'] == ['Alpha', 'Beta']


def test_service_level_result_without_record_is_unknown():
    assert Screener.resourceEvaluation({'results': {'X': [-1, 1]}, 'info': {}}) == {
        'evaluated': [], 'not_evaluated': [], 'unknown': True}


def test_check_method_gap_detection():
    assert Screener.isCheckMethodGap({'reason': 'check raised an error, so it was not evaluated; see x'})
    assert not Screener.isCheckMethodGap({'reason': 'API error AccessDenied: no'})


def test_collect_evaluation_marks_missing_service_as_empty(tmp_path):
    (tmp_path / 'ec2.evaluation.json').write_text(json.dumps(
        {'cn-north-1': {'inventory_complete': True, 'resources': {}}}), encoding='utf-8')
    (tmp_path / 's3.evaluation.json').write_text('not json', encoding='utf-8')
    result = collect_evaluation(str(tmp_path), '111122223333', ['ec2', 's3', 'rds'])
    assert result['schema_version'] == 1
    assert result['services']['ec2']['cn-north-1']['inventory_complete'] is True
    assert result['services']['s3'] == {}
    assert result['services']['rds'] == {}

    account_dir = tmp_path / 'acct'
    path = write_evaluation(str(tmp_path), str(account_dir), '111122223333', ['ec2'])
    assert json.loads(Path(path).read_text(encoding='utf-8'))['account_id'] == '111122223333'


def test_screener_scan_writes_evaluation_file(scan_env, monkeypatch):
    class FakeService:
        def __init__(self, region):
            self.region = region

        def advise(self):
            driver = MonDriver('r1')
            driver.run(Mon)
            return {'Mon::r1': driver.getInfo(), 'Account::x': {'results': {}, 'info': {}}}

        def getChart(self):
            return {}

    class FakeCloudwatch:
        def __init__(self, region):
            pass

        def getClient(self):
            return None

    import Screener as screener_module
    monkeypatch.setattr(screener_module, 'Cloudwatch', FakeCloudwatch)
    monkeypatch.setattr(Screener, 'getServiceModuleDynamically', staticmethod(lambda name: FakeService))
    monkeypatch.setattr(screener_module.CustomPage, 'resetOutput', lambda self, name: None)
    monkeypatch.setattr(screener_module.CustomPage, 'writeOutput', lambda self, name: None)
    Config.set('_SS_PARAMS', {'crossAccounts': False})
    Config.set('scanned_mon', {'resources': 0, 'rules': 0, 'exceptions': 0})
    Screener.scanByService('mon', ['cn-north-1'], [])
    data = json.loads((scan_env / 'mon.evaluation.json').read_text(encoding='utf-8'))
    region = data['cn-north-1']
    assert region['inventory_complete'] is True
    assert region['resources']['Mon::r1']['evaluated'] == ['Alpha', 'Beta']
    assert region['resources']['Account::x']['unknown'] is True


def test_run_scan_forwards_suppress_file(tmp_path, monkeypatch, capsys):
    run_scan = _load('mon_run_scan', 'run_scan.py')
    suppress = tmp_path / 's.json'
    suppress.write_text('{"suppressions": []}', encoding='utf-8')
    monkeypatch.setattr(sys, 'argv', [
        'run_scan.py', '--regions', 'cn-north-1', '--work-dir', str(tmp_path / 'w'),
        '--suppress-file', str(suppress), '--dry-run'])
    assert run_scan.main() == 0
    out = capsys.readouterr().out
    assert '--suppress_file {}'.format(suppress.resolve()) in out


def test_build_scan_command_passes_suppress_file():
    run_batch = _load('mon_run_batch', 'run_batch.py')
    row = {'profile': 'p', 'regions': ['cn-north-1'], 'services': ['DEFAULT'], 'frameworks': ['DEFAULT'],
           'worker_counts': None, 'beta': False, 'disable_custom_pages': False,
           'suppress_file': '/x/s.json'}
    command = run_batch.build_scan_command(row, Path('/repo/run_scan.py'))
    assert command[command.index('--suppress-file') + 1] == '/x/s.json'
    row['suppress_file'] = ''
    assert '--suppress-file' not in run_batch.build_scan_command(row, Path('/repo/run_scan.py'))
    assert 'api-evaluation.json' in run_batch.PUBLISHED_REPORT_FILES
