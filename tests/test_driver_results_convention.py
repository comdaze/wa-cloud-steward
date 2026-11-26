"""
Driver convention that keeps a failed check's ID list provable (Security Agent
finding f-fc13a26e and the three earlier rounds on checkIdsWrittenBy).

services/Evaluator.checkIdsWrittenBy() lists the check IDs a failed check method
would have written by reading the method and the self-methods it calls. That is
only sound if results cannot be reached any other way. Every method of every
driver class (including __init__, which the analysis does not read) must
therefore follow these rules:

- `self` appears only as `self.<attribute>`, or as the first argument of
  isinstance/hasattr/type: it is never stored, returned or passed on;
- `self.results` is only subscripted, read through a read-only dict method,
  tested with `in`, passed to a read-only built-in, or reset to a new `{}`;
- a self-method is only called directly (no stored references or callbacks);
- no `self.__dunder__`, no calls through `self.<attr>[...]`, and no
  eval/exec/vars/locals/globals/setattr/delattr/getattr.
"""
import ast
import importlib
import inspect
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from services.Evaluator import Evaluator  # noqa: E402

import pytest  # noqa: E402

# Evaluator.__del__ writes to __fork/error.txt, which only exists in a full scan run.
pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

# utils.Tools._pr only pretty-prints its argument.
READ_ONLY_BUILTINS = {'len', 'print', 'str', 'repr', 'bool', 'list', 'tuple', 'set', 'dict', 'sorted',
                      'any', 'all', 'type', 'id', 'format', '_pr'}
SELF_ARGUMENT_BUILTINS = {'isinstance', 'hasattr', 'type'}
RESULTS_METHODS = {'get', 'keys', 'values', 'items', 'copy', 'setdefault', 'pop'}
# getattr/hasattr on other objects is fine; getattr(self, ...) is caught by the self rule.
FORBIDDEN_CALLS = {'eval', 'exec', 'compile', 'vars', 'locals', 'globals', 'setattr', 'delattr', '__import__'}


def _driverClasses():
    for path in sorted((ROOT / 'services').glob('*/drivers/*.py')):
        module = importlib.import_module('services.{}.drivers.{}'.format(path.parts[-3], path.stem))
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if issubclass(cls, Evaluator) and cls is not Evaluator and cls.__module__ == module.__name__:
                yield cls


def _isMethod(cls, attr, methodNames):
    if attr in methodNames:
        return True
    # self.__name inside a class body refers to the mangled _Class__name.
    return attr.startswith('__') and any('_{}{}'.format(k.__name__.lstrip('_'), attr) in methodNames
                                         for k in cls.__mro__)


def _violations(cls):
    methodNames = {name for klass in cls.__mro__ if klass is not object for name, value in vars(klass).items()
                   if inspect.isfunction(value) or isinstance(value, (staticmethod, classmethod))}
    for name, value in vars(cls).items():
        if not inspect.isfunction(value):
            continue  # static and class methods have no instance
        node = ast.parse(textwrap.dedent(inspect.getsource(value))).body[0]
        params = node.args.posonlyargs + node.args.args
        if not params:
            continue
        me = params[0].arg
        parents = {child: parent for parent in ast.walk(node) for child in ast.iter_child_nodes(parent)}
        where = '{}.{}:{}'.format(cls.__name__, name, '{}')

        def isSelf(expr):
            return isinstance(expr, ast.Name) and expr.id == me

        for n in ast.walk(node):
            parent = parents.get(n)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in FORBIDDEN_CALLS:
                yield where.format(n.lineno) + ' calls ' + n.func.id
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Subscript):
                base = n.func.value
                while isinstance(base, (ast.Subscript, ast.Attribute)):
                    base = base.value
                if isSelf(base):
                    yield where.format(n.lineno) + ' calls through a subscript of self'
            if isSelf(n) and n is not params[0]:
                if isinstance(parent, ast.Attribute) and parent.value is n:
                    continue
                if isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name) \
                        and parent.func.id in SELF_ARGUMENT_BUILTINS and parent.args and parent.args[0] is n:
                    continue
                if isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name) and parent.func.id == 'super' \
                        and len(parent.args) == 2 and parent.args[1] is n:
                    continue  # super(Class, self)
                yield where.format(n.lineno) + ' uses self outside self.<attribute>'
            if not (isinstance(n, ast.Attribute) and isSelf(n.value)):
                continue
            if n.attr.startswith('__') and n.attr.endswith('__'):
                yield where.format(n.lineno) + ' uses self.' + n.attr
            elif n.attr == 'results':
                if isinstance(n.ctx, ast.Store):
                    if not (isinstance(parent, ast.Assign) and isinstance(parent.value, ast.Dict)
                            and not parent.value.keys):
                        yield where.format(n.lineno) + ' assigns self.results to something other than {}'
                elif isinstance(n.ctx, ast.Del):
                    yield where.format(n.lineno) + ' deletes self.results'
                elif isinstance(parent, ast.Subscript) and parent.value is n:
                    pass
                elif isinstance(parent, ast.Attribute) and parent.value is n and parent.attr in RESULTS_METHODS:
                    pass
                elif isinstance(parent, ast.Compare) and n in parent.comparators:
                    pass
                elif isinstance(parent, ast.Call) and n in parent.args and isinstance(parent.func, ast.Name) \
                        and parent.func.id in READ_ONLY_BUILTINS:
                    pass
                else:
                    yield where.format(n.lineno) + ' lets self.results escape'
            elif _isMethod(cls, n.attr, methodNames):
                if not (isinstance(parent, ast.Call) and parent.func is n):
                    yield where.format(n.lineno) + ' takes a reference to self.' + n.attr


def test_driver_methods_reach_results_only_through_self_results():
    classes = list(_driverClasses())
    assert len(classes) > 100
    violations = [v for cls in classes for v in _violations(cls)]
    assert violations == []


def test_the_convention_check_catches_each_escape():
    class Escapes(Evaluator):
        def __init__(self):
            super().__init__()
            self.sink = self.results
            self.callback = self._checkWrite
            self.me = self
            self.hidden = self.__private

        def __private(self):
            pass

        def _checkWrite(self):
            self.handlers['x']()
            getattr(self, '_checkWrite')()
            vars(self)
            vars(self)['results']['A'] = [-1, '']
            self.__dict__['results']['B'] = [-1, '']
            self.results = self.sink
            helper(self)

    found = '\n'.join(_violations(Escapes))
    for expected in ('lets self.results escape', 'takes a reference to self._checkWrite',
                     'takes a reference to self.__private',
                     'uses self outside self.<attribute>', 'calls through a subscript of self',
                     'calls vars', 'uses self.__dict__',
                     'assigns self.results to something other than {}'):
        assert expected in found, expected


def helper(driver):
    return driver


def _elb():
    from services.ec2.drivers.Ec2ElbClassic import Ec2ElbClassic
    return Ec2ElbClassic({'LoadBalancerName': 'lb-1', 'ListenerDescriptions': [], 'SecurityGroups': []}, None)


def test_runtime_check_detects_aliases_created_in_init():
    import functools
    from services.Evaluator import instanceReachableFromAttributes
    elb = _elb()
    assert instanceReachableFromAttributes(elb) is False
    for alias in (lambda d: d.results, lambda d: d._checkAttributes, lambda d: functools.partial(print, d),
                  lambda d: {'nested': [(d.results,)]}, lambda d: d):
        elb.sink = alias(elb)
        assert instanceReachableFromAttributes(elb) is True
    elb.sink = None

    def capture(driver):
        driver.callback = lambda: driver
    capture(elb)
    assert instanceReachableFromAttributes(elb) is True


def test_failed_check_on_an_aliased_instance_records_an_empty_check_list(tmp_path, monkeypatch):
    import botocore.exceptions
    import constants as _C
    from utils import ServiceAvailability
    from utils.Checkpoint import Checkpoint
    from utils.Config import Config

    class Client:
        def describe_load_balancer_attributes(self, **kwargs):
            raise botocore.exceptions.ClientError({'Error': {'Code': 'Throttling', 'Message': 'x'}}, 'Describe')

    monkeypatch.setattr(_C, 'FORK_DIR', str(tmp_path))
    monkeypatch.setattr(Checkpoint, 'CHECKPOINT_DIR', str(tmp_path / 'checkpoint'))
    Checkpoint._cache.clear()
    Config.set('stsInfo', {'Account': '111122223333'})
    Config.set('CURRENT_REGION', 'cn-north-1')
    Config.set('Ec2::rules', [])
    Config.set('Ec2ElbClassic::methods', [])
    Config.set('scanned_ec2', {'resources': 0, 'rules': 0, 'exceptions': 0})
    ServiceAvailability.drain_gaps()
    Ec2 = type('Ec2', (), {})
    elb = _elb()
    elb.elbClient = Client()
    elb.sink = elb.results
    elb.run(Ec2)
    gaps = ServiceAvailability.drain_gaps()
    assert [(g['feature'], g['checks']) for g in gaps] == [('Ec2 Attributes', [])]
    Checkpoint._cache.clear()
