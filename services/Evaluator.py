import traceback
import botocore
import time
import os
import ast
import functools
import json
import inspect
import textwrap
import math
import csv
import threading

import concurrent.futures as cf

from utils.Config import Config
from utils.Checkpoint import Checkpoint
from utils import ServiceAvailability
from utils.Tools import _warn, _info
from utils.CustomPage.CustomPage import CustomPage
import constants as _C

# Guards concurrent appends to the slow-checks log file.
_slow_log_lock = threading.Lock()


def _log_slow_check(tmp_obj, method_name, timeSpent):
    """Append a row to the per-run slow_checks.log if configured.

    Called whenever a check takes >= 3s. Best-effort — never raises.
    Row format: service,resource,check,duration_s
    """
    log_path = Config.get('slow_log_path')
    if not log_path:
        return
    try:
        service = type(tmp_obj).__name__
        resource = getattr(tmp_obj, '_resourceName', '') or ''
        with _slow_log_lock:
            with open(log_path, 'a', encoding='utf-8', newline='') as f:
                csv.writer(f).writerow([service, resource, method_name, timeSpent])
    except Exception:
        # Never let logging break a scan.
        pass  # nosec B110


_reporterCheckIds = {}


def reporterCheckIds(service):
    """Check IDs defined in the service's reporter.json (and general.reporter.json)."""
    if service not in _reporterCheckIds:
        folder = service + '_' if service in Config.KEYWORD_SERVICES else service
        ids = set()
        for path in (os.path.join(_C.SERVICE_DIR, folder, service + '.reporter.json'), _C.GENERAL_CONF_PATH):
            try:
                with open(path, encoding='utf-8') as source:
                    ids.update(json.load(source))
            except (OSError, ValueError):
                continue
        _reporterCheckIds[service] = frozenset(ids)
    return _reporterCheckIds[service]


class _Unprovable(Exception):
    """A result key cannot be determined from the source."""


# Built-ins that only read their arguments, so passing self.results to them is safe.
_READ_ONLY_BUILTINS = frozenset({
    'len', 'print', 'str', 'repr', 'bool', 'list', 'tuple', 'set', 'dict', 'sorted',
    'any', 'all', 'type', 'id', 'format',
})
# Calls that can reach any object or run arbitrary code.
_DYNAMIC_BUILTINS = frozenset({
    'eval', 'exec', 'compile', 'vars', 'locals', 'globals', 'setattr', 'delattr', '__import__',
})
# Read-only dict methods allowed on self.results.
_RESULTS_READ_METHODS = frozenset({'get', 'keys', 'values', 'items', 'copy'})
_MAX_HELPER_DEPTH = 8


def _helperName(driverClass, name):
    """Attribute name of self.<name> on the class, resolving private __name mangling."""
    if name.startswith('__') and not name.endswith('__'):
        for klass in driverClass.__mro__:
            mangled = '_{}{}'.format(klass.__name__.lstrip('_'), name)
            if hasattr(driverClass, mangled):
                return mangled
    return name


def _functionNode(function):
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
    raise _Unprovable()


def _isName(node, name):
    return name is not None and isinstance(node, ast.Name) and node.id == name


def _localConstants(function):
    """Names whose every assignment in the function is a string constant (or a loop
    over string constants). Any other binding makes the name unknown (None)."""
    values = {}

    def assign(target, strings):
        if isinstance(target, ast.Name):
            if strings is None or values.get(target.id, set()) is None:
                values[target.id] = None
            else:
                values[target.id] = values.get(target.id, set()) | strings
        elif isinstance(target, (ast.Tuple, ast.List, ast.Starred)):
            for element in getattr(target, 'elts', [getattr(target, 'value', None)]):
                assign(element, None)

    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            strings = ({node.value.value} if isinstance(node.value, ast.Constant)
                       and isinstance(node.value.value, str) else None)
            for target in node.targets:
                assign(target, strings)
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.NamedExpr)):
            assign(node.target, None)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            items = node.iter.elts if isinstance(node.iter, (ast.List, ast.Tuple, ast.Set)) else None
            if items is not None and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in items):
                assign(node.target, {e.value for e in items})
            else:
                assign(node.target, None)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    assign(item.optional_vars, None)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            values[node.name] = None
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                values[name] = None
        elif isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)) and node is not function:
            # Parameters of nested functions shadow outer names with unknown values.
            nested = node.args
            for arg in nested.posonlyargs + nested.args + nested.kwonlyargs + [nested.vararg, nested.kwarg]:
                if arg is not None:
                    values[arg.arg] = None
    return values


def _parameterBindings(node, bindings, isStatic):
    """Parameter name -> set of possible string values (None when unknown)."""
    args = node.args
    positional = args.posonlyargs + args.args
    if not isStatic:
        positional = positional[1:]
    scope = {}
    defaults = dict(zip([a.arg for a in positional][len(positional) - len(args.defaults):], args.defaults))
    defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    for arg in positional + args.kwonlyargs:
        if arg.arg in bindings:
            scope[arg.arg] = bindings[arg.arg]
        elif bindings.get('*') is None and '*' in bindings:
            scope[arg.arg] = None
        else:
            default = defaults.get(arg.arg)
            if isinstance(default, ast.Constant):
                # A None or numeric default can never be a reporter check ID.
                scope[arg.arg] = {default.value} if isinstance(default.value, str) else set()
            else:
                scope[arg.arg] = None
    for arg in (args.vararg, args.kwarg):
        if arg is not None:
            scope[arg.arg] = None
    return scope


def _analyse(driverClass, methodName, bindings, known, stack):
    """Reporter check IDs a method (and the self-methods it calls) can write.

    Allowlist: self may only appear as self.<attribute> (plus hasattr/isinstance),
    self.results only as self.results[key] with a resolvable key, a read-only dict
    method, `in`, or a read-only built-in, and self-methods only as direct calls.
    Anything else raises _Unprovable."""
    key = (methodName, tuple(sorted((k, None if v is None else tuple(sorted(v))) for k, v in bindings.items())))
    if key in stack:
        return set()
    if len(stack) >= _MAX_HELPER_DEPTH:
        raise _Unprovable()
    function = getattr(driverClass, methodName, None)
    if not callable(function):
        raise _Unprovable()
    try:
        node = _functionNode(function)
    except (OSError, TypeError, SyntaxError):
        raise _Unprovable()
    isStatic = isinstance(inspect.getattr_static(driverClass, methodName, None), staticmethod)
    params = [a.arg for a in node.args.posonlyargs + node.args.args]
    selfName = None if isStatic or not params else params[0]
    scope = _parameterBindings(node, bindings, isStatic)
    constants = _localConstants(node)

    def resolve(expr):
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return {expr.value}
        if isinstance(expr, ast.Name):
            if expr.id in scope:
                bound, local = scope[expr.id], constants.get(expr.id, set())
                return None if bound is None or local is None else bound | local
            return constants.get(expr.id)
        if isinstance(expr, ast.IfExp):
            body, orelse = resolve(expr.body), resolve(expr.orelse)
            return None if body is None or orelse is None else body | orelse
        return None

    parents = {child: parent for parent in ast.walk(node) for child in ast.iter_child_nodes(parent)}
    found = {n.value for n in ast.walk(node)
             if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value in known}
    stack = stack | {key}

    def callHelper(call, attr):
        helperName = _helperName(driverClass, attr)
        static = inspect.getattr_static(driverClass, helperName, None)
        if not isinstance(static, (staticmethod, classmethod)) and not inspect.isfunction(static):
            raise _Unprovable()
        try:
            helperNode = _functionNode(getattr(driverClass, helperName))
        except (OSError, TypeError, SyntaxError):
            raise _Unprovable()
        helperArgs = helperNode.args.posonlyargs + helperNode.args.args
        positional = [a.arg for a in (helperArgs if isinstance(static, staticmethod) else helperArgs[1:])]
        helperBindings = {}
        for index, argument in enumerate(call.args):
            if isinstance(argument, ast.Starred):
                helperBindings['*'] = None
                break
            if index < len(positional):
                helperBindings[positional[index]] = resolve(argument)
        for keyword in call.keywords:
            if keyword.arg is None:
                helperBindings['*'] = None
            else:
                helperBindings[keyword.arg] = resolve(keyword.value)
        return _analyse(driverClass, helperName, helperBindings, known, stack)

    for n in ast.walk(node):
        parent = parents.get(n)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in _DYNAMIC_BUILTINS:
            raise _Unprovable()
        if isinstance(n, ast.Attribute) and n.attr == 'results' and not _isName(n.value, selfName):
            raise _Unprovable()  # another object's results
        if _isName(n, selfName):
            if isinstance(parent, ast.Attribute) and parent.value is n:
                continue
            if isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name) \
                    and parent.func.id in ('hasattr', 'isinstance') and parent.args and parent.args[0] is n:
                continue
            raise _Unprovable()  # self passed on, aliased or returned
        if not (isinstance(n, ast.Attribute) and _isName(n.value, selfName)):
            continue
        attr = n.attr
        if attr.startswith('__') and attr.endswith('__'):
            raise _Unprovable()  # self.__dict__, self.__class__, ...
        if attr == 'results':
            if not isinstance(n.ctx, ast.Load):
                raise _Unprovable()
            if isinstance(parent, ast.Subscript) and parent.value is n:
                if isinstance(parent.ctx, (ast.Store, ast.Del)):
                    written = resolve(parent.slice)
                    if written is None:
                        raise _Unprovable()
                    found |= written
                continue
            if isinstance(parent, ast.Attribute) and parent.value is n:
                if parent.attr in _RESULTS_READ_METHODS:
                    continue
                call = parents.get(parent)
                if parent.attr in ('setdefault', 'pop') and isinstance(call, ast.Call) and call.func is parent \
                        and call.args:
                    written = resolve(call.args[0])
                    if written is None:
                        raise _Unprovable()
                    found |= written
                    continue
                raise _Unprovable()  # update(), clear(), __setitem__, ...
            if isinstance(parent, ast.Compare) and n in parent.comparators:
                continue
            if isinstance(parent, ast.Call) and n in parent.args and isinstance(parent.func, ast.Name) \
                    and parent.func.id in _READ_ONLY_BUILTINS:
                continue
            raise _Unprovable()  # self.results passed on or aliased
        static = inspect.getattr_static(driverClass, _helperName(driverClass, attr), None)
        if static is None or not (inspect.isfunction(static) or isinstance(static, (staticmethod, classmethod))):
            if static is not None and (hasattr(static, '__get__') and not callable(static)
                                       or isinstance(static, property)):
                raise _Unprovable()  # property or descriptor runs code on access
            if isinstance(parent, ast.Call) and parent.func is n:
                raise _Unprovable()  # calls an instance attribute, possibly a stored bound method
            continue  # data attribute
        if isinstance(parent, ast.Call) and parent.func is n:
            found |= callHelper(parent, attr)
            continue
        raise _Unprovable()  # method reference escapes, e.g. callbacks or getattr dispatch
    return found


# Only objects defined in this repository are searched for back-references;
# SDK and other third-party objects are not expected to hold driver instances.
_REPO_MODULE_PREFIXES = ('services.', 'utils.', 'frameworks.')
_MAX_REFERENCE_NODES = 2000


def instanceReachableFromAttributes(instance):
    """True if an attribute of instance (other than results) can reach the instance,
    its results dict, or one of its bound methods.

    Such an alias, typically created in __init__, would let code write results
    without a visible self.results[...] and break checkIdsWrittenBy's guarantee.
    The search covers containers, functools.partial, closures and repository
    objects, and gives up (returns True) beyond _MAX_REFERENCE_NODES.
    """
    results = getattr(instance, 'results', None)
    seen = set()
    pending = [value for name, value in vars(instance).items() if name != 'results']
    while pending:
        value = pending.pop()
        if id(value) in seen or value is None or isinstance(value, (str, bytes, int, float, bool)):
            continue
        seen.add(id(value))
        if len(seen) > _MAX_REFERENCE_NODES:
            return True
        if value is instance or value is results:
            return True
        if inspect.ismethod(value):
            pending.extend([value.__self__, value.__func__])
        elif isinstance(value, functools.partial):
            pending.extend([value.func, *value.args, *(value.keywords or {}).values()])
        elif inspect.isfunction(value):
            pending.extend(cell.cell_contents for cell in (value.__closure__ or ())
                           if _cellHasContents(cell))
        elif isinstance(value, dict):
            pending.extend(value.values())
        elif isinstance(value, (list, tuple, set, frozenset)):
            pending.extend(value)
        elif type(value).__module__.startswith(_REPO_MODULE_PREFIXES) and hasattr(value, '__dict__'):
            pending.extend(vars(value).values())
    return False


def _cellHasContents(cell):
    try:
        cell.cell_contents
    except ValueError:
        return False
    return True


def checkIdsWrittenBy(driverClass, methodName, service):
    """Check IDs a _check method can write, following the self-methods it calls.

    Returns [] whenever the set cannot be proven complete (keys built at run
    time, results passed to other code, unreadable source). The framework pages
    treat [] as "any check of the service without a result may be affected",
    so an incomplete list never makes an unevaluated check look compliant.

    Soundness rests on three layers: this allowlist analysis of the method and
    its self-helpers; tests/test_driver_results_convention.py, which keeps every
    driver method (including __init__) from aliasing self, self.results or a
    bound method; and instanceReachableFromAttributes() at run time. Accepted
    residual risk: a third-party object that a driver hands its instance to, or a
    module-level global that holds one, is not searched. The convention test
    forbids passing self on, so neither can be introduced without failing CI.
    """
    known = reporterCheckIds(service)
    try:
        return sorted(_analyse(driverClass, methodName, {}, known, frozenset()) & known)
    except _Unprovable:
        return []


_checkIdsCache = {}
_checkIdsCacheLock = threading.Lock()


def _cachedCheckIds(driverClass, methodName, service):
    key = (driverClass, methodName, service)
    with _checkIdsCacheLock:
        if key in _checkIdsCache:
            return _checkIdsCache[key]
    value = checkIdsWrittenBy(driverClass, methodName, service)
    with _checkIdsCacheLock:
        _checkIdsCache[key] = value
    return value


def evaluationRecord(driverClass, service, succeeded, failed, aliased=False):
    """Which check IDs ran for one resource (api-evaluation.json entry).

    A method that completed contributes the check IDs it can prove it writes
    (checkIdsWrittenBy) to ``evaluated``; a method that raised contributes
    them to ``not_evaluated``. When a failed method's check IDs cannot be
    proven (checkIdsWrittenBy returns []) or results may be written through an
    alias, the resource is ``unknown``: any check could have failed, so the
    monitoring lifecycle marks none of its findings as fixed.
    """
    evaluated, notEvaluated = set(), set()
    unknown = bool(aliased) and bool(failed)
    for method in succeeded:
        # An unprovable method that completed only leaves its IDs out of
        # ``evaluated``; those findings then stay "not evaluated".
        evaluated.update(_cachedCheckIds(driverClass, method, service))
    for method in failed:
        ids = _cachedCheckIds(driverClass, method, service)
        if not ids:
            # A failed method that could have written any check ID.
            unknown = True
        notEvaluated.update(ids)
    # A check ID written by a failed method is not proven by a sibling method.
    evaluated -= notEvaluated
    return {'evaluated': sorted(evaluated), 'not_evaluated': sorted(notEvaluated), 'unknown': unknown}


def runSingleCheck(tmp_obj, method_name):
    debugFlag = Config.get('DEBUG')
    obj = tmp_obj
    try:
        startTime = time.time()
        getattr(obj, method_name)()
        timeSpent = round(time.time() - startTime, 3)
        if debugFlag:
            print('--- --- fn: ' + method_name)
            if timeSpent >= 0.2:
                _warn("Long running checks {}s".format(timeSpent))
        elif timeSpent >= 3:
            _warn("[Slow] {} took {}s".format(method_name, timeSpent))

        if timeSpent >= 3:
            _log_slow_check(tmp_obj, method_name, timeSpent)

        return 'OK'
    except botocore.exceptions.ClientError as e:
        code = e.response['Error']['Code']
        msg = e.response['Error']['Message']
        print(code, msg)
        emsg = traceback.format_exc()
    except Exception:
        emsg = traceback.format_exc()

    print(emsg)
    return emsg

class Evaluator():
    def __init__(self):
        self.init()
        
    def init(self):
        self.results = {}
        self.InventoryInfo = {}
        self.chartData = {}
        self.classname = type(self).__name__
    
    def addII(self, k, v):
        self.InventoryInfo[k] = v
        
    def getII(self, k):
        if k in self.InventoryInfo:
            return self.InventoryInfo[k]
        else:
            _warn("{} is not found in drivers/{}.InventoryInfo".format(k, self.classname), forcePrint=False)
            return None

    def setChartData(self, title: str, category: str, data: int):
        if title not in self.chartData:
            self.chartData[title] = {category: data}
        else:
            self.chartData[title][category] = data
            
    def getChartData(self):
        return self.chartData

    def run(self, serviceName):
        servClass = self.classname
        rulePrefix = serviceName.__name__ + '::rules'
        servMethods = servClass + '::methods'
        rules = Config.get(rulePrefix, [])

        debugFlag = Config.get('DEBUG')

        checkpointAcct = (Config.get('stsInfo', {}) or {}).get('Account', 'default')
        checkpointRegion = Config.get('CURRENT_REGION', 'unknown')
        # Drivers whose display name is not unique set _resumeId to the AWS id.
        checkpointResourceId = getattr(self, '_resumeId', None) or getattr(self, '_resourceName', None)

        if checkpointResourceId is not None and Checkpoint.isDone(
            checkpointAcct, serviceName.__name__, checkpointRegion, servClass, checkpointResourceId
        ):
            cached = Checkpoint.getCached(
                checkpointAcct, serviceName.__name__, checkpointRegion, servClass, checkpointResourceId
            ) or {}
            self.results = cached.get('results', {})
            self.InventoryInfo = cached.get('info', {})
            # Only fully successful resources are checkpointed, so every
            # selected check ran for this resource.
            self._evaluation = evaluationRecord(
                type(self), serviceName.__name__.lower(), self._selectedMethods(servMethods, rules), [])

            scannedKey = 'scanned_' + serviceName.__name__.lower()
            scanned = Config.get(scannedKey)
            Config.set(scannedKey, {
                'resources': scanned['resources'] + 1,
                'rules': scanned['rules'],
                'exceptions': scanned['exceptions']
            })
            return

        ecnt = cnt = 0
        emsg = []
        failedMethods = []

        methods = self._listCheckMethods(servMethods)
        filteredMethods = self._selectedMethods(servMethods, rules)

        cnt = len(filteredMethods)

        # Use concurrent execution by default for better performance
        # Fall back to sequential if explicitly requested via --sequential flag
        use_sequential = Config.get('sequential', False)
        
        if use_sequential:
            # Sequential execution (for debugging or compatibility)
            for method in methods:
                if not rules or str.lower(method[6:]) in rules:
                    try:
                        
                        startTime = time.time()
                        if debugFlag:
                            print('--- --- fn: ' + method)
                            
                        getattr(self, method)()
                        timeSpent = round(time.time() - startTime, 3)
                        if debugFlag:
                            if timeSpent >= 0.2:
                                _warn("Long running checks {}s".format(timeSpent))
                        elif timeSpent >= 3:
                            _warn("[Slow] {} took {}s".format(method, timeSpent))

                        if timeSpent >= 3:
                            _log_slow_check(self, method, timeSpent)
                        
                    except botocore.exceptions.ClientError as e:
                        code = e.response['Error']['Code']
                        msg = e.response['Error']['Message']
                        print(code, msg)
                        print(traceback.format_exc())
                        ecnt += 1
                        emsg.append(traceback.format_exc())
                        failedMethods.append(method)
                    except Exception:
                        ecnt += 1
                        print(traceback.format_exc())
                        emsg.append(traceback.format_exc())
                        failedMethods.append(method)
        else:
            # Concurrent execution (default for better performance)
            with cf.ThreadPoolExecutor() as executor:
                futures = {executor.submit(runSingleCheck, self, method): method for method in filteredMethods}
                
                for future in cf.as_completed(futures):
                    if future.result() == 'OK':
                        continue
                    else:
                        emsg.append(future.result())
                        ecnt += 1
                        failedMethods.append(futures[future])
            
        if emsg:
            with open(_C.FORK_DIR + '/error.txt', 'a+') as f:
                f.write('\n\n'.join(emsg))
                f.close()

        # A check that raised produced no result, which must not read as a pass.
        service = serviceName.__name__.lower()
        # Precise lists rely on results being reachable only as self.results.
        aliased = bool(failedMethods) and instanceReachableFromAttributes(self)
        for method in sorted(set(failedMethods)):
            ServiceAvailability.record_gap(
                '{} {}'.format(serviceName.__name__, method[6:]),
                'check raised an error, so it was not evaluated; see __fork/error.txt',
                service=service,
                checks=[] if aliased else checkIdsWrittenBy(type(self), method, service),
            )

        failedSet = set(failedMethods)
        self._evaluation = evaluationRecord(
            type(self), service, [m for m in filteredMethods if m not in failedSet], sorted(failedSet),
            aliased=aliased)

        # Only a resource whose checks all completed is checkpointed; a resumed
        # scan re-runs the others instead of reusing partial results.
        if checkpointResourceId is not None and not failedMethods:
            try:
                Checkpoint.markDone(
                    checkpointAcct, serviceName.__name__, checkpointRegion, servClass,
                    checkpointResourceId, self.results, self.InventoryInfo
                )
            except Exception as error:
                # The results are complete; only resuming this resource is lost.
                _warn('Could not checkpoint {} {}: {}'.format(servClass, checkpointResourceId, error))

        scannedKey = 'scanned_'+serviceName.__name__.lower()
        # print(scannedKey)
        
        scanned = Config.get(scannedKey)
        Config.set(scannedKey, {
            'resources': scanned['resources'] + 1,
            'rules': scanned['rules'] + cnt,
            'exceptions': scanned['exceptions'] + ecnt
        })
        
        if debugFlag:
            self.showInfo()
            print()
        
    def _listCheckMethods(self, servMethods):
        methods = Config.get(servMethods, [])
        if methods == []:
            # Only callables are checks; an attribute that happens to start with
            # "_check" (for example a cached value) must never be called.
            methods = [method for method in dir(self) if method.startswith('__') is False and method.startswith('_check') is True
                       and callable(getattr(type(self), method, None))]
            Config.set(servMethods, methods)
        return methods

    def _selectedMethods(self, servMethods, rules):
        return [method for method in self._listCheckMethods(servMethods) if not rules or method[6:].lower() in rules]

    def getEvaluation(self):
        """Evaluation record of the last run(), or None if run() did not complete."""
        return getattr(self, '_evaluation', None)

    def showInfo(self):
        print("Class: {}".format(self.classname))
        print(self.getInfo())
        # __pr(self.getInfo())
        
    def getInfo(self):
        info = {'results': self.results, 'info': self.InventoryInfo}
        evaluation = self.getEvaluation()
        if evaluation is not None:
            info['evaluation'] = evaluation
        return info
    
    ## Enhancement 20240117 - Capture all scanned resources    
    def __del__(self):
        # Destructors can run for partially initialized drivers after a service
        # constructor fails. Keep tracking best-effort and never create a
        # second, misleading scan error because an attribute is missing.
        driver = type(self).__name__.lower()
        name = getattr(self, '_resourceName', '') or ''
        results = getattr(self, 'results', {}) or {}
        inventory_info = getattr(self, 'InventoryInfo', {}) or {}

        try:
            class_prefix = Config.getDriversClassPrefix(driver)
            config_key = 'AllScannedResources.' + class_prefix
            scanned = Config.get(config_key, [])

            has_error = '1'
            for finding in results.values():
                if isinstance(finding, (list, tuple)) and finding and finding[0] == -1:
                    has_error = '-1'
                    break

            config_value = Config.get(class_prefix, '') or ''
            scanned.append(';'.join([
                str(config_value), str(driver), str(name), str(has_error)
            ]))
            Config.set(config_key, scanned)
        except Exception as error:
            try:
                _warn('Error recording evaluator inventory for {}: {}'.format(
                    type(self).__name__, error
                ))
            except Exception:
                pass  # nosec B110 -- destructors must never propagate

        try:
            CustomPage().trackInfo(driver, name, results, inventory_info)
        except Exception:
            error_text = traceback.format_exc()
            try:
                with open(_C.FORK_DIR + '/error.txt', 'a+') as output:
                    output.write(error_text + '\n')
            except Exception:
                pass  # nosec B110 -- error reporting is best-effort
        