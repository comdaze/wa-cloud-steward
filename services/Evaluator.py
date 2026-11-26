import traceback
import botocore
import time
import os
import ast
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
    'any', 'all', 'isinstance', 'hasattr', 'type', 'id', 'format',
})
_MAX_HELPER_DEPTH = 8


def _helperName(driverClass, name):
    """Attribute name of self.<name> on the class, resolving private __name mangling."""
    if hasattr(driverClass, name):
        return name
    if name.startswith('__') and not name.endswith('__'):
        for klass in driverClass.__mro__:
            mangled = '_{}{}'.format(klass.__name__.lstrip('_'), name)
            if hasattr(driverClass, mangled):
                return mangled
    return None


def _functionNode(function):
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
    raise _Unprovable()


def _isSelf(node, selfName):
    return isinstance(node, ast.Name) and node.id == selfName


def _isSelfResults(node, selfName):
    return isinstance(node, ast.Attribute) and node.attr == 'results' and _isSelf(node.value, selfName)


def _localConstants(function):
    """Names whose every assignment in the function is a string constant (or a loop
    over string constants). Any other assignment makes the name unknown (None)."""
    values = {}

    def assign(target, strings):
        if isinstance(target, ast.Name):
            if strings is None or values.get(target.id, set()) is None:
                values[target.id] = None
            else:
                values[target.id] = values.get(target.id, set()) | strings
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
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
    return values


def _analyse(driverClass, methodName, bindings, known, stack):
    """Reporter check IDs a method (and the self-methods it calls) can write.
    Raises _Unprovable when a written key cannot be determined."""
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
    args = node.args
    params = [a.arg for a in getattr(args, 'posonlyargs', []) + args.args]
    # A static method has no instance: its first parameter is ordinary data, and
    # with no self it cannot reach self.results at all.
    if isinstance(inspect.getattr_static(driverClass, methodName, None), staticmethod):
        selfName, params = None, [None] + params
    else:
        selfName = params[0] if params else None
    constants = _localConstants(node)
    scope = {name: bindings.get(name) for name in params[1:] + [a.arg for a in args.kwonlyargs]}

    def resolve(expr):
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return {expr.value}
        if isinstance(expr, ast.Name):
            if expr.id in constants:
                return constants[expr.id]
            return scope.get(expr.id)
        if isinstance(expr, ast.IfExp):
            body, orelse = resolve(expr.body), resolve(expr.orelse)
            return None if body is None or orelse is None else body | orelse
        return None

    found = {n.value for n in ast.walk(node)
             if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value in known}
    stack = stack | {key}

    # self.results may only be read in place (subscript, method call, `in`), and
    # self may not be copied to another name: an alias could write untracked keys.
    parents = {child: parent for parent in ast.walk(node) for child in ast.iter_child_nodes(parent)}
    for n in ast.walk(node):
        if _isSelfResults(n, selfName) and isinstance(n.ctx, ast.Load):
            parent = parents.get(n)
            inPlace = (isinstance(parent, ast.Subscript) and parent.value is n) \
                or (isinstance(parent, ast.Attribute) and parent.value is n) \
                or (isinstance(parent, ast.Compare) and n in parent.comparators) \
                or (isinstance(parent, ast.Call) and n in parent.args and isinstance(parent.func, ast.Name)
                    and parent.func.id in _READ_ONLY_BUILTINS)
            if not inPlace:
                raise _Unprovable()
        elif _isSelf(n, selfName) and isinstance(parents.get(n), (ast.Assign, ast.NamedExpr, ast.Return,
                                                                      ast.Tuple, ast.List, ast.Dict)):
            raise _Unprovable()
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Call) \
                and isinstance(n.func.value.func, ast.Name) and n.func.value.func.id == 'super':
            raise _Unprovable()

    for n in ast.walk(node):
        # self.results[key] = ... / += ... / del
        if isinstance(n, ast.Subscript) and _isSelfResults(n.value, selfName) \
                and isinstance(n.ctx, (ast.Store, ast.Del)):
            written = resolve(n.slice)
            if written is None:
                raise _Unprovable()
            found |= written
        # self.results = ...
        elif isinstance(n, ast.Attribute) and n.attr == 'results' and _isSelf(n.value, selfName) \
                and isinstance(n.ctx, ast.Store):
            raise _Unprovable()
        elif isinstance(n, ast.Call):
            func = n.func
            if isinstance(func, ast.Attribute) and _isSelfResults(func.value, selfName):
                if func.attr in ('get', 'keys', 'values', 'items', 'copy', '__contains__'):
                    continue
                if func.attr in ('setdefault', 'pop') and n.args:
                    written = resolve(n.args[0])
                    if written is None:
                        raise _Unprovable()
                    found |= written
                    continue
                raise _Unprovable()  # update(), clear(), ...
            if isinstance(func, ast.Attribute) and _isSelf(func.value, selfName):
                helperName = _helperName(driverClass, func.attr)
                helper = getattr(driverClass, helperName, None) if helperName else None
                if helper is None or not callable(helper):
                    raise _Unprovable()
                try:
                    helperNode = _functionNode(helper)
                except (OSError, TypeError, SyntaxError):
                    # Built-in or C method (e.g. inherited from object): cannot write results.
                    continue
                helperParams = [a.arg for a in getattr(helperNode.args, 'posonlyargs', []) + helperNode.args.args]
                isStatic = isinstance(inspect.getattr_static(driverClass, helperName, None), staticmethod)
                positional = helperParams if isStatic else helperParams[1:]
                helperBindings = {}
                for index, argument in enumerate(n.args):
                    if isinstance(argument, ast.Starred):
                        break
                    if index < len(positional):
                        helperBindings[positional[index]] = resolve(argument)
                for keyword in n.keywords:
                    if keyword.arg:
                        helperBindings[keyword.arg] = resolve(keyword.value)
                found |= _analyse(driverClass, helperName, helperBindings, known, stack)
                continue
            # Any other callable that receives self or self.results could write results.
            receives = [a for a in list(n.args) + [k.value for k in n.keywords]
                        if _isSelf(a, selfName) or _isSelfResults(a, selfName)]
            if receives and not (isinstance(func, ast.Name) and func.id in _READ_ONLY_BUILTINS):
                if isinstance(func, ast.Name) and func.id == 'getattr' and len(n.args) >= 2 \
                        and isinstance(n.args[1], ast.Constant) and n.args[1].value != 'results':
                    continue
                raise _Unprovable()
    return found


def checkIdsWrittenBy(driverClass, methodName, service):
    """Check IDs a _check method can write, following the self-methods it calls.

    Returns [] whenever the set cannot be proven complete (keys built at run
    time, results passed to other code, unreadable source). The framework pages
    treat [] as "any check of the service without a result may be affected",
    so an incomplete list never makes an unevaluated check look compliant.
    """
    known = reporterCheckIds(service)
    try:
        return sorted(_analyse(driverClass, methodName, {}, known, frozenset()) & known)
    except _Unprovable:
        return []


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
        # Drivers whose display name is not unique set _checkpointId to the AWS id.
        checkpointResourceId = getattr(self, '_checkpointId', None) or getattr(self, '_resourceName', None)

        if checkpointResourceId is not None and Checkpoint.isDone(
            checkpointAcct, serviceName.__name__, checkpointRegion, servClass, checkpointResourceId
        ):
            cached = Checkpoint.getCached(
                checkpointAcct, serviceName.__name__, checkpointRegion, servClass, checkpointResourceId
            ) or {}
            self.results = cached.get('results', {})
            self.InventoryInfo = cached.get('info', {})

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

        #Improve of methods scanning
        methods = Config.get(servMethods, [])
        if methods == []:
            methods = [method for method in dir(self) if method.startswith('__') is False and method.startswith('_check') is True]
            Config.set(servMethods, methods)

        filteredMethods = [method for method in methods if not rules or method[6:].lower() in rules]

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
        for method in sorted(set(failedMethods)):
            ServiceAvailability.record_gap(
                '{} {}'.format(serviceName.__name__, method[6:]),
                'check raised an error, so it was not evaluated; see __fork/error.txt',
                service=service,
                checks=checkIdsWrittenBy(type(self), method, service),
            )

        # Only a resource whose checks all completed is checkpointed; a resumed
        # scan re-runs the others instead of reusing partial results.
        if checkpointResourceId is not None and not failedMethods:
            Checkpoint.markDone(
                checkpointAcct, serviceName.__name__, checkpointRegion, servClass,
                checkpointResourceId, self.results, self.InventoryInfo
            )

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
        
    def showInfo(self):
        print("Class: {}".format(self.classname))
        print(self.getInfo())
        # __pr(self.getInfo())
        
    def getInfo(self):
        return {'results': self.results, 'info': self.InventoryInfo}
    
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
        