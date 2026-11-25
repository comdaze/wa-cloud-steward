import traceback
import botocore
import time
import os
import re
import json
import inspect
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


_STRING_LITERAL_RE = re.compile(r"""['"]([A-Za-z][A-Za-z0-9_]*)['"]""")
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


def checkIdsWrittenBy(driverClass, methodName, service):
    """Check IDs a _check method can write: the reporter IDs quoted in its source.

    Literal keys cover both self.results['X'] and helper calls such as
    ruleName = 'X'. A method that builds its keys at run time yields [], which
    the framework pages treat as "any check of the service may be affected".
    """
    try:
        source = inspect.getsource(getattr(driverClass, methodName))
    except (AttributeError, OSError, TypeError):
        return []
    known = reporterCheckIds(service)
    return sorted({name for name in _STRING_LITERAL_RE.findall(source) if name in known})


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
        