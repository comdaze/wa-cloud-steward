import math, ast, operator

from utils.Tools import _pr
from .RdsCommon import RdsCommon

_ARITHMETIC_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
}
_MAX_FORMULA_LENGTH = 200


def _evalArithmetic(expression):
    """Evaluate a parameter-group formula such as '{DBInstanceClassMemory*3/4}'.

    The value comes from the scanned account, so it is never passed to eval().
    Only numeric literals, + - * / // and parentheses are accepted; anything
    else returns None and the caller skips the check.
    """
    if not isinstance(expression, str) or len(expression) > _MAX_FORMULA_LENGTH:
        return None
    try:
        tree = ast.parse(expression.strip(), mode='eval')
    except (SyntaxError, ValueError):
        return None

    def _eval(node):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            value = _eval(node.operand)
            return value if isinstance(node.op, ast.UAdd) else -value
        if isinstance(node, ast.BinOp) and type(node.op) in _ARITHMETIC_OPS:
            return _ARITHMETIC_OPS[type(node.op)](_eval(node.left), _eval(node.right))
        raise ValueError('unsupported expression')

    try:
        return _eval(tree)
    except (ValueError, ZeroDivisionError, OverflowError):
        return None

class RdsMssql(RdsCommon):
    def __init__(self, db, rdsClient, ctClient, cwClient):
        super().__init__(db, rdsClient, ctClient, cwClient)
        # self.loadParameterInfo()
        self.isCustom = False
        self.getMSSQLEdition()
    
    def getMSSQLEdition(self):
        engine = self.db['Engine']
        startPos = 10
        if engine.find('custom') == 0:
            startPos = 17
            self.isCustom = True
        
        self.sqlEdition = self.db['Engine'][startPos:]
        
    
    # check if MSSQL engine is Express Edition / Web Edition
    def _checkEngineHasMultiAZSupport(self):
        flaggedEngines = ['sqlserver-ex','sqlserver-web']
        engine = self.db['Engine']
        
        if engine in flaggedEngines:
            # print("instance flagged: multiAZ not supported")
            self.results['MSSQL__EngineHasMultiAZSupport'] = [-1,engine]

    def _checkEntSpecs(self):
        # if engine.find('sqlserver') != -1:
        ## Skip RDS Custom checks on this
        if self.isCustom:
            return
        if self.sqlEdition in ['ex', 'web']:
            self.results['MSSQL_EditionIsWebOrExpress'] = [-1, self.sqlEdition]
            return

    def _checkEntSpecs(self):
        if self.sqlEdition == 'ee':
            if self.instInfo['specification']['vcpu'] <= 48 or self.instInfo['specification']['memoryInGiB'] <= 128:
                self.results['MSSQL__EEUnderSize'] = [-1, self.db['DBInstanceClass']]
            
    def _checkNonEntSpecs(self):
        if not self.sqlEdition == 'ee':
            if self.instInfo['specification']['vcpu'] > 48 or self.instInfo['specification']['memoryInGiB'] > 128:
                self.results['MSSQL__EditionOversize'] = [-1, self.db['DBInstanceClass'] + ' :: ' + self.sqlEdition]
                
    def _checkEnt2017OrAbove(self):
        if self.sqlEdition == 'ee':
            y = self.enginePatches['DBEngineVersionDescription'][11:15]
            if int(y) >= 2017:
                self.results['MSSQL__EE2017'] = [-1, self.enginePatches['DBEngineVersionDescription']]
    
    def _checkParamCostThresholdParallelism(self):
        if self.isCustom:
            return
        
        costT = self.dbParams['cost threshold for parallelism']
        recommendedThreshold = 50
        defaultThreshold = 5
        if int(costT) <= defaultThreshold:
            self.results['MSSQL__ParamCostThresholdTooLow'] = [-1, "Recommended: >{}<br>Current:{}".format(recommendedThreshold, costT)]
    
    def _checkParamMaxServerMemory(self):
        if self.isCustom:
            return
        
        ## Calculate max server memory:
        GbToKbRatio = 1024*1024
        # total_RAM - (memory_for_the_OS + MemoryToLeave)
        memTotal = self.instInfo['specification']['memoryInGiB']
        memOS = 1 # 1GB
        memMTL = 0
        
        if memTotal <= 16:
            memMTL = math.floor(memTotal / 4)
        else: # > 16
            fix = 4 # 16/4
            memRemain = math.floor((memTotal - 16) / 8)
            memMTL = fix + memRemain
        
        memRecommend = memTotal - (memOS + memMTL)
        
        memInKBytes = self.instInfo['specification']['memoryInGiB'] * GbToKbRatio
        
        maxMemorySettings = self.dbParams['max server memory (mb)']
        if 'DBInstanceClassMemory' in maxMemorySettings:
            maxMemorySettings = maxMemorySettings.replace("{", "")
            maxMemorySettings = maxMemorySettings.replace("}", "")
            
            # The formula comes from the scanned account: evaluate arithmetic only.
            maxMemorySettings = maxMemorySettings.replace("DBInstanceClassMemory", str(memInKBytes))
            maxMemorySettings = _evalArithmetic(maxMemorySettings)
            if not maxMemorySettings:
                return
        
        ## Need to be review
        diff = (memRecommend - maxMemorySettings)/maxMemorySettings
        
        if maxMemorySettings > memRecommend and diff < -0.1:
            self.results['MSSQL__ParamMaxMemoryTooHigh'] = [-1, "Recommended: {}<br>current: {}<br>diff: {}%".format(memRecommend, maxMemorySettings, round(diff*100, 2))]
        elif (memTotal <= 16 and diff > 0.2) or (memTotal > 16 and diff > 0.3):
            self.results['MSSQL__ParamMaxMemoryTooLow'] = [-1, "Recommended: {}<br>current: {}<br>diff: {}%".format(memRecommend, maxMemorySettings, round(diff*100, 2))]
    
    def _checkParamMaxDOP(self):
        if self.isCustom:
            return
        
        maxDegreeParallism = self.dbParams['max degree of parallelism']
        if maxDegreeParallism == 0:
            self.results['MSSQL__ParamMaxDegreeParallism'] = [-1, 0]