import time

import boto3
from botocore.config import Config as bConfig
from utils.Config import Config
from utils.Checkpoint import Checkpoint
import constants as _C

class Service:
    _AWS_OPTIONS = {}
    chartsType = {}
    RULESPREFIX = None
    tags = []
    chartsConfig = {}

    TAGS_SEPARATOR = '%'
    KEYVALUE_SEPARATOR = '='
    VALUES_SEPARATOR = ','

    def __init__(self, region):
        self.overallTimeStart = time.time()

        classname = self.__class__.__name__

        suffix = "" if classname in Config.GLOBAL_SERVICES else " on region <" + region + ">"

        self.RULESPREFIX = classname + '::rules'
        self.region = region
        Config.set('CURRENT_REGION', region)
        self.bConfig = bConfig(
            region_name = region,
            retries = {
                'mode': 'standard',
                'max_attempts': 5
            }
        )
        
        self.charts = {}
        self.chartData = {}
        # Per instance, like charts: the class-level dict was shared by every service.
        self.chartsConfig = {}
        
        self.ssBoto = Config.get('ssBoto', None)
        if self.ssBoto == None:
            print('BOTO3 SESSION IS MISSING')
        
        print('\x1b[1;37;43mPREPARING\x1b[0m -- \x1b[1;31;43m' + classname.upper()+ '::'+region + '\x1b[0m')

    def setChartConfig(self, title, chartType, legends, data):
        if title not in self.chartsConfig:
            self.chartsConfig[title] = {}
        self.chartsConfig[title] = {
            'chartType' : chartType,
            'legends': legends
        }
        
        self.charts[title] = data


    def setChartsType(self, chartsType):
        self.chartsType = chartsType
    

    def setChartData(self,chartData):
        for title in chartData:
            if title not in self.chartData:
                self.chartData[title] = {}
            
            for cat in chartData[title]:
                if cat not in self.chartData[title]:
                    self.chartData[title][cat] = chartData[title][cat]
                else:
                    self.chartData[title][cat] += chartData[title][cat]
        
    def getChart(self):
        result = {
            'config': self.chartsConfig,
            'data': self.charts
        }
        return result

    def setRules(self, rules):
        ## Class method is case insensitive, lower to improve accessibilities
        rules = rules.lower().split('^')
        Config.set(self.RULESPREFIX, rules)

    def registerItems(self, objType, items, idFn=None):
        """Record the resources to be scanned for objType, return only those
        not already checkpointed done. Call before any expensive per-item
        detail fetch, not after (see docs/feature_checkpoints.md)."""
        acctId = (Config.get('stsInfo', {}) or {}).get('Account', 'default')
        idFn = idFn or (lambda x: x)
        return Checkpoint.registerAndFilter(acctId, self.__class__.__name__, self.region, objType, items, idFn)


    def __del__(self):
        # Python may finalize an object whose subclass constructor failed before
        # Service.__init__ completed. Destructors must not raise in that case.
        required = ('chartData', 'overallTimeStart', 'region', 'RULESPREFIX')
        if any(not hasattr(self, attribute) for attribute in required):
            return

        try:
            self.processChartData()
            timespent = round(time.time() - self.overallTimeStart, 3)
            print('\033[1;42mCOMPLETED\033[0m -- \x1b[4;30;47m' + self.__class__.__name__.upper() + '::'+self.region+'\x1b[0m (' + str(timespent) + 's)')

            items = Config.retrieveAllCache()
            keys = [key for key in items if 'AllScannedResources' in key]
            with open(_C.FORK_DIR + '/all.csv', 'a+') as output:
                for key in keys:
                    output.write('\r\n'.join(items[key]) + '\r\n')

            Config.set(self.RULESPREFIX, [])
        except Exception:
            # Cleanup/reporting during interpreter finalization is best-effort.
            pass  # nosec B110
        
    def setTags(self, tags):
        rawTags = {}
        if not tags:
            return
        
        result = []
        t = tags.split(self.TAGS_SEPARATOR)
        for tag in t:
            k, v = tag.split(self.KEYVALUE_SEPARATOR)
            rawTags[k] = v.split(self.VALUES_SEPARATOR)
            result.append({"Name": "tag:" + k, "Values": v.split(self.VALUES_SEPARATOR)})
        
        self._tags = rawTags
        self.tags = result
        
        # print(self._tags, self.tags)
        
    def resourceHasTags(self, tags):
        if not self._tags:
            return True
        
        if not tags:
            return False
        
        formattedTags = {}
        for tag in tags:
            formattedTags[tag['Key']] = tag['Value']
        
        filteredTags = self._tags
        
        for key, value in filteredTags.items():
            if key not in formattedTags:
                return False
            
            cnt = 0
            for val in value:
                if formattedTags[key] == val:
                    cnt += 1
                    break
            
            if cnt == 0:
                return False
        
        return True    
        
    # convert normal keypair to tag format
    # {env: prod, costcenter: hr} => [{'Key': 'env', 'Value': 'prod'}, {'Key': 'costcenter', 'Value': 'hr'}] 
    def convertKeyPairTagToTagFormat(self, tags):
        nTags = []
        for k, v in tags.items():
            nTags.append({'Key': k, 'Value': v})
            
        return nTags
        
    def convertTagKeyTagValueIntoKeyValue(self, tags):
        nTags = []
        for i in tags:
            nTags.append({'Key': i['TagKey'], 'Value': i['TagValue']})
            
        return nTags
    
    def processChartData(self):
        if len(self.chartData) > 0:
            for title, data in self.chartData.items():
                legends = list(data.keys())
                values = list(data.values())
                chartType = self.chartsType[title]

                self.setChartConfig(title, chartType, legends, values)


if __name__ == "__main__":
    Config.init()
    Config.set('_AWS_OPTIONS', {'signature': 'ok'})
    r = 'ap-southeast-1'
    o = Service(r)