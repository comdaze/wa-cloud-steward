import os
import json
import re
import boto3
import time
import botocore
from botocore.config import Config as bConfig

from utils.AwsPartition import get_global_region, get_partition
from utils.Config import Config
from utils.Tools import _warn, _info
import constants as _C

class CrossAccountsValidator():
    DEFAULT_ROLENAME = 'ServiceScreenerAutomationRole'
    DEFAULT_ROLESESSIONNAME = 'ServiceScreenerCrossAcct'    #For CloudTrail tracking purpose, does not impact any logic
    DEFAULT_DURATIONSECONDS = 3600

    DEFAULT_REGIONS = [
        'us-east-1',
        'us-east-2',
        'us-west-1',
        'us-west-2',
        'ap-south-1',
        'ap-northeast-3',
        'ap-northeast-2',
        'ap-southeast-1',
        'ap-southeast-2',
        'ap-northeast-1',
        'ca-central-1',
        'eu-central-1',
        'eu-west-1',
        'eu-west-2',
        'eu-west-3',
        'eu-north-1',
        'sa-east-1'
    ]

    
    ## Remove sample in future
    CONFIGJSON = _C.ROOT_DIR + '/crossAccounts.json'
    ROLEINFO = {}
    
    VALIDATED = False
    REQUIRES_V2TOKEN = False
    IncludeThisAccount = True
    MAXTOKENCHECKRETRY = 5
    WAIT_TOKENCHECKRETRY = 3
    
    def __init__(self, session=None):
        region = Config.get('GLOBAL_REGION', 'us-east-1')
        self.session = session or boto3.Session(region_name=region)
        self.partition = get_partition(self.session.region_name)
        self.iamClient = self.session.client('iam', region_name=get_global_region(self.session.region_name))

    def checkIfNonDefaultRegionsInParams(self, regions):
        if not regions or not isinstance(regions, str):
            raise ValueError("Regions parameter must be a non-empty string")

        if self.partition != 'aws':
            self.REQUIRES_V2TOKEN = False
            return

        _regions = regions.strip().upper()
        
        if _regions == 'ALL':
            self.REQUIRES_V2TOKEN = True
            return
        
        try:
            region_list = [r.strip() for r in regions.split(',') if r.strip()]
            if not region_list:
                raise ValueError("No valid regions provided after splitting")
                
            self.REQUIRES_V2TOKEN = any(
                region not in self.DEFAULT_REGIONS 
                for region in region_list
            )
        except Exception as e:
            raise ValueError(f"Invalid regions format: {str(e)}")

    def setIamGlobalEndpointTokenVersion(self):
        if self.REQUIRES_V2TOKEN == False:
            print('Default region(s) detected, no need to change IAM:GlobalEndpointToken')
            return

        resp = self.iamClient.get_account_summary()
        SummaryMap = resp.get('SummaryMap')
        token = 1
        if 'GlobalEndpointTokenVersion' in SummaryMap:
            token = SummaryMap['GlobalEndpointTokenVersion']
        
        self.GlobalEndpointTokenVersion = token
        if self.GlobalEndpointTokenVersion == 1:
            print('Detected GlobalEndpointTokenVersion=1, changing to 2...')
            try:
                self.iamClient.set_security_token_service_preferences(
                    GlobalEndpointTokenVersion='v2Token'
                )
            except botocore.exceptions.ClientError as err:
                if err.response.get('Error', {}).get('Code') in ('AccessDenied', 'AccessDeniedException'):
                    _warn('Cross-account scans of opt-in Regions need v2 STS tokens. Set them once with '
                          '"aws iam set-security-token-service-preferences --global-endpoint-token-version v2Token", '
                          'or allow iam:SetSecurityTokenServicePreferences (scheduler: MANAGE_STS_TOKEN_VERSION=true).')
                raise
            time.sleep(5)
            
    def runValidation(self):
        fileValidation = self.readConfig()
        
        if fileValidation == True:
            roleValidation = self.validateRoles()
            
        if fileValidation == True and roleValidation == True:
            self.VALIDATED = True
        else:
            print('Cross Account Roles failed')
            
    def isValidated(self):
        return self.VALIDATED
        
    def getCred(self):
        return self.ROLEINFO
        
    def resetIamGlobalEndpointTokenVersion(self):
        if self.REQUIRES_V2TOKEN == False:
            return

        if self.GlobalEndpointTokenVersion == 1:
            print('Cross Accounts Validation completed. Resetting GlobalEndpointTokenVersion=1')
            self.iamClient.set_security_token_service_preferences(
                GlobalEndpointTokenVersion='v1Token'    
            )

    def validateRoles(self):
        canProceedFlag = True
        generalDicts = self.crossAccountsDict['general']

        for acct, cfg in self.crossAccountsDict['accountLists'].items():
            # An empty per-account value falls back to the general one instead of
            # erasing it, so "ExternalId": "" can never silently drop the condition.
            params = {**generalDicts, **{k: v for k, v in (cfg or {}).items() if v}}
            try:
                externalId = self.externalIdFor(generalDicts, cfg or {}, acct)
            except ValueError as err:
                _warn('{}: {}'.format(acct, err))
                canProceedFlag = False
                break
            # Only the parameters this call takes; config keys are never forwarded.
            res = {
                'RoleArn': self.getRoleArn(acct, params.get('RoleName') or None),
                'RoleSessionName': self.DEFAULT_ROLESESSIONNAME,
                'DurationSeconds': self.DEFAULT_DURATIONSECONDS,
            }
            if externalId:
                res['ExternalId'] = externalId
            else:
                _warn('{}: assuming the role without an ExternalId; the role trust policy must restrict the caller'.format(acct))
        
            sts = self.session.client('sts', region_name=get_global_region(self.session.region_name))
        
            try:
                if self.REQUIRES_V2TOKEN:
                    # Only check token length if V2 token is required
                    tokenCheckPass = False
                    tokenCheckCounter = 1
                    while(tokenCheckPass == False and tokenCheckCounter <= self.MAXTOKENCHECKRETRY):
                        resp = sts.assume_role(**res)
                        cred = resp.get('Credentials')
                        if not cred:
                            raise ValueError("No credentials returned from assume_role")
                        
                        if len(cred['SessionToken']) < 700:
                            print('Attempt #{}, Waiting IAM GlobalEndpointTokenVersion to reflect V2 token, retry in {} seconds'
                                .format(tokenCheckCounter, self.WAIT_TOKENCHECKRETRY))
                            tokenCheckCounter = tokenCheckCounter + 1
                            time.sleep(self.WAIT_TOKENCHECKRETRY)
                        else:
                            tokenCheckPass = True
                
                    if tokenCheckPass == False:
                        print('... unable to acquired V2 token ...')
                        canProceedFlag = False
                        break
                else:
                    # For default regions, just assume the role once
                    resp = sts.assume_role(**res)
                    cred = resp.get('Credentials')
                    if not cred:
                        raise ValueError("No credentials returned from assume_role")
            
                # Verify all required credential components are present
                required_keys = ['AccessKeyId', 'SecretAccessKey', 'SessionToken']
                if not all(key in cred for key in required_keys):
                    missing_keys = [key for key in required_keys if key not in cred]
                    raise ValueError(f"Missing required credentials: {missing_keys}")
                
                print('[✔] {}, assume_role passed'.format(acct))
                
                self.ROLEINFO[acct] = {
                    'aws_access_key_id': cred['AccessKeyId'],
                    'aws_secret_access_key': cred['SecretAccessKey'],
                    'aws_session_token': cred['SessionToken']
                }
                
            except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError, ValueError) as err:
                canProceedFlag = False
                _warn("Unable to assume role, read more below")
                print('AcctId: {}'.format(acct), str(err))
                # The ExternalId is a shared secret; never write it to the scan log.
                print({k: ('<redacted>' if k == 'ExternalId' else v) for k, v in res.items()})
                break
    
        return canProceedFlag
 
    def externalIdFor(self, general, account, accountId):
        """The ExternalId for one account. The account entry wins over general, and at
        each level ExternalIdSecret (a Secrets Manager name or ARN) wins over a plain
        ExternalId. The secret holds the value itself or JSON {"ExternalId": "..."}."""
        for level in (account, general):
            if level.get('ExternalIdSecret'):
                return self._readExternalIdSecret(str(level['ExternalIdSecret']), str(accountId))
            if level.get('ExternalId'):
                return level['ExternalId']
        return None

    @staticmethod
    def _secretName(secretId):
        """The secret name from a name or an ARN (without the 6-character ARN suffix)."""
        if secretId.startswith('arn:'):
            parts = secretId.split(':', 6)
            name = parts[6] if len(parts) > 6 else ''
            return re.sub(r'-[A-Za-z0-9]{6}$', '', name)
        return secretId

    def _readExternalIdSecret(self, secretId, accountId):
        """
        The ExternalId stored in a secret, released only to an account the secret
        itself names: its JSON lists the account under "Accounts", or its name ends
        with "/<account id>". crossAccounts.json alone cannot send one account's
        ExternalId to another account.
        """
        cache = self.__dict__.setdefault('_externalIdSecrets', {})
        if secretId not in cache:
            cache[secretId] = self._fetchExternalIdSecret(secretId)
        value, accounts = cache[secretId]
        name = self._secretName(secretId)
        if accountId in accounts or name == accountId or name.endswith('/' + accountId):
            return value
        raise ValueError(
            'ExternalIdSecret {} is not bound to account {}: list the account in the secret\'s '
            '"Accounts" array or use a secret named .../{}'.format(secretId, accountId, accountId))

    def _fetchExternalIdSecret(self, secretId):
        parts = secretId.split(':')
        region = parts[3] if secretId.startswith('arn:') and len(parts) > 6 else self.session.region_name
        client = self.session.client('secretsmanager', region_name=region)
        try:
            value = client.get_secret_value(SecretId=secretId).get('SecretString') or ''
        except botocore.exceptions.ClientError as err:
            raise ValueError('cannot read ExternalIdSecret {}: {}'.format(
                secretId, err.response['Error']['Code'])) from None
        try:
            parsed = json.loads(value)
        except ValueError:
            parsed = None
        accounts = []
        if isinstance(parsed, dict):
            value = parsed.get('ExternalId') or ''
            accounts = parsed.get('Accounts') or []
            if not isinstance(accounts, list):
                raise ValueError('ExternalIdSecret {} has an "Accounts" value that is not a list'.format(secretId))
        if not isinstance(value, str) or not value.strip():
            raise ValueError('ExternalIdSecret {} holds no ExternalId'.format(secretId))
        return value.strip(), frozenset(str(a) for a in accounts)

    def getRoleArn(self, acctId, roleName):
        if roleName == None:
            roleName = self.DEFAULT_ROLENAME
        
        return 'arn:{}:iam::{}:role/{}'.format(self.partition, acctId, roleName)
        
    def checkIfIncludeThisAccount(self):
        return self.IncludeThisAccount
    
    # Keys an entry may carry; anything else is a mistake and stops the run.
    ENTRY_KEYS = frozenset(('ExternalId', 'ExternalIdSecret', 'RoleName'))
    TRUE_WORDS = ('yes', 'y', 'true', '1')
    FALSE_WORDS = ('no', 'n', 'false', '0')

    @classmethod
    def parseIncludeThisAccount(cls, value):
        """True/False for a JSON boolean, 1/0, or yes/no/true/false text; None otherwise."""
        if isinstance(value, bool):
            return value
        if isinstance(value, int) and value in (0, 1):
            return bool(value)
        if isinstance(value, str):
            word = value.strip().lower()
            if word in cls.TRUE_WORDS:
                return True
            if word in cls.FALSE_WORDS:
                return False
        return None

    def loadConfig(self, data):
        generalErrMsg = "Unable to process {}, encounters error: {}"
        if not isinstance(data, dict) or not isinstance(data.get('general'), dict):
            _warn(generalErrMsg.format(self.CONFIGJSON, 'Missing <general> key'))
            return False
        if not isinstance(data.get('accountLists'), dict):
            _warn(generalErrMsg.format(self.CONFIGJSON, 'Missing <accountLists> key'))
            return False
        general = dict(data['general'])
        self.IncludeThisAccount = True
        if 'IncludeThisAccount' in general:
            include = self.parseIncludeThisAccount(general.pop('IncludeThisAccount'))
            if include is None:
                _warn(generalErrMsg.format(self.CONFIGJSON, 'general.IncludeThisAccount must be true or false'))
                return False
            self.IncludeThisAccount = include
        problems = []
        unknown = sorted(set(general) - self.ENTRY_KEYS)
        if unknown:
            problems.append('general has unknown keys: {}'.format(', '.join(unknown)))
        accounts = {}
        for acct, entry in data['accountLists'].items():
            if not re.fullmatch(r'\d{12}', str(acct)):
                problems.append('accountLists key {!r} is not a 12-digit account ID'.format(acct))
                continue
            entry = dict(entry or {}) if isinstance(entry, dict) or not entry else None
            if entry is None:
                problems.append('accountLists.{} must be an object'.format(acct))
                continue
            entry.pop('IncludeThisAccount', None)  # only meaningful under general
            unknown = sorted(set(entry) - self.ENTRY_KEYS)
            if unknown:
                problems.append('accountLists.{} has unknown keys: {}'.format(acct, ', '.join(unknown)))
            accounts[str(acct)] = entry
        if problems:
            _warn(generalErrMsg.format(self.CONFIGJSON, '; '.join(problems)))
            return False
        self.crossAccountsDict = {'general': general, 'accountLists': accounts}
        return True

    def readConfig(self):
        if os.path.exists(self.CONFIGJSON) == False:
            _warn('{} is not found, multiple accounts scan halted'.format(self.CONFIGJSON))
            return False
        
        generalErrMsg = "Unable to process {}, encounters error: {}"
        try:
            f = open(self.CONFIGJSON)
            data = json.load(f)
            f.close()
            
            return self.loadConfig(data)
        except json.decoder.JSONDecodeError as err:
            _warn( generalErrMsg.format(self.CONFIGJSON, str(err)) )
            return False
        except Exception as err:
            _warn( generalErrMsg.format(self.CONFIGJSON, str(err)) )
            return False
