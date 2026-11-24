import botocore

from utils.Config import Config
from services.Evaluator import Evaluator
from utils.AwsPartition import normalize_arn, scanned_partition

class CloudtrailAccount(Evaluator):
    ## Clients the account-level checks need beyond CloudTrail itself.
    EXTRA_CLIENTS = ('guardduty', 'securityhub', 'iam', 'organizations', 'sts')

    def __init__(self, ctClient, sizeofTrail, ssBoto=None, bConfig=None):
        super().__init__()
        self.ctClient = ctClient
        self.sizeofTrail = sizeofTrail
        
        self._resourceName = 'General'

        ## The clients must come from the scanner's session and Region. A bare
        ## boto3.client() uses the default credential chain and no Region, so it
        ## either fails (NoRegionError, no credentials) or queries another
        ## account, and from AWS China it reaches the commercial endpoints.
        ## They are created here because the checks run in parallel threads and
        ## a boto3 session must not create clients from several threads at once.
        self._clients = {}
        self._clientErrors = {}
        for serviceName in self.EXTRA_CLIENTS:
            try:
                if ssBoto is not None:
                    self._clients[serviceName] = ssBoto.client(serviceName, config=bConfig)
                else:
                    import boto3
                    self._clients[serviceName] = boto3.client(serviceName, config=bConfig)
            except Exception as e:
                self._clientErrors[serviceName] = str(e)

        self.init()

    def _client(self, serviceName):
        client = self._clients.get(serviceName)
        if client is None:
            raise RuntimeError('{} client unavailable: {}'.format(
                serviceName, self._clientErrors.get(serviceName, 'not created')))
        return client
    
    ## For General Trail purpose
    def _checkHasOneTrailConfiguredCorrectly(self):
        if self.sizeofTrail == 0:
            self.results['NeedToEnableCloudTrail'] = [-1, '']
        
        if Config.get('CloudTrail_hasOneMultiRegion') == False:
            self.results['HasOneMultiRegionTrail'] = [-1, '']
            
        if Config.get('CloudTrail_hasGlobalServEnabled') == False:
            self.results['HasCoverGlobalServices'] = [-1, '']
            
        if Config.get('CloudTrail_hasManagementEventsCaptured') == False:
            self.results['HasManagementEventsCaptured'] = [-1, '']
        
        if Config.get('CloudTrail_hasDataEventsCaptured') == False:
            self.results['HasDataEventsCaptured'] = [-1, '']
            
        lists = Config.get('CloudTrail_listGlobalServEnabled')
        if len(lists) > 1:
            self.results['DuplicateGlobalTrail'] = [-1, '<br>'.join(lists)]

    def _checkGuardDutyIntegration(self):
        """
        Validates that Amazon GuardDuty is enabled for threat detection
        leveraging CloudTrail logs
        """
        try:
            gdClient = self._client('guardduty')
            
            # List all detectors in the region
            response = gdClient.list_detectors()
            detectorIds = response.get('DetectorIds', [])
            
            if len(detectorIds) == 0:
                self.results['GuardDutyIntegration'] = [-1, 'No GuardDuty detectors enabled']
                return
            
            # Check if at least one detector is active
            hasActiveDetector = False
            disabledDetectors = []
            
            for detectorId in detectorIds:
                detectorResponse = gdClient.get_detector(DetectorId=detectorId)
                status = detectorResponse.get('Status')
                
                if status == 'ENABLED':
                    hasActiveDetector = True
                    break
                elif status == 'DISABLED':
                    disabledDetectors.append(detectorId)
            
            # Only report if no active detectors found
            if not hasActiveDetector:
                if len(disabledDetectors) > 0:
                    self.results['GuardDutyIntegration'] = [0, f'GuardDuty detector {disabledDetectors[0]} is disabled']
                else:
                    self.results['GuardDutyIntegration'] = [-1, 'All GuardDuty detectors are disabled']
                
        except Exception as e:
            print(f'-- Unable to check GuardDuty integration: {str(e)}')
    
    def _checkSecurityHubIntegration(self):
        """
        Validates that AWS Security Hub is enabled for centralized
        security posture management and CloudTrail monitoring
        """
        try:
            shClient = self._client('securityhub')
            
            # Check if Security Hub is enabled
            try:
                response = shClient.describe_hub()
                hubArn = response.get('HubArn')
                
                if not hubArn:
                    self.results['SecurityHubIntegration'] = [-1, 'Security Hub not enabled']
                    return
                
                # Check if any standards are enabled
                standardsResponse = shClient.get_enabled_standards()
                enabledStandards = standardsResponse.get('StandardsSubscriptions', [])
                
                if len(enabledStandards) == 0:
                    self.results['SecurityHubIntegration'] = [0, 'Security Hub enabled but no standards subscribed']
                
            except botocore.exceptions.ClientError as e:
                error_code = e.response.get('Error', {}).get('Code', '')
                if error_code in ['InvalidAccessException', 'ResourceNotFoundException']:
                    self.results['SecurityHubIntegration'] = [-1, 'Security Hub not enabled']
                else:
                    raise
                
        except Exception as e:
            print(f'-- Unable to check Security Hub integration: {str(e)}')
    
    def _checkIAMFullAccessRestriction(self):
        """
        Identifies IAM users and roles with AWSCloudTrail_FullAccess
        managed policy attached, recommending least privilege access
        """
        try:
            iamClient = self._client('iam')
            
            principalsWithFullAccess = []
            fullAccessPolicyArn = 'arn:{}:iam::aws:policy/AWSCloudTrail_FullAccess'.format(scanned_partition())

            ## One paginated call lists every user and role the policy is
            ## attached to. Listing all principals and their attached policies
            ## instead took minutes per Region in an account with ~270 roles.
            ## Service-linked roles cannot carry this policy, so none appear.
            try:
                paginator = iamClient.get_paginator('list_entities_for_policy')
                for page in paginator.paginate(PolicyArn=fullAccessPolicyArn):
                    for user in page.get('PolicyUsers', []):
                        principalsWithFullAccess.append(f"User: {user['UserName']}")
                    for role in page.get('PolicyRoles', []):
                        principalsWithFullAccess.append(f"Role: {role['RoleName']}")
            except botocore.exceptions.ClientError as e:
                if e.response.get('Error', {}).get('Code') != 'NoSuchEntity':
                    raise
            
            # Evaluate results
            count = len(principalsWithFullAccess)
            if count >= 5:
                self.results['IAMFullAccessRestriction'] = [-1, f'{count} principals with full access: {", ".join(principalsWithFullAccess[:5])}...']
            elif count > 0:
                self.results['IAMFullAccessRestriction'] = [0, f'{count} principals with full access: {", ".join(principalsWithFullAccess)}']
            
        except Exception as e:
            print(f'-- Unable to check IAM full access restriction: {str(e)}')
    
    def _checkOrganizationTrailEnabled(self):
        """
        Validates that organization trails are configured for centralized
        multi-account logging in AWS Organizations
        """
        try:
            orgClient = self._client('organizations')

            # Check if account is in an organization
            try:
                orgResponse = orgClient.describe_organization()
                organization = orgResponse.get('Organization')
                
                if not organization:
                    # Not in an organization, skip check
                    return
                
                # Check if this is the management account
                stsClient = self._client('sts')
                identity = stsClient.get_caller_identity()
                currentAccountId = identity['Account']
                managementAccountId = organization.get('MasterAccountId')
                
                if currentAccountId != managementAccountId:
                    # Member account, skip check (organization trails are managed by management account)
                    return
                
            except orgClient.exceptions.AWSOrganizationsNotInUseException:
                # Not in an organization, skip check
                return
            except Exception as e:
                if 'AccessDenied' in str(e):
                    # Cannot determine organization status, skip check
                    return
                raise
            
            # Check if any trail is an organization trail
            response = self.ctClient.describe_trails()
            trails = response.get('trailList', [])
            
            hasOrgTrail = False
            for trail in trails:
                if trail.get('IsOrganizationTrail', False):
                    hasOrgTrail = True
                    break
            
            if not hasOrgTrail:
                self.results['OrganizationTrailEnabled'] = [-1, 'No organization trail configured for AWS Organizations']
            
        except Exception as e:
            print(f'-- Unable to check organization trail: {str(e)}')
