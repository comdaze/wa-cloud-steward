import datetime
import json
import re
from urllib.parse import unquote
from dateutil.tz import tzlocal

from .IamCommon import IamCommon

class IamRole(IamCommon):
    MAXSESSIONDURATION = 3600
    # IAM Identity Center creates every permission-set role here, always with a
    # 12-hour MaxSessionDuration; the permission set's session duration is the
    # real limit and the role cannot be changed in IAM.
    IDENTITY_CENTER_ROLE_PATH = '/aws-reserved/sso.amazonaws.com/'
    IDENTITY_CENTER_ROLE_PREFIX = 'AWSReservedSSO_'
    IDENTITY_CENTER_SAML_PROVIDER = re.compile(
        r'^arn:aws(-cn|-us-gov)?:iam::[0-9]{12}:saml-provider/AWSSSO_[0-9A-Za-z]+_DO_NOT_DELETE$')
    IDENTITY_CENTER_TRUST_ACTIONS = frozenset(('sts:AssumeRoleWithSAML', 'sts:TagSession', 'sts:SetSourceIdentity'))

    @classmethod
    def isIdentityCenterRole(cls, role):
        """True only for a role that looks entirely like an Identity Center one.

        All three must hold: the reserved path, the reserved name prefix, and a
        trust policy whose Allow statements admit nothing but AssumeRoleWithSAML
        from the AWSSSO_*_DO_NOT_DELETE SAML provider. A look-alike that fails
        any of them is evaluated like every other role.
        """
        if not str(role.get('Path', '')).startswith(cls.IDENTITY_CENTER_ROLE_PATH):
            return False
        if not str(role.get('RoleName', '')).startswith(cls.IDENTITY_CENTER_ROLE_PREFIX):
            return False
        doc = role.get('AssumeRolePolicyDocument')
        if isinstance(doc, str):
            try:
                doc = json.loads(unquote(doc))
            except ValueError:
                return False
        statements = doc.get('Statement') if isinstance(doc, dict) else None
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list) or not statements:
            return False
        allows = 0
        for statement in statements:
            if not isinstance(statement, dict):
                return False
            if statement.get('Effect') == 'Deny':
                continue
            if statement.get('Effect') != 'Allow' or 'NotPrincipal' in statement or 'NotAction' in statement:
                return False
            principal = statement.get('Principal')
            if not isinstance(principal, dict) or set(principal) != {'Federated'}:
                return False
            providers = principal['Federated']
            providers = [providers] if isinstance(providers, str) else providers
            if not isinstance(providers, list) or not providers or not all(
                    isinstance(p, str) and cls.IDENTITY_CENTER_SAML_PROVIDER.match(p) for p in providers):
                return False
            actions = statement.get('Action')
            actions = [actions] if isinstance(actions, str) else actions
            if (not isinstance(actions, list) or 'sts:AssumeRoleWithSAML' not in actions
                    or not set(actions) <= cls.IDENTITY_CENTER_TRUST_ACTIONS):
                return False
            allows += 1
        return allows > 0
    MAXROLENOTUSEDDAYS = 14
    def __init__(self, role, iamClient, authDetails=None, policyDocumentMap=None, roleLastUsedCache=None):
        super().__init__()
        self.role = role
        self.iamClient = iamClient
        self._configPrefix = 'iam::role::'
        self._authDetails = authDetails
        self._policyDocumentMap = policyDocumentMap or {}
        self._roleLastUsedCache = roleLastUsedCache

        self._resourceName = self.role['RoleName']

        self.init()
        self._enrichRoleDetail()

    def _enrichRoleDetail(self):
        """Ensure RoleLastUsed is populated, using prefetched data, a persistent
        cross-run cache, or the get_role() API as a last resort."""
        if 'RoleLastUsed' in self.role:
            return

        # A role younger than MAXROLENOTUSEDDAYS can't trigger the age-based
        # unusedRole flag regardless of RoleLastUsed, so there's nothing this
        # call could change for it - skip it and the cache entirely.
        roleAgeDays = (datetime.datetime.today().date() - self.role['CreateDate'].date()).days
        if roleAgeDays <= self.MAXROLENOTUSEDDAYS:
            self.role['RoleLastUsed'] = {}
            return

        roleName = self.role['RoleName']
        if self._roleLastUsedCache is not None and roleName in self._roleLastUsedCache:
            self.role['RoleLastUsed'] = self._roleLastUsedCache[roleName]
            # Disclose that the idle-role verdict uses a cached (up to 24 h old) answer.
            self.addII('roleLastUsedSource', 'cache')
            return

        # Cache miss / no cache - fall back to the API.
        result = self.iamClient.get_role(RoleName=roleName)
        roleLastUsed = result.get('Role', {}).get('RoleLastUsed', {})
        self.role['RoleLastUsed'] = roleLastUsed

        if self._roleLastUsedCache is not None:
            self._roleLastUsedCache[roleName] = roleLastUsed
        
    def _checkRoleOldAge(self):
        now = datetime.datetime.today().date()
        
        if not self.role['RoleLastUsed'] or not self.role['RoleLastUsed'].get('LastUsedDate'):
            cdate = self.role['CreateDate'].date()
            diff = now - cdate
            days = diff.days
            
            if days > self.MAXROLENOTUSEDDAYS:
                self.results['unusedRole'] = [-1, "<b>{}</b> days passed".format(days)]
                
            return
        
        lastDate = self.role['RoleLastUsed']['LastUsedDate'].date()
        diff = now - lastDate
        days = diff.days
        
        if days > 30:
            self.results['unusedRole'] = [-1, "{} days".format(days)]
    
    def _checkLongSessionDuration(self):
        # Identity Center roles are reported by Iam.py as a coverage gap instead:
        # flagging their fixed 12 hours would be a finding nobody can fix in IAM.
        if self.isIdentityCenterRole(self.role):
            return
        # Unknown is not "default": raising records the check as not evaluated.
        if 'MaxSessionDuration' not in self.role:
            raise RuntimeError('MaxSessionDuration unknown for role {}'.format(self.role.get('RoleName')))
        if self.role['MaxSessionDuration'] > self.MAXSESSIONDURATION:
            self.results['roleLongSession'] = [-1, self.role['MaxSessionDuration']]
            
    def _checkRolePolicy(self):
        role = self.role['RoleName']
        
        # Use prefetched data if available
        if 'AttachedManagedPolicies' in self.role:
            policies = self.role['AttachedManagedPolicies']
            self.evaluateManagePolicy(policies, self._policyDocumentMap)
            
            inlinePolicies = self.role.get('RolePolicyList', [])
            if inlinePolicies:
                self.evaluateInlinePolicyFromDocs(inlinePolicies)
        else:
            # Fallback to API calls
            resp = self.iamClient.list_attached_role_policies(RoleName=role)
            policies = resp.get('AttachedPolicies')
            self.evaluateManagePolicy(policies)
            
            resp = self.iamClient.list_role_policies(RoleName=role)
            inlinePolicies = resp.get('PolicyNames')
            self.evaluateInlinePolicy(inlinePolicies, role, 'role')
