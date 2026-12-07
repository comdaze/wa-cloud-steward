"""Identity Store lookups, role mapping and the permission matrix (design 4.2, 4.4)."""

from .config import ROLES

PERMISSIONS = {
    'view': ('viewer', 'operator', 'approver', 'admin'),
    'export': ('viewer', 'operator', 'approver', 'admin'),
    'scan_log': ('operator',),
    'plans_write': ('operator',),
    'runs_trigger': ('operator',),
    'exceptions_submit': ('operator',),
    'exceptions_decide': ('approver',),
    'audit_view': ('approver', 'admin'),
    'settings_write': ('admin',),
}


def permissions_for(roles):
    return sorted(name for name, allowed in PERMISSIONS.items() if set(allowed) & set(roles))


class IdentityError(Exception):
    """Identity Store call failed (error, throttling, timeout): callers fail closed."""


class UnknownUser(IdentityError):
    pass


class IdentityDirectory:
    def __init__(self, client, identity_store_id):
        self.client = client
        self.store_id = identity_store_id

    def user_id(self, user_name):
        try:
            return self.client.get_user_id(IdentityStoreId=self.store_id, AlternateIdentifier={
                'UniqueAttribute': {'AttributePath': 'userName', 'AttributeValue': user_name}})['UserId']
        except Exception as error:
            if getattr(error, 'response', {}).get('Error', {}).get('Code') == 'ResourceNotFoundException':
                raise UnknownUser(user_name)
            raise IdentityError(type(error).__name__)

    def group_ids(self, user_id):
        try:
            groups, token = [], None
            while True:
                kwargs = {'IdentityStoreId': self.store_id, 'MemberId': {'UserId': user_id}}
                if token:
                    kwargs['NextToken'] = token
                response = self.client.list_group_memberships_for_member(**kwargs)
                groups.extend(item['GroupId'] for item in response.get('GroupMemberships', []))
                token = response.get('NextToken')
                if not token:
                    return groups
        except Exception as error:
            raise IdentityError(type(error).__name__)

    def group_name(self, group_id):
        try:
            return self.client.describe_group(IdentityStoreId=self.store_id, GroupId=group_id).get('DisplayName', group_id)
        except Exception:
            return group_id


def roles_from_groups(group_ids, mapping):
    """Union of the mapped roles; any role implies viewer (design 4.2). Empty = no access."""
    groups = set(group_ids)
    roles = {role for role in ROLES if groups & set(mapping.get(role) or [])}
    if roles:
        roles.add('viewer')
    return [role for role in ROLES if role in roles]


class MappingStore:
    """Role mapping in the Settings table (key ``role_mapping``)."""

    KEY = 'role_mapping'

    def __init__(self, table, initial, override=False):
        self.table = table
        self.initial = {role: list(initial.get(role) or []) for role in ROLES}
        self.override = override

    def get(self):
        if self.override:
            return dict(self.initial)
        item = self.table.get_item(Key={'key': self.KEY}, ConsistentRead=True).get('Item')
        if item:
            return {role: list(item.get(role) or []) for role in ROLES}
        # First use: the deployment parameters become the stored mapping, once.
        try:
            self.table.put_item(Item=dict(self.initial, key=self.KEY), ConditionExpression='attribute_not_exists(#k)',
                                ExpressionAttributeNames={'#k': 'key'})
        except Exception as error:
            if getattr(error, 'response', {}).get('Error', {}).get('Code') != 'ConditionalCheckFailedException':
                raise
        return dict(self.initial)

    def item_for(self, mapping):
        return dict({role: sorted(set(mapping.get(role) or [])) for role in ROLES}, key=self.KEY)
