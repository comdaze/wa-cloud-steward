"""Scan plan validation (design 4.1).

Every field reaches a privileged path (Batch job, Scheduler, SNS, webhooks),
so unknown fields are rejected and every value is checked against a strict
pattern. ``validate_plan`` returns a normalized copy with defaults applied.
"""

import copy
import re

from . import schedule
from .common import ACCOUNT_PATTERN, PLAN_ID_PATTERN, REGION_PATTERN, partition_of_region

ROLE_NAME_PATTERN = re.compile(r'^[A-Za-z0-9_+=,.@-]{1,64}$')
OU_PATTERN = re.compile(r'^(ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}|r-[a-z0-9]{4,32})$')
SERVICE_PATTERN = re.compile(r'^[a-z0-9]{1,40}$')
FRAMEWORK_PATTERN = re.compile(r'^[A-Za-z0-9.-]{1,40}$')
EMAIL_PATTERN = re.compile(r'^[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$')
CHANNEL_PATTERN = re.compile(r'^[A-Za-z0-9_-]{1,64}$')

DEFAULT_ROLE_NAME = 'ServiceScreenerRole'
DEFAULT_SCHEDULE = {'expression': 'rate(14 days)', 'timezone': 'Asia/Shanghai'}
DEFAULT_ACCOUNT_TIMEOUT_HOURS = 3
MAX_ACCOUNT_TIMEOUT_HOURS = 12
MAX_ACCOUNTS_IN_PLAN = 1000

TOP_KEYS = {'plan_id', 'revision', 'enabled', 'target', 'regions', 'services', 'frameworks',
            'schedule', 'account_timeout_hours', 'notifications', 'description'}
TARGET_KEYS = {'type', 'organizational_units', 'include_accounts', 'exclude_accounts', 'role_name',
               'include_management_account', 'accounts'}
SCHEDULE_KEYS = {'expression', 'timezone'}
NOTIFICATION_KEYS = {'emails', 'webhooks'}


class InvalidPlan(ValueError):
    pass


def _list(value, name, pattern, limit=200):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > limit:
        raise InvalidPlan('{} must be a list of at most {} items'.format(name, limit))
    for item in value:
        if not isinstance(item, str) or pattern.fullmatch(item) is None:
            raise InvalidPlan('{} has an invalid value {!r}'.format(name, item))
    return sorted(set(value))


def _unknown(obj, allowed, name):
    if not isinstance(obj, dict):
        raise InvalidPlan('{} must be an object'.format(name))
    extra = sorted(set(obj) - allowed)
    if extra:
        raise InvalidPlan('unknown field(s) in {}: {}'.format(name, ', '.join(extra)))


def _services(value, name):
    if value in (None, 'DEFAULT', ['DEFAULT']):
        return 'DEFAULT'
    return _list(value, name, SERVICE_PATTERN, limit=100) or 'DEFAULT'


def _frameworks(value):
    if value in (None, 'DEFAULT', ['DEFAULT']):
        return 'DEFAULT'
    return _list(value, 'frameworks', FRAMEWORK_PATTERN, limit=20) or 'DEFAULT'


def validate_plan(plan, deployment_region, allowed_email_domains=(), webhook_exists=None):
    """Return the normalized plan or raise InvalidPlan.

    ``webhook_exists(name) -> bool`` checks that a channel's secret exists;
    None skips the check (unit tests, CLI pre-checks).
    """
    _unknown(plan, TOP_KEYS, 'plan')
    plan = copy.deepcopy(plan)
    plan_id = plan.get('plan_id')
    if not isinstance(plan_id, str) or PLAN_ID_PATTERN.fullmatch(plan_id) is None:
        raise InvalidPlan('plan_id must match {}'.format(PLAN_ID_PATTERN.pattern))
    revision = plan.get('revision', 1)
    if isinstance(revision, bool) or not isinstance(revision, (int, float)) or int(revision) != revision \
            or revision < 1:
        raise InvalidPlan('revision must be a positive integer')
    enabled = plan.get('enabled', True)
    if not isinstance(enabled, bool):
        raise InvalidPlan('enabled must be true or false')
    description = plan.get('description', '')
    if not isinstance(description, str) or len(description) > 500:
        raise InvalidPlan('description must be a string of at most 500 characters')

    target = plan.get('target')
    _unknown(target, TARGET_KEYS, 'target')
    target_type = target.get('type')
    role_name = target.get('role_name', DEFAULT_ROLE_NAME)
    if not isinstance(role_name, str) or ROLE_NAME_PATTERN.fullmatch(role_name) is None:
        raise InvalidPlan('target.role_name is invalid')
    normalized_target = {'type': target_type, 'role_name': role_name}
    if target_type == 'organization':
        if 'accounts' in target:
            raise InvalidPlan('target.accounts is only valid for type "accounts"')
        normalized_target.update({
            'organizational_units': _list(target.get('organizational_units'), 'target.organizational_units',
                                          OU_PATTERN),
            'include_accounts': _list(target.get('include_accounts'), 'target.include_accounts',
                                      ACCOUNT_PATTERN, MAX_ACCOUNTS_IN_PLAN),
            'exclude_accounts': _list(target.get('exclude_accounts'), 'target.exclude_accounts',
                                      ACCOUNT_PATTERN, MAX_ACCOUNTS_IN_PLAN),
        })
        include_management = target.get('include_management_account', True)
        if not isinstance(include_management, bool):
            raise InvalidPlan('target.include_management_account must be true or false')
        normalized_target['include_management_account'] = include_management
    elif target_type == 'accounts':
        extra = sorted(set(target) - {'type', 'accounts', 'role_name'})
        if extra:
            raise InvalidPlan('fields not valid for type "accounts": {}'.format(', '.join(extra)))
        accounts = _list(target.get('accounts'), 'target.accounts', ACCOUNT_PATTERN, MAX_ACCOUNTS_IN_PLAN)
        if not accounts:
            raise InvalidPlan('target.accounts must list at least one account')
        normalized_target['accounts'] = accounts
    else:
        raise InvalidPlan('target.type must be "organization" or "accounts"')

    partition = partition_of_region(deployment_region)
    regions = _list(plan.get('regions'), 'regions', REGION_PATTERN, limit=40)
    if not regions:
        raise InvalidPlan('regions must list at least one Region')
    wrong = [region for region in regions if partition_of_region(region) != partition]
    if wrong:
        raise InvalidPlan('regions {} are not in partition {}'.format(', '.join(wrong), partition))

    sched = plan.get('schedule', DEFAULT_SCHEDULE)
    _unknown(sched, SCHEDULE_KEYS, 'schedule')
    sched = {'expression': sched.get('expression', DEFAULT_SCHEDULE['expression']),
             'timezone': sched.get('timezone', DEFAULT_SCHEDULE['timezone'])}
    if not isinstance(sched['timezone'], str) or len(sched['timezone']) > 64:
        raise InvalidPlan('schedule.timezone is invalid')
    try:
        schedule.validate(sched['expression'], sched['timezone'])
    except schedule.InvalidSchedule as error:
        raise InvalidPlan('schedule: {}'.format(error)) from error

    timeout = plan.get('account_timeout_hours', DEFAULT_ACCOUNT_TIMEOUT_HOURS)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or int(timeout) != timeout \
            or not 1 <= timeout <= MAX_ACCOUNT_TIMEOUT_HOURS:
        raise InvalidPlan('account_timeout_hours must be an integer from 1 to {}'.format(MAX_ACCOUNT_TIMEOUT_HOURS))

    notifications = plan.get('notifications', {}) or {}
    _unknown(notifications, NOTIFICATION_KEYS, 'notifications')
    emails = _list(notifications.get('emails'), 'notifications.emails', EMAIL_PATTERN, limit=20)
    domains = {domain.lower() for domain in allowed_email_domains}
    for email in emails:
        domain = EMAIL_PATTERN.fullmatch(email).group(1).lower()
        if domain not in domains:
            raise InvalidPlan('e-mail domain {} is not in AllowedEmailDomains'.format(domain))
    webhooks = _list(notifications.get('webhooks'), 'notifications.webhooks', CHANNEL_PATTERN, limit=10)
    if webhook_exists is not None:
        missing = [name for name in webhooks if not webhook_exists(name)]
        if missing:
            raise InvalidPlan('webhook channel(s) not found: {}'.format(', '.join(missing)))

    return {
        'plan_id': plan_id,
        'revision': int(revision),
        'enabled': enabled,
        'description': description,
        'target': normalized_target,
        'regions': regions,
        'services': _services(plan.get('services'), 'services'),
        'frameworks': _frameworks(plan.get('frameworks')),
        'schedule': sched,
        'account_timeout_hours': int(timeout),
        'notifications': {'emails': emails, 'webhooks': webhooks},
    }


def select_accounts(plan, discovery, organization_id):
    """Accounts of ``discovery`` (from _org_discovery.discover) this plan scans.

    Returns (selected, errors): selected is a sorted list of
    ``{'account_id', 'ancestors'}``; errors lists accounts the plan names that
    are not ACTIVE members of the organization.
    """
    org = discovery.get('organization') or {}
    if org.get('id') != organization_id:
        raise InvalidPlan('deployment organization {} does not match discovered {}'.format(
            organization_id, org.get('id')))
    members = {account['id']: account for account in discovery.get('accounts') or []}
    target = plan['target']
    errors = []
    if target['type'] == 'accounts':
        wanted = target['accounts']
        for account_id in wanted:
            account = members.get(account_id)
            if account is None:
                errors.append('{} is not in organization {}'.format(account_id, organization_id))
            elif not account.get('active'):
                errors.append('{} is not ACTIVE'.format(account_id))
        chosen = [account_id for account_id in wanted if members.get(account_id, {}).get('active')]
    else:
        chosen = []
        ous = set(target.get('organizational_units') or [])
        include = set(target.get('include_accounts') or [])
        exclude = set(target.get('exclude_accounts') or [])
        for account_id, account in members.items():
            if not account.get('active') or account_id in exclude:
                continue
            if account_id == org.get('management_account_id') and not target.get('include_management_account'):
                continue
            ancestors = set(account.get('ancestors') or [])
            if (not ous and not include) or account_id in include or (ous & ancestors):
                chosen.append(account_id)
        for account_id in sorted(include):
            if account_id not in members:
                errors.append('{} is not in organization {}'.format(account_id, organization_id))
    selected = [{'account_id': account_id, 'ancestors': list((members.get(account_id) or {}).get('ancestors') or [])}
                for account_id in sorted(set(chosen))]
    return selected, errors


def plan_covers(plan, account_id, ancestors, management_account_id=None):
    """Whether an enabled plan's target includes an account (for 5.5 scope changes)."""
    if not plan.get('enabled', True):
        return False
    target = plan['target']
    if target['type'] == 'accounts':
        return account_id in target['accounts']
    if account_id in (target.get('exclude_accounts') or []):
        return False
    if management_account_id and account_id == management_account_id \
            and not target.get('include_management_account', True):
        return False
    ous = set(target.get('organizational_units') or [])
    include = set(target.get('include_accounts') or [])
    return (not ous and not include) or account_id in include or bool(ous & set(ancestors or []))


def coverage(plans, account_id, ancestors, management_account_id=None):
    """(regions, services) the enabled plans cover for an account.

    services is the string 'ALL' when any covering plan uses DEFAULT: the
    default list is defined by the scanner, so DEFAULT never marks a service
    out of scope.
    """
    regions, services = set(), set()
    for plan in plans:
        if not plan_covers(plan, account_id, ancestors, management_account_id):
            continue
        regions.update(plan['regions'])
        if plan['services'] == 'DEFAULT' or services == 'ALL':
            services = 'ALL'
        else:
            services.update(plan['services'])
    return regions, services


def batch_services_arg(plan):
    return None if plan['services'] == 'DEFAULT' else ','.join(plan['services'])


def batch_frameworks_arg(plan):
    return None if plan['frameworks'] == 'DEFAULT' else ','.join(plan['frameworks'])
