"""Exceptions (design 7): accepted risks that suppress findings in every plan."""

import re
import uuid
from datetime import timedelta

from .common import ACCOUNT_PATTERN, iso, parse_iso, utc_now

SERVICE_PATTERN = re.compile(r'^[a-z0-9]{1,40}$')
CHECK_PATTERN = re.compile(r'^[A-Za-z0-9_.-]{1,128}$')
RESOURCE_MAX = 1024
MAX_DURATION = timedelta(days=366)
STATUSES = ('pending', 'active', 'rejected', 'expired')
WARN_DAYS = 7


class InvalidException(ValueError):
    pass


SSO_SESSION_PATTERN = re.compile(r'^arn:aws[a-z-]*:sts::\d{12}:assumed-role/AWSReservedSSO_[A-Za-z0-9+=,.@_-]+_[0-9a-f]{16}/(.+)$')


def idc_user_name(principal_arn):
    """User name from an Identity Center session ARN (design 6.3), None for any other principal."""
    match = SSO_SESSION_PATTERN.fullmatch(principal_arn or '')
    return match.group(1) if match else None


def new_exception(account_id, service, check_id, reason, expires_at, requested_by, resource_id=None, now=None,
                  requested_by_idc_user=None):
    now = now or utc_now()
    if not isinstance(account_id, str) or ACCOUNT_PATTERN.fullmatch(account_id) is None:
        raise InvalidException('account_id must be 12 digits')
    if not isinstance(service, str) or SERVICE_PATTERN.fullmatch(service) is None:
        raise InvalidException('service is invalid')
    if not isinstance(check_id, str) or CHECK_PATTERN.fullmatch(check_id) is None:
        raise InvalidException('check_id is invalid')
    if resource_id is not None and (not isinstance(resource_id, str) or not resource_id
                                    or len(resource_id) > RESOURCE_MAX):
        raise InvalidException('resource_id must be a non-empty string')
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
        raise InvalidException('reason is required (at most 1000 characters)')
    expires = parse_iso(expires_at) if isinstance(expires_at, str) else expires_at
    if expires is None or expires <= now:
        raise InvalidException('expires_at must be in the future')
    if expires - now > MAX_DURATION:
        raise InvalidException('expires_at must be at most one year away')
    item = {
        'exception_id': 'exc-' + uuid.uuid4().hex[:12],
        'account_id': account_id,
        'service': service,
        'check_id': check_id,
        'reason': reason.strip(),
        'requested_by': requested_by,
        'requested_at': iso(now),
        'status': 'pending',
        'expires_at': iso(expires),
    }
    if resource_id:
        item['resource_id'] = resource_id
    if requested_by_idc_user:
        item['requested_by_idc_user'] = requested_by_idc_user
    return item


def decide(item, approver, approve=True, now=None, approver_idc_user=None):
    """Approve or reject a pending exception (design 6.3 two-person rule).

    The approver must differ from the requester both as a string (IAM ARN or
    ``portal:<UserId>``) and as a canonical Identity Store ``UserId``. An approval
    fails closed when either canonical identity is missing; a rejection does not.
    """
    if item.get('status') != 'pending':
        raise InvalidException('only a pending exception can be decided (status {})'.format(item.get('status')))
    if not approver or approver == item.get('requested_by'):
        raise InvalidException('the approver must be a different IAM principal from the requester')
    requester_idc_user = item.get('requested_by_idc_user')
    if approve and (not requester_idc_user or not approver_idc_user):
        raise InvalidException('approval needs the canonical Identity Center user of both the requester and '
                               'the approver (sign in through IAM Identity Center)')
    if requester_idc_user and approver_idc_user and requester_idc_user == approver_idc_user:
        raise InvalidException('the approver must be a different person from the requester')
    now = now or utc_now()
    if approve and parse_iso(item['expires_at']) <= now:
        raise InvalidException('the exception has already expired')
    decided = dict(item)
    decided.update({'status': 'active' if approve else 'rejected', 'approved_by': approver,
                    'decided_at': iso(now)})
    if approver_idc_user:
        decided['approved_by_idc_user'] = approver_idc_user
    return decided


def is_effective(item, now=None):
    now = now or utc_now()
    return item.get('status') == 'active' and parse_iso(item.get('expires_at')) > now


def suppressions_for_account(items, account_id, now=None):
    """The scanner suppressions.json for one account (design 4.2 step 4).

    The scanner ignores accounts and Regions when it matches, so each account
    gets only its own exceptions. ``description`` carries the exception ID
    (SuppressionsManager rejects unknown keys).
    """
    entries = []
    for item in sorted(items, key=lambda value: value['exception_id']):
        if item.get('account_id') != account_id or not is_effective(item, now):
            continue
        entry = {'service': item['service'], 'rule': item['check_id'],
                 'reason': item.get('reason') or 'exception', 'description': item['exception_id']}
        if item.get('resource_id'):
            entry['resource_id'] = [item['resource_id']]
        entries.append(entry)
    return {'suppressions': entries}


def expiry_events(items, now=None):
    """(to_expire, warn_7d, warn_today) lists for the watchdog."""
    now = now or utc_now()
    to_expire, warn_7d, warn_today = [], [], []
    for item in items:
        if item.get('status') != 'active':
            continue
        expires = parse_iso(item.get('expires_at'))
        if expires <= now:
            to_expire.append(item)
            continue
        remaining = expires - now
        if remaining <= timedelta(days=1):
            warn_today.append(item)
        elif remaining <= timedelta(days=WARN_DAYS):
            warn_7d.append(item)
    return to_expire, warn_7d, warn_today
