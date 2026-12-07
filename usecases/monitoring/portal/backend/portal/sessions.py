"""Server-side sessions, SAML login state and assertion replay markers (design 3.2, 4.1, 4.3).

All rows live in the Sessions table (pk). Cookies carry random values; the table keeps only
their SHA-256. Expiry is checked in code; DynamoDB TTL only cleans up.
"""

import hashlib
import hmac
import secrets
from datetime import timedelta

from .audit_core import iso, parse_iso, to_plain, utc_now

AUTHN_TTL = timedelta(minutes=10)
ASSERTION_TTL = timedelta(minutes=10)
TOUCH_INTERVAL = timedelta(seconds=60)


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def new_token():
    return secrets.token_urlsafe(32)


def _failed(error):
    return getattr(error, 'response', {}).get('Error', {}).get('Code') == 'ConditionalCheckFailedException'


class SessionStore:
    def __init__(self, table, idle_minutes, absolute_minutes, clock=utc_now):
        self.table = table
        self.idle = timedelta(minutes=idle_minutes)
        self.absolute = timedelta(minutes=absolute_minutes)
        self.clock = clock

    # ---- sessions ----
    def create(self, user_id, user_name, display_name, roles, group_ids):
        session_id = new_token()
        now = self.clock()
        csrf = new_token()
        self.table.put_item(Item={
            'pk': 'SESS#' + digest(session_id), 'user_id': user_id, 'user_name': user_name, 'display_name': display_name,
            'roles': list(roles), 'group_ids': list(group_ids), 'csrf_token': csrf, 'created_at': iso(now),
            'last_access': iso(now), 'roles_checked_at': iso(now), 'expires_at': iso(now + self.absolute),
            'ttl': int((now + self.absolute + timedelta(days=2)).timestamp())})
        return session_id, csrf

    def get(self, session_id):
        """(session, None), (None, 'missing') or (old session, 'expired')."""
        if not session_id:
            return None, 'missing'
        item = self.table.get_item(Key={'pk': 'SESS#' + digest(session_id)}, ConsistentRead=True).get('Item')
        if not item:
            return None, 'missing'
        item = to_plain(item)
        now = self.clock()
        if now >= parse_iso(item['expires_at']) or now - parse_iso(item['last_access']) >= self.idle:
            self.delete(session_id)
            return item, 'expired'
        item['session_id'] = session_id
        return item, None

    def touch(self, session):
        """last_access is written at most once per minute (conditional update)."""
        now = self.clock()
        if now - parse_iso(session['last_access']) < TOUCH_INTERVAL:
            return
        try:
            self.table.update_item(
                Key={'pk': 'SESS#' + digest(session['session_id'])}, UpdateExpression='SET last_access = :n',
                ConditionExpression='attribute_exists(pk) AND last_access = :o',
                ExpressionAttributeValues={':n': iso(now), ':o': session['last_access']})
            session['last_access'] = iso(now)
        except Exception as error:
            if not _failed(error):
                raise

    def update_roles(self, session, roles, group_ids):
        now = iso(self.clock())
        self.table.update_item(
            Key={'pk': 'SESS#' + digest(session['session_id'])},
            UpdateExpression='SET #r = :r, group_ids = :g, roles_checked_at = :c',
            ExpressionAttributeNames={'#r': 'roles'},
            ExpressionAttributeValues={':r': list(roles), ':g': list(group_ids), ':c': now})
        session.update(roles=list(roles), group_ids=list(group_ids), roles_checked_at=now)

    def delete(self, session_id):
        self.table.delete_item(Key={'pk': 'SESS#' + digest(session_id)})

    # ---- login state ----
    def put_authn(self, request_id, next_path, binding):
        now = self.clock()
        self.table.put_item(Item={
            'pk': 'AUTHN#' + request_id, 'next': next_path, 'binding': digest(binding),
            'expires_at': iso(now + AUTHN_TTL), 'ttl': int((now + AUTHN_TTL + timedelta(hours=1)).timestamp())})

    def consume_authn(self, request_id, binding):
        """Delete the login state exactly once; returns it, or None when missing, used, expired or unbound."""
        try:
            old = self.table.delete_item(Key={'pk': 'AUTHN#' + request_id}, ConditionExpression='attribute_exists(pk)',
                                         ReturnValues='ALL_OLD').get('Attributes')
        except Exception as error:
            if _failed(error):
                return None
            raise
        if not old or self.clock() >= parse_iso(old['expires_at']):
            return None
        if not binding or not hmac.compare_digest(old['binding'], digest(binding)):
            return None
        return to_plain(old)

    def mark_assertion(self, assertion_id):
        """True the first time an assertion ID is seen."""
        now = self.clock()
        try:
            self.table.put_item(Item={'pk': 'ASRT#' + assertion_id, 'ttl': int((now + ASSERTION_TTL).timestamp())},
                                ConditionExpression='attribute_not_exists(pk)')
            return True
        except Exception as error:
            if _failed(error):
                return False
            raise
