"""Signed, opaque paging cursors (design 4.2).

A cursor is ``base64url(JSON{v, kid, exp, q, k}) + '.' + base64url(HMAC-SHA256)``:
``v`` format version, ``kid`` key ID, ``exp`` expiry (15 minutes after issue), ``q`` hash of the tool name and
its normalized parameters (cursor and limit left out), ``k`` the position (a DynamoDB key or an offset).
The key comes from Secrets Manager (``AWSCURRENT`` and ``AWSPREVIOUS`` are both accepted, selected by ``kid``,
cached five minutes). Without a key the server does not start; there is no default key. The cursor is not
bound to a caller: the server does not know who calls (design 3.3), and ``k`` only holds keys the caller can
query anyway.
"""

import base64
import hashlib
import hmac
import json
import time

from common import ToolFailure

CURSOR_VERSION = 1
CURSOR_TTL_SECONDS = 15 * 60
KEY_CACHE_SECONDS = 5 * 60


class CursorKeyUnavailable(RuntimeError):
    pass


def key_id(secret):
    """Stable ID of a key version: the first 8 hex characters of its SHA-256."""
    return hashlib.sha256(secret).hexdigest()[:8]


class StaticKeys:
    """Key provider for tests: fixed ``{kid: key}`` and the current kid."""

    def __init__(self, *secrets):
        self.keys = {key_id(secret): secret for secret in secrets}
        self.current = key_id(secrets[0]) if secrets else None

    def load(self):
        if not self.keys:
            raise CursorKeyUnavailable('no cursor key')
        return self.current, self.keys


class SecretsManagerKeys:
    """Reads ``AWSCURRENT`` and ``AWSPREVIOUS`` of the cursor secret, cached for five minutes."""

    def __init__(self, secret_id, client=None, clock=time.monotonic):
        self.secret_id = secret_id
        self.client = client
        self.clock = clock
        self._loaded_at = None
        self._value = None

    def load(self):
        now = self.clock()
        if self._value is not None and now - self._loaded_at < KEY_CACHE_SECONDS:
            return self._value
        try:
            client = self.client
            if client is None:
                import boto3
                client = self.client = boto3.client('secretsmanager')
            keys, current = {}, None
            for stage in ('AWSCURRENT', 'AWSPREVIOUS'):
                try:
                    response = client.get_secret_value(SecretId=self.secret_id, VersionStage=stage)
                except Exception as error:
                    code = getattr(error, 'response', {}).get('Error', {}).get('Code')
                    if stage == 'AWSPREVIOUS' and code == 'ResourceNotFoundException':
                        continue  # no rotation yet
                    raise
                secret = (response.get('SecretString') or '').encode('utf-8')
                if not secret:
                    raise CursorKeyUnavailable('the cursor secret is empty')
                keys[key_id(secret)] = secret
                if stage == 'AWSCURRENT':
                    current = key_id(secret)
        except CursorKeyUnavailable:
            raise
        except Exception as error:
            if self._value is not None:
                return self._value  # keep serving with the last good keys until the cache is refreshed
            raise CursorKeyUnavailable('cursor key unavailable: {}'.format(type(error).__name__))
        self._value = (current, keys)
        self._loaded_at = now
        return self._value


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def query_hash(tool, params):
    """Hash of the tool and its parameters, without ``cursor`` and ``limit``."""
    canonical = {k: v for k, v in sorted((params or {}).items()) if k not in ('cursor', 'limit') and v is not None}
    return hashlib.sha256(json.dumps([tool, canonical], sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True).encode('utf-8')).hexdigest()[:32]


class CursorCodec:
    def __init__(self, keys, clock=time.time):
        self.keys = keys
        self.clock = clock

    def ensure_ready(self):
        self.keys.load()

    def encode(self, tool, params, position):
        kid, keys = self.keys.load()
        body = _b64(json.dumps({'v': CURSOR_VERSION, 'kid': kid, 'exp': int(self.clock()) + CURSOR_TTL_SECONDS,
                                'q': query_hash(tool, params), 'k': position},
                               sort_keys=True, separators=(',', ':')).encode('utf-8'))
        signature = hmac.new(keys[kid], body.encode('ascii'), hashlib.sha256).digest()
        return body + '.' + _b64(signature)

    def decode(self, token, tool, params):
        """The position inside ``token``; raises ToolFailure for a bad, expired, foreign or tampered cursor."""
        try:
            body, signature = token.split('.')
            payload = json.loads(_unb64(body))
            kid = payload['kid']
        except Exception:
            raise ToolFailure('invalid cursor')
        _, keys = self.keys.load()
        if kid not in keys:
            raise ToolFailure('invalid cursor (unknown key)')
        expected = hmac.new(keys[kid], body.encode('ascii'), hashlib.sha256).digest()
        try:
            given = _unb64(signature)
        except Exception:
            raise ToolFailure('invalid cursor')
        if not hmac.compare_digest(expected, given):
            raise ToolFailure('invalid cursor (bad signature)')
        if payload.get('v') != CURSOR_VERSION:
            raise ToolFailure('invalid cursor (version)')
        if int(payload.get('exp', 0)) < self.clock():
            raise ToolFailure('cursor expired; repeat the query without a cursor')
        if payload.get('q') != query_hash(tool, params):
            raise ToolFailure('cursor does not belong to this query')
        return payload['k']
