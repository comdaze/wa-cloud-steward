"""Signed, expiring, query-bound pagination cursors (as phase 2 4.2)."""

import base64
import hashlib
import hmac
import json
import time

TTL_SECONDS = 15 * 60


class BadCursor(ValueError):
    pass


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def query_hash(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode('utf-8')).hexdigest()[:32]


class CursorCodec:
    def __init__(self, key, clock=time.time):
        self.key = key if isinstance(key, bytes) else key.encode('utf-8')
        self.clock = clock

    def _sign(self, body):
        return hmac.new(self.key, body.encode('ascii'), hashlib.sha256).hexdigest()

    def encode(self, position, query):
        if position is None:
            return None
        body = _b64(json.dumps({'v': 1, 'exp': int(self.clock()) + TTL_SECONDS, 'q': query, 'k': position},
                               sort_keys=True, default=str).encode('utf-8'))
        return body + '.' + self._sign(body)

    def decode(self, cursor, query):
        if not cursor:
            return None
        try:
            body, signature = cursor.split('.')
            if not hmac.compare_digest(signature, self._sign(body)):
                raise BadCursor('bad signature')
            data = json.loads(_unb64(body))
        except BadCursor:
            raise
        except Exception:
            raise BadCursor('malformed cursor')
        if data.get('v') != 1 or data.get('exp', 0) < self.clock() or data.get('q') != query:
            raise BadCursor('cursor expired or for another query')
        return data['k']
