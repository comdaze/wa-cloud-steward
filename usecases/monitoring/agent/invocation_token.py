"""Invocation token (design 3.1): ES256 JWT issued by the portal backend, verified by the agent Runtime.

Portal side: ``issue_token(signer, ...)``. Runtime side: ``verify_token(token, payload, public_key=...)``.
The signer is injectable: ``KmsSigner`` (KMS ECC_NIST_P256, SIGN_VERIFY) in production, ``LocalEcSigner`` in tests.
The Runtime only needs the public key (``kms:GetPublicKey``) and verifies in-process.

Both sides must hash the request with ``request_digest`` so the token cannot be moved to another request.
"""

import base64
import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Callable, List, Optional, Protocol, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ISSUER = 'service-screener-monitor-portal'
MAX_LIFETIME_SECONDS = 300
CLOCK_SKEW_SECONDS = 5
MODES = ('qa', 'proposal', 'selftest')
# Portal role names are an assumption about phase 3 (viewer < operator < approver < admin).
ROLES = ('viewer', 'operator', 'approver', 'admin')
# mode -> roles of which at least one is required (design 3.1, 3.3).
MODE_ROLES = {'qa': ROLES, 'proposal': ('operator', 'admin'), 'selftest': ('admin',)}
# The request fields covered by req_sha256. The token itself and the selftest API key are never covered.
BOUND_FIELDS = ('messages', 'context', 'model', 'locale')
SELFTEST_MODEL_FIELDS = ('base_url', 'model_id')


class TokenError(Exception):
    """Verification failed. ``code`` is safe to log; the Runtime answers 403 and never calls the model."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class Signer(Protocol):
    def sign(self, message: bytes) -> bytes:
        """Return the raw 64-byte r||s ECDSA P-256 / SHA-256 signature of ``message``."""


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def canonical_json(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def request_digest(payload: dict, mode: str) -> str:
    """SHA-256 of the canonical request (design 3.1). Selftest covers only base_url and model id."""
    if mode == 'selftest':
        model = payload.get('model') or {}
        bound = {'model': {k: model.get(k) for k in SELFTEST_MODEL_FIELDS}}
    else:
        bound = {k: payload.get(k) for k in BOUND_FIELDS if k in payload}
    return hashlib.sha256(canonical_json(bound)).hexdigest()


def _raw_from_der(der: bytes) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')


class LocalEcSigner:
    """Test signer holding a P-256 key in memory."""

    def __init__(self, private_key: Optional[ec.EllipticCurvePrivateKey] = None):
        self.private_key = private_key or ec.generate_private_key(ec.SECP256R1())

    def sign(self, message: bytes) -> bytes:
        return _raw_from_der(self.private_key.sign(message, ec.ECDSA(hashes.SHA256())))

    def public_key_der(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class KmsSigner:
    """Production signer: KMS asymmetric key (ECC_NIST_P256, SIGN_VERIFY). Needs ``kms:Sign`` on that key."""

    def __init__(self, key_id: str, client=None):
        import boto3
        self.key_id = key_id
        self.client = client or boto3.client('kms')

    def sign(self, message: bytes) -> bytes:
        response = self.client.sign(KeyId=self.key_id, Message=message, MessageType='RAW',
                                    SigningAlgorithm='ECDSA_SHA_256')
        return _raw_from_der(response['Signature'])


def load_public_key(der: bytes) -> ec.EllipticCurvePublicKey:
    key = serialization.load_der_public_key(der)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('the invocation token key must be ECC_NIST_P256')
    return key


class KmsPublicKey:
    """Runtime side: fetch the public key once (``kms:GetPublicKey``) and cache it for the process."""

    def __init__(self, key_id: str, client=None):
        import boto3
        self.key_id = key_id
        self.client = client or boto3.client('kms')
        self._key = None

    def get(self) -> ec.EllipticCurvePublicKey:
        if self._key is None:
            self._key = load_public_key(self.client.get_public_key(KeyId=self.key_id)['PublicKey'])
        return self._key


def issue_token(signer: Signer, *, audience: str, subject: str, roles: Sequence[str], mode: str,
                conversation_id: str, payload: dict, lifetime_seconds: int = MAX_LIFETIME_SECONDS,
                now: Optional[float] = None, jti: Optional[str] = None) -> str:
    """Portal side. ``payload`` is the request body without the token; ``subject`` is ``portal:<IdC user id>``."""
    if mode not in MODES:
        raise ValueError('unknown mode')
    if not 0 < lifetime_seconds <= MAX_LIFETIME_SECONDS:
        raise ValueError('lifetime must be 1..{} seconds'.format(MAX_LIFETIME_SECONDS))
    if not roles or any(role not in ROLES for role in roles):
        raise ValueError('roles must be a non-empty subset of {}'.format(ROLES))
    issued = int(time.time() if now is None else now)
    claims = {
        'iss': ISSUER, 'aud': audience, 'sub': subject, 'roles': sorted(set(roles)), 'mode': mode,
        'conv': conversation_id, 'req_sha256': request_digest(payload, mode),
        'iat': issued, 'exp': issued + lifetime_seconds, 'jti': jti or uuid.uuid4().hex,
    }
    header = {'alg': 'ES256', 'typ': 'JWT'}
    signing_input = _b64e(canonical_json(header)) + '.' + _b64e(canonical_json(claims))
    signature = signer.sign(signing_input.encode('ascii'))
    if len(signature) != 64:
        raise ValueError('signer must return raw r||s')
    return signing_input + '.' + _b64e(signature)


@dataclass(frozen=True)
class Claims:
    sub: str
    roles: List[str]
    mode: str
    conv: str
    jti: str
    exp: int
    iat: int


def verify_token(token, payload: dict, *, public_key: ec.EllipticCurvePublicKey, audience: str,
                 now: Optional[float] = None) -> Claims:
    """Runtime side. Raises ``TokenError``; any failure means 403 and no model call."""
    if not isinstance(token, str) or token.count('.') != 2:
        raise TokenError('malformed')
    header_b64, claims_b64, signature_b64 = token.split('.')
    try:
        header = json.loads(_b64d(header_b64))
        claims = json.loads(_b64d(claims_b64))
        signature = _b64d(signature_b64)
    except (ValueError, TypeError):
        raise TokenError('malformed')
    if not isinstance(header, dict) or header.get('alg') != 'ES256' or not isinstance(claims, dict):
        raise TokenError('bad_algorithm')
    if len(signature) != 64:
        raise TokenError('bad_signature')
    der = encode_dss_signature(int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big'))
    try:
        public_key.verify(der, (header_b64 + '.' + claims_b64).encode('ascii'), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise TokenError('bad_signature')
    current = time.time() if now is None else now
    try:
        exp, iat = int(claims['exp']), int(claims['iat'])
        mode, roles, sub, conv, jti = claims['mode'], claims['roles'], claims['sub'], claims['conv'], claims['jti']
    except (KeyError, TypeError, ValueError):
        raise TokenError('missing_claim')
    if claims.get('iss') != ISSUER:
        raise TokenError('bad_issuer')
    if claims.get('aud') != audience:
        raise TokenError('bad_audience')
    if exp <= current - CLOCK_SKEW_SECONDS:
        raise TokenError('expired')
    if iat > current + CLOCK_SKEW_SECONDS or exp - iat > MAX_LIFETIME_SECONDS:
        raise TokenError('bad_lifetime')
    if mode not in MODES:
        raise TokenError('bad_mode')
    if (not isinstance(roles, list) or not roles or any(role not in ROLES for role in roles)
            or not all(isinstance(v, str) and v for v in (sub, conv, jti))):
        raise TokenError('bad_claims')
    if not set(roles) & set(MODE_ROLES[mode]):
        raise TokenError('role_mode_mismatch')
    if claims.get('req_sha256') != request_digest(payload, mode):
        raise TokenError('request_mismatch')
    return Claims(sub=sub, roles=list(roles), mode=mode, conv=conv, jti=jti, exp=exp, iat=iat)


def verifier_for(public_key_provider: Callable[[], ec.EllipticCurvePublicKey], audience: str):
    """Bind the Runtime's key provider and audience: ``verify(payload) -> Claims`` reading ``payload['token']``."""

    def verify(payload: dict, now: Optional[float] = None) -> Claims:
        return verify_token(payload.get('token'), payload, public_key=public_key_provider(), audience=audience,
                            now=now)
    return verify


__all__ = ['ISSUER', 'MODES', 'ROLES', 'MODE_ROLES', 'Claims', 'TokenError', 'LocalEcSigner', 'KmsSigner',
           'KmsPublicKey', 'issue_token', 'verify_token', 'verifier_for', 'request_digest', 'load_public_key']
