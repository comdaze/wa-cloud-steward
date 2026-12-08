"""SAML 2.0 service provider: SP-initiated only (design 4.1).

shortcut: signature verification uses ``signxml`` (pure Python on lxml/cryptography) instead of the
design's ``python3-saml``/``xmlsec1``, which needs a C toolchain that is not available where this
was built or tested. Claims are read only from the element signxml returns as signed (the
documented defence against signature wrapping). Swap ``SamlProvider.verify`` for python3-saml
when the image toolchain is settled; nothing else depends on the library.
"""

import base64
import re
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import timedelta
from urllib.parse import urlencode

from lxml import etree

from .audit_core import parse_iso, utc_now

NS = {'md': 'urn:oasis:names:tc:SAML:2.0:metadata', 'samlp': 'urn:oasis:names:tc:SAML:2.0:protocol',
      'saml': 'urn:oasis:names:tc:SAML:2.0:assertion', 'ds': 'http://www.w3.org/2000/09/xmldsig#'}
REDIRECT_BINDING = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect'
SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success'
SKEW = timedelta(minutes=2)
MAX_RESPONSE_BYTES = 512 * 1024


class SamlError(Exception):
    """The response is rejected; the message is for the log, never for the user."""


@dataclass
class Claims:
    name_id: str
    assertion_id: str
    in_response_to: str
    email: str = ''
    name: str = ''
    attributes: dict = field(default_factory=dict)


def _parser():
    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False,
                           remove_comments=True)


def parse_xml(data):
    if len(data) > MAX_RESPONSE_BYTES:
        raise SamlError('response too large')
    if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        raise SamlError('DTD not allowed')
    try:
        return etree.fromstring(data, _parser())
    except etree.XMLSyntaxError:
        raise SamlError('malformed XML')


def _pem(b64):
    body = re.sub(r'\s+', '', b64)
    return '-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n'.format(
        '\n'.join(body[i:i + 64] for i in range(0, len(body), 64)))


@dataclass
class IdpMetadata:
    entity_id: str
    sso_url: str
    certificates: list

    @classmethod
    def parse(cls, xml_bytes):
        root = parse_xml(xml_bytes)
        descriptor = root if root.tag.endswith('EntityDescriptor') else root.find('.//md:EntityDescriptor', NS)
        idp = descriptor.find('md:IDPSSODescriptor', NS) if descriptor is not None else None
        if idp is None:
            raise SamlError('metadata has no IDPSSODescriptor')
        sso = [e for e in idp.findall('md:SingleSignOnService', NS) if e.get('Binding') == REDIRECT_BINDING]
        if not sso:
            raise SamlError('IdP has no HTTP-Redirect SingleSignOnService')
        certs = [_pem(e.text) for key in idp.findall('md:KeyDescriptor', NS) if key.get('use') in (None, 'signing')
                 for e in key.findall('.//ds:X509Certificate', NS) if e.text]
        if not certs:
            raise SamlError('IdP metadata has no signing certificate')
        return cls(descriptor.get('entityID'), sso[0].get('Location'), certs)


class SamlProvider:
    def __init__(self, idp, sp_entity_id, acs_url, clock=utc_now):
        self.idp, self.sp_entity_id, self.acs_url, self.clock = idp, sp_entity_id, acs_url, clock

    def metadata_xml(self):
        return ('<?xml version="1.0"?><md:EntityDescriptor xmlns:md="{md}" entityID="{eid}">'
                '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
                'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
                '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>'
                '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
                'Location="{acs}" index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>'
                ).format(md=NS['md'], eid=self.sp_entity_id, acs=self.acs_url)

    def new_request_id(self):
        return '_' + uuid.uuid4().hex

    def login_redirect(self, request_id):
        """HTTP-Redirect binding URL. RelayState carries only the request ID (design 4.1)."""
        now = self.clock().strftime('%Y-%m-%dT%H:%M:%SZ')
        xml = ('<samlp:AuthnRequest xmlns:samlp="{p}" xmlns:saml="{a}" ID="{id}" Version="2.0" IssueInstant="{now}" '
               'Destination="{dest}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
               'AssertionConsumerServiceURL="{acs}"><saml:Issuer>{sp}</saml:Issuer>'
               '<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>'
               '</samlp:AuthnRequest>').format(p=NS['samlp'], a=NS['saml'], id=request_id, now=now, dest=self.idp.sso_url,
                                              acs=self.acs_url, sp=self.sp_entity_id)
        deflater = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = base64.b64encode(deflater.compress(xml.encode('utf-8')) + deflater.flush()).decode('ascii')
        sep = '&' if '?' in self.idp.sso_url else '?'
        return self.idp.sso_url + sep + urlencode({'SAMLRequest': packed, 'RelayState': request_id})

    # ---- response validation (design 4.1 step 3) ----
    def verify(self, saml_response_b64, expected_request_id):
        """Verify an HTTP-POST response; returns Claims. Raises SamlError on any failure."""
        try:
            data = base64.b64decode(saml_response_b64, validate=False)
        except Exception:
            raise SamlError('bad base64')
        root = parse_xml(data)
        if root.tag != '{%s}Response' % NS['samlp']:
            raise SamlError('not a Response')
        if len(root.findall('saml:Assertion', NS)) != 1 or root.find('.//saml:EncryptedAssertion', NS) is not None:
            raise SamlError('expected exactly one plain assertion')
        signed = self._verify_signature(root)
        assertion = self._assertion_of(signed)
        return self._check(root, assertion, expected_request_id)

    def _verify_signature(self, root):
        """The signed element (a copy), checked against each IdP signing certificate."""
        from signxml import XMLVerifier
        if root.find('ds:Signature', NS) is not None:
            element = root
        else:
            signed = [a for a in root.findall('saml:Assertion', NS) if a.find('ds:Signature', NS) is not None]
            if len(signed) != 1:
                raise SamlError('response is not signed')
            element = signed[0]
        last = None
        for cert in self.idp.certificates:
            try:
                return XMLVerifier().verify(element, x509_cert=cert).signed_xml
            except Exception as error:
                last = error
        raise SamlError('signature check failed: {}'.format(type(last).__name__))

    @staticmethod
    def _assertion_of(signed):
        if signed.tag == '{%s}Assertion' % NS['saml']:
            return signed
        assertions = signed.findall('saml:Assertion', NS)
        if len(assertions) != 1 or signed.find('saml:EncryptedAssertion', NS) is not None:
            raise SamlError('expected exactly one plain assertion')
        return assertions[0]

    def _check(self, outer, assertion, expected_request_id):
        now = self.clock()
        status = outer.find('samlp:Status/samlp:StatusCode', NS)
        if status is None or status.get('Value') != SUCCESS:
            raise SamlError('status is not Success')
        issuer = assertion.find('saml:Issuer', NS)
        if issuer is None or (issuer.text or '').strip() != self.idp.entity_id:
            raise SamlError('issuer mismatch')
        destination = outer.get('Destination')
        if destination and destination != self.acs_url:
            raise SamlError('destination mismatch')
        data = assertion.find('saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData', NS)
        if data is None:
            raise SamlError('no SubjectConfirmationData')
        in_response_to = data.get('InResponseTo')
        if not in_response_to:
            raise SamlError('unsolicited (IdP-initiated) response')
        if not expected_request_id or in_response_to != expected_request_id:
            raise SamlError('InResponseTo mismatch')
        if data.get('Recipient') != self.acs_url:
            raise SamlError('recipient mismatch')
        if not data.get('NotOnOrAfter') or now >= parse_iso(data.get('NotOnOrAfter')) + SKEW:
            raise SamlError('subject confirmation expired')
        conditions = assertion.find('saml:Conditions', NS)
        if conditions is None:
            raise SamlError('no Conditions')
        if conditions.get('NotBefore') and now < parse_iso(conditions.get('NotBefore')) - SKEW:
            raise SamlError('assertion not yet valid')
        if not conditions.get('NotOnOrAfter') or now >= parse_iso(conditions.get('NotOnOrAfter')) + SKEW:
            raise SamlError('assertion expired')
        audiences = [(a.text or '').strip() for a in conditions.findall('saml:AudienceRestriction/saml:Audience', NS)]
        if self.sp_entity_id not in audiences:
            raise SamlError('audience mismatch')
        name_id = assertion.find('saml:Subject/saml:NameID', NS)
        if name_id is None or not (name_id.text or '').strip():
            raise SamlError('no NameID')
        attributes = {}
        for attribute in assertion.findall('saml:AttributeStatement/saml:Attribute', NS):
            values = [(v.text or '').strip() for v in attribute.findall('saml:AttributeValue', NS)]
            attributes[attribute.get('Name')] = values[0] if values else ''
        assertion_id = assertion.get('ID')
        if not assertion_id:
            raise SamlError('assertion has no ID')
        return Claims(name_id=name_id.text.strip(), assertion_id=assertion_id, in_response_to=in_response_to,
                      email=attributes.get('email', ''), name=attributes.get('name', ''), attributes=attributes)


def safe_next(value):
    """Return path only if it is a same-site relative path (design 4.1 step 5), else '/'."""
    if not isinstance(value, str) or not value.startswith('/') or value.startswith('//') or len(value) > 512:
        return '/'
    if '\\' in value or any(ord(c) < 0x20 or ord(c) == 0x7f for c in value) or '://' in value.split('?')[0]:
        return '/'
    if value.startswith('/saml/'):
        return '/'
    return value
