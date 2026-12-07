"""A test SAML IdP: self-signed certificate, signed responses, and the tampering the tests need."""

import base64
import datetime
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree

IDP_ENTITY = 'https://idp.example.test/saml'
SSO_URL = 'https://idp.example.test/sso'


def make_identity(common_name='test-idp'):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return key_pem, cert.public_bytes(serialization.Encoding.PEM).decode()


class TestIdp:
    __test__ = False

    def __init__(self):
        self.key, self.cert = make_identity()

    def metadata(self):
        body = ''.join(self.cert.strip().splitlines()[1:-1])
        return ('<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{e}">'
                '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
                '<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>'
                '<ds:X509Certificate>{c}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
                '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{s}"/>'
                '</md:IDPSSODescriptor></md:EntityDescriptor>').format(e=IDP_ENTITY, c=body, s=SSO_URL).encode()

    def response(self, in_response_to, acs, audience, name_id='alice', now=None, not_before=-1, lifetime=5,
                 sign='assertion', assertion_id=None, issuer=IDP_ENTITY, recipient=None, email='alice@example.com',
                 key=None, cert=None, extra_assertion=None):
        """Base64 SAMLResponse. ``sign``: 'assertion', 'response' or None."""
        from signxml import XMLSigner, methods
        now = now or datetime.datetime.now(datetime.timezone.utc)

        def stamp(minutes):
            return (now + datetime.timedelta(minutes=minutes)).strftime('%Y-%m-%dT%H:%M:%SZ')

        assertion_id = assertion_id or '_a' + uuid.uuid4().hex
        irt = ' InResponseTo="{}"'.format(in_response_to) if in_response_to else ''
        assertion = (
            '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" Version="2.0" '
            'IssueInstant="{now}"><saml:Issuer>{iss}</saml:Issuer><saml:Subject><saml:NameID '
            'Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">{name}</saml:NameID>'
            '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData{irt} '
            'Recipient="{rcpt}" NotOnOrAfter="{end}"/></saml:SubjectConfirmation></saml:Subject>'
            '<saml:Conditions NotBefore="{nb}" NotOnOrAfter="{end}"><saml:AudienceRestriction><saml:Audience>{aud}'
            '</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement>'
            '<saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute>'
            '<saml:Attribute Name="name"><saml:AttributeValue>{name}</saml:AttributeValue></saml:Attribute>'
            '</saml:AttributeStatement></saml:Assertion>').format(
                aid=assertion_id, now=stamp(0), iss=issuer, name=name_id, irt=irt, rcpt=recipient or acs,
                end=stamp(lifetime), nb=stamp(not_before), aud=audience, email=email)
        response = ('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
                    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r{rid}" Version="2.0" IssueInstant="{now}" '
                    'Destination="{acs}"{irt}><samlp:Status><samlp:StatusCode '
                    'Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{a}</samlp:Response>').format(
                        rid=uuid.uuid4().hex, now=stamp(0), acs=acs, irt=irt, a=assertion)
        root = etree.fromstring(response.encode())
        signer = XMLSigner(method=methods.enveloped, signature_algorithm='rsa-sha256', digest_algorithm='sha256',
                           c14n_algorithm='http://www.w3.org/2001/10/xml-exc-c14n#')
        private, certificate = key or self.key, cert or self.cert
        if sign == 'assertion':
            node = root.find('{urn:oasis:names:tc:SAML:2.0:assertion}Assertion')
            signed = signer.sign(node, key=private, cert=certificate, reference_uri='#' + assertion_id)
            root.replace(node, signed)
        elif sign == 'response':
            root = signer.sign(root, key=private, cert=certificate, reference_uri='#' + root.get('ID'))
        if extra_assertion:
            extra_assertion(root)
        return base64.b64encode(etree.tostring(root)).decode()
