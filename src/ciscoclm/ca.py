"""An internal certificate authority: a root that signs one thing, the issuing certificate, and an issuing
certificate that signs the servers' certificates.

The issuing key stays in the database, readable by Cisco CLM's user only: it signs at each renewal. The
root key is needed again only to replace the issuing certificate: its page lets an admin download it once
to keep it offline, then deletes it here.

What a server asks for is not what it gets: its request gives the subject and the names; every other
property comes from here. No certificate signed here can sign another one, and none outlives the issuing
certificate.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ciscoclm.certinfo import CertInfo, describe
from ciscoclm.pki import PkiError, PrivateKey, Signed, key_pem, load_key, load_request, signed_by, spki

KEY_BITS = 4096
ROOT_DAYS = 10950  # 30 years: signed once, it outlives everything under it
ISSUING_DAYS = 5475  # 15 years
DEFAULT_DAYS = 825  # a server's certificate: the longest Apple's systems accept from an internal CA
MAX_DAYS = 3650
BACKDATED = timedelta(minutes=5)  # a server's clock may be a little late

_SUBJECT = {
    "country": NameOID.COUNTRY_NAME, "province": NameOID.STATE_OR_PROVINCE_NAME, "locality": NameOID.LOCALITY_NAME,
    "organization": NameOID.ORGANIZATION_NAME, "organizational_unit": NameOID.ORGANIZATIONAL_UNIT_NAME,
}


def _subject(common_name: str, more: Mapping[str, str]) -> x509.Name:
    parts = [x509.NameAttribute(oid, more[key].upper() if key == "country" else more[key])
             for key, oid in _SUBJECT.items() if more.get(key)]
    return x509.Name([*parts, x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _usage(*, signs: bool) -> x509.KeyUsage:
    return x509.KeyUsage(digital_signature=not signs, key_encipherment=not signs, key_cert_sign=signs, crl_sign=signs,
                         content_commitment=False, data_encipherment=False, key_agreement=False, encipher_only=False,
                         decipher_only=False)


def _authority_builder(subject: x509.Name, issuer: x509.Name, key, days: int, depth: int) -> x509.CertificateBuilder:
    now = datetime.now(UTC)
    return (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - BACKDATED).not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=depth), critical=True)
            .add_extension(_usage(signs=True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))


def create(root_name: str, issuing_name: str, subject: Mapping[str, str], *, bits: int = KEY_BITS,
           root_days: int = ROOT_DAYS, issuing_days: int = ISSUING_DAYS) -> tuple[str, str, str, str]:
    """A new authority: (root, issuing) certificates and (issuing, root) keys, in PEM. Takes a few
    seconds (two RSA keys): run it in a thread."""
    if root_name.casefold() == issuing_name.casefold():
        raise PkiError("the root and issuing certificates need two different names")
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    issuing_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    root_subject = _subject(root_name, subject)
    root = _authority_builder(root_subject, root_subject, root_key, root_days, 1).sign(root_key, hashes.SHA256())
    issuing = (_authority_builder(_subject(issuing_name, subject), root_subject, issuing_key, issuing_days, 0)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
               .sign(root_key, hashes.SHA256()))
    return _pem(root), _pem(issuing), key_pem(issuing_key), key_pem(root_key)


def _pem(cert: x509.Certificate) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding  # noqa: PLC0415

    return cert.public_bytes(Encoding.PEM).decode("ascii")


def check(root: CertInfo, issuing: CertInfo, issuing_key: str) -> None:
    """Can this authority sign? PkiError says why not (an authority brought from elsewhere)."""
    for cert, name in ((root, "root"), (issuing, "issuing")):
        if not cert.readable or not cert.ca:
            raise PkiError(f"the {name} certificate is not a certificate authority's")
        if cert.expired:
            raise PkiError(f"the {name} certificate has expired")
    if not signed_by(root, root):
        raise PkiError("the root certificate is not self-signed")
    if not signed_by(issuing, root):
        raise PkiError("the issuing certificate is not signed by the root")
    key = load_key(issuing_key)
    if spki(key.public_key()) != spki(x509.load_der_x509_certificate(issuing.der).public_key()):
        raise PkiError("the private key is not the issuing certificate's")


def sign_request(request_pem: str, root: CertInfo, issuing: CertInfo, issuing_key: str, days: int) -> Signed:
    """The certificate for a server's request. Its subject is the request's, as it is (Cisco Unified OS
    compares the two); its names too; everything else is set here."""
    check(root, issuing, issuing_key)
    request = load_request(request_pem)
    key: PrivateKey = load_key(issuing_key)
    issuer = x509.load_der_x509_certificate(issuing.der)
    now = datetime.now(UTC)
    end = min(now + timedelta(days=days), issuer.not_valid_after_utc - timedelta(days=1))
    if end <= now:
        raise PkiError("the issuing certificate expires today: replace this authority first")
    builder = (x509.CertificateBuilder()
               .subject_name(request.subject).issuer_name(issuer.subject).public_key(request.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - BACKDATED).not_valid_after(end)
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(_usage(signs=False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
                              critical=False)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(request.public_key()), critical=False)
               .add_extension(_authority_key(issuer), critical=False))
    try:
        names = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        builder = builder.add_extension(names, critical=False)
    except x509.ExtensionNotFound:
        pass
    cert = builder.sign(key, hashes.SHA384() if _large_curve(key) else hashes.SHA256())
    if cert.subject.public_bytes() not in request.tbs_certrequest_bytes:
        raise PkiError("the request's subject is encoded in a way that cannot be kept as it is: the server would refuse "
                       "the certificate")
    from cryptography.hazmat.primitives.serialization import Encoding  # noqa: PLC0415

    return Signed(describe(cert.public_bytes(Encoding.DER)), (issuing, root))


def _authority_key(issuer: x509.Certificate) -> x509.AuthorityKeyIdentifier:
    try:
        identifier = issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(identifier)
    except x509.ExtensionNotFound:
        return x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key())


def _large_curve(key: PrivateKey) -> bool:
    return isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.key_size > 256
