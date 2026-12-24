"""Certificate requests, chains and keys: what Cisco CLM checks and signs, with the cryptography library.

(certinfo.py reads the certificates found on servers, which may be odd; what goes through here must not be.)
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from ciscoclm.certinfo import CertInfo, from_pem

PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


class PkiError(Exception):
    """A key, a request or a certificate cannot be used: one English sentence."""


@dataclass(frozen=True)
class Signed:
    """A certificate just issued, and the ones that lead to its root (without it)."""

    leaf: CertInfo
    chain: tuple[CertInfo, ...]

    @property
    def chain_pems(self) -> list[str]:
        return [c.pem for c in self.chain]

    @property
    def full_chain(self) -> str:
        """The certificate, then its chain, as a Meeting Server and every browser expect them."""
        return "".join(c.pem for c in (self.leaf, *self.chain))


def load_request(pem: str) -> x509.CertificateSigningRequest:
    """A certificate request made by a server, its signature checked (the proof that the server holds the
    private key)."""
    try:
        request = x509.load_pem_x509_csr(pem.replace("NEW CERTIFICATE REQUEST", "CERTIFICATE REQUEST").encode("ascii"))
        valid = request.is_signature_valid
    except (ValueError, UnicodeEncodeError) as exc:
        raise PkiError(f"the certificate request is not readable: {exc}") from None
    if not valid:
        raise PkiError("the certificate request's signature is wrong")
    return request


def request_names(request: x509.CertificateSigningRequest) -> tuple[str, ...]:
    """The DNS names a request asks for, lower case: its common name first, then its alternative names."""
    names = [str(a.value) for a in request.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    try:
        extension = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names += extension.get_values_for_type(x509.DNSName)
        addresses = extension.get_values_for_type(x509.IPAddress)
    except x509.ExtensionNotFound:
        addresses = []
    if addresses:
        raise PkiError(f"the request asks for an IP address ({addresses[0]}): only names can be validated through DNS")
    return tuple(dict.fromkeys(n.strip().rstrip(".").lower() for n in names if n.strip()))


def spki(key) -> bytes:
    """A public key's encoding, to compare two of them."""
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def same_key(request: x509.CertificateSigningRequest, cert: CertInfo) -> bool:
    """Was this certificate made for this request?"""
    try:
        return spki(x509.load_der_x509_certificate(cert.der).public_key()) == spki(request.public_key())
    except ValueError:
        return False


def signed_by(cert: CertInfo, issuer: CertInfo) -> bool:
    """Is `cert`'s signature `issuer`'s? (Not whether either is still valid.)"""
    try:
        x509.load_der_x509_certificate(cert.der).verify_directly_issued_by(x509.load_der_x509_certificate(issuer.der))
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def split_chain(pem: str) -> Signed:
    """The certificate chain a CA delivers, the server's own certificate first."""
    try:
        certs = from_pem(pem)
    except ValueError as exc:
        raise PkiError(f"the certificate received is not readable: {exc}") from None
    if not certs or not certs[0].readable:
        raise PkiError("the certificate authority sent no certificate")
    return Signed(certs[0], tuple(certs[1:]))


def load_key(pem: str) -> PrivateKey:
    """An unencrypted private key in PEM: RSA of 2048 bits or more, or elliptic curve."""
    try:
        key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    except TypeError:
        raise PkiError("the private key is encrypted: decrypt it first") from None
    except (ValueError, UnicodeEncodeError):
        raise PkiError("the private key is not readable (PEM expected)") from None
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < 2048:
            raise PkiError(f"the private key is RSA {key.key_size}: 2048 bits at least")
        return key
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key
    raise PkiError("the private key is neither RSA nor elliptic curve")


def key_pem(key: PrivateKey) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode("ascii")


def sign(key: PrivateKey, data: bytes) -> bytes:
    """A signature as JWS wants it: RS256, or ES256/ES384 as the two numbers one after the other."""
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: PLC0415

    size = (key.curve.key_size + 7) // 8
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA384() if size == 48 else hashes.SHA256())))
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")
