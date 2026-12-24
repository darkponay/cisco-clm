"""Whom Cisco CLM trusts when it connects to a server over TLS.

A server's certificate is always checked before a password is sent: against the certificates set for
that server (the one its page showed and an admin compared, and those Cisco CLM installed on it since),
or against a CA set for it, or, with neither, against the system's CAs (and what Cisco CLM installed).

A server's OWN certificate, set as such, identifies it by itself: the server is then the one that holds
its private key, whatever name the certificate carries and even if it has expired. That is what lets
Cisco CLM renew a certificate that has already expired, or replace a factory one. With a CA, the name
and the dates are checked as any browser checks them.
"""

from __future__ import annotations

import ssl
from collections.abc import Iterable

from ciscoclm.certinfo import CertInfo, from_pem

NO_CHECK_TIME = 0x200000  # OpenSSL's X509_V_FLAG_NO_CHECK_TIME, which the ssl module does not name


def server_context(anchors: Iterable[str], installed: Iterable[str] = ()) -> ssl.SSLContext:
    """The TLS settings to reach one server. PEM texts: `anchors`, the certificates set for it on its page;
    `installed`, those Cisco CLM put on it since."""
    certs = {c.sha256: c for text in anchors for c in from_pem(text)}
    ours = {c.sha256: c for text in installed for c in from_pem(text)}
    if not certs:
        ctx = ssl.create_default_context()
        if ours:  # an internal authority's certificate, which the system does not know
            ctx.load_verify_locations(cadata="\n".join(c.pem for c in ours.values()))
            ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        return ctx
    certs |= ours
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata="\n".join(c.pem for c in certs.values()))
    # Partial chain: a certificate set for the server is enough by itself, without its issuers.
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT  # Cisco's certificates often lack an extension it asks for
    if all(_own(c) for c in certs.values()):
        # Only servers' own certificates: the server presents one of them, or is refused.
        ctx.check_hostname = False
        ctx.verify_flags |= NO_CHECK_TIME
    return ctx


def _own(cert: CertInfo) -> bool:
    """Is it a server's certificate, not an authority's? Some appliances mark their self-signed one as an
    authority's: the DNS names it carries tell them apart."""
    return not cert.ca or (cert.self_signed and bool(cert.names))


def refused(exc: BaseException) -> str | None:
    """Why TLS refused the server's certificate, None if `exc` is another failure. Looks through the
    exceptions httpx wraps."""
    seen: BaseException | None = exc
    for _ in range(6):
        if isinstance(seen, ssl.SSLCertVerificationError):
            return seen.verify_message or str(seen)
        if seen is None:
            break
        seen = seen.__cause__ or seen.__context__
    return "its certificate could not be verified" if "CERTIFICATE_VERIFY_FAILED" in str(exc) else None
