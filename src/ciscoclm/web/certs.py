"""The certificate chain a server presents, for “Use the Certificate Presented by …”.

Cisco CLM connects to the server's TLS port (CUCM's 8443) WITHOUT checking its certificate
(that is the point: it is not trusted yet), reads the chain the server sends, and shows each
certificate's subject, issuer, validity and SHA-256 fingerprint. The admin compares the
fingerprint with the server's own page (Cisco Unified OS Administration > Security >
Certificate Management, "tomcat") before using it: only that comparison makes the certificate
trustworthy. Nothing is sent to the server but the TLS handshake (no password).

The certificates are read by certinfo.py: one it cannot read is still listed with its fingerprint.
"""

from __future__ import annotations

import asyncio
import ssl

from ciscoclm.certinfo import CertInfo, describe

CUCM_TLS_PORT = 8443
FETCH_SECONDS = 10.0
MAX_CHAIN = 10  # certificates kept from what the server sends

class CertError(Exception):
    """The chain could not be read (the server unreachable, no TLS...). The message is in English."""


def chain_pem(chain: list[CertInfo]) -> str:
    """The certificate to trust, as a certificate field (“CUCM Certificate”) takes it: ONLY
    the one the server presented as its own (the first), the one the admin compares with
    Cisco Unified OS Administration. The others a server sends are not checked to sign it:
    someone on the way could add the server's real certificate to a chain of their own, and
    the comparison would pass on the wrong line. To trust a CA (renewals by the same CA),
    paste the CA's PEM."""
    return chain[0].pem.strip() + "\n"


async def presented_chain(host: str, port: int = CUCM_TLS_PORT, timeout: float = FETCH_SECONDS) -> list[CertInfo]:
    """The chain `host` presents on `port`, leaf first, read without checking it."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # not trusted yet: the admin compares the fingerprint
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx), timeout)
    except TimeoutError:
        raise CertError(f"{host}:{port} did not answer within {timeout:g} seconds") from None
    except ssl.SSLError as exc:
        raise CertError(f"TLS failed with {host}:{port}: {exc.reason or exc}") from None
    except OSError as exc:
        raise CertError(f"cannot connect to {host}:{port}: {exc.strerror or exc}") from None
    try:
        tls = writer.get_extra_info("ssl_object")
        chain: list[bytes] = []
        unverified = getattr(tls, "get_unverified_chain", None)  # Python 3.13+
        if unverified is not None:
            chain = [bytes(c) for c in (unverified() or [])]
        if not chain:
            leaf = tls.getpeercert(binary_form=True) if tls is not None else None
            chain = [leaf] if leaf else []
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 2)
        except (TimeoutError, OSError, ssl.SSLError):
            pass
    if not chain:
        raise CertError(f"{host}:{port} presented no certificate")
    return [describe(der) for der in chain[:MAX_CHAIN]]
