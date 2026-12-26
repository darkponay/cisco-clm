"""The internal certificate authority, requests, and what identifies a server over TLS."""

from __future__ import annotations

import ssl
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from tests.fakenet import authority, public_certificate, request
from voiceclm import ca, pki, trust
from voiceclm.certinfo import from_pem
from voiceclm.devices.tls import NO_CHECK_TIME, server_context


def example():
    root, issuing, key, root_key = authority("Example Issuing", "Example")
    return from_pem(root)[0], from_pem(issuing)[0], key, root_key


def load(cert):
    return x509.load_der_x509_certificate(cert.der)


def test_the_two_certificates_of_an_authority():
    root, issuing, _key, root_key = example()
    assert pki.signed_by(root, root) and pki.signed_by(issuing, root) and not pki.signed_by(root, issuing)
    depth = [load(c).extensions.get_extension_for_class(x509.BasicConstraints).value.path_length for c in (root, issuing)]
    assert depth == [1, 0] and root.expires > issuing.expires
    assert pki.spki(pki.load_key(root_key).public_key()) == pki.spki(load(root).public_key())
    with pytest.raises(pki.PkiError, match="two different names"):
        ca.create("Same", "same", {})


def test_a_request_gives_its_subject_and_names_and_nothing_else():
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a.example.net")]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.example.net")]), False)
           .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
           .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())
    root, issuing, issuing_key, _root_key = example()
    signed = ca.sign_request(csr, root, issuing, issuing_key, 825)
    cert = load(signed.leaf)
    assert not signed.leaf.ca and signed.leaf.names == ("a.example.net",)
    assert cert.subject == pki.load_request(csr).subject
    usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert set(usage) == {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH}
    assert not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
    assert signed.chain == (issuing, root) and signed.leaf.days_left == 824


def test_a_certificate_never_outlives_its_issuer():
    root, issuing, key, _root_key = ca.create("Short Root", "Short", {}, bits=2048, issuing_days=30)
    signed = ca.sign_request(request("a.example.net"), from_pem(root)[0], from_pem(issuing)[0], key, 825)
    assert signed.leaf.expires < from_pem(issuing)[0].expires < datetime.now(UTC) + timedelta(days=31)


def test_an_authority_that_cannot_sign_is_refused():
    root, issuing, key, root_key = example()
    other = authority("Other", "Example")
    for args, why in (((root, issuing, root_key), "not the issuing certificate's"),
                      ((from_pem(other[0])[0], issuing, key), "not signed by the root"),
                      ((issuing, issuing, key), "not self-signed"),
                      ((root, public_certificate("a.example.net"), key), "not a certificate authority's")):
        with pytest.raises(pki.PkiError, match=why):
            ca.check(*args)


def test_a_forged_request_is_refused():
    der = bytearray(ssl.PEM_cert_to_DER_cert(request("a.example.net").replace("CERTIFICATE REQUEST", "CERTIFICATE")))
    der[-3] ^= 1
    pem = ssl.DER_cert_to_PEM_cert(bytes(der)).replace("CERTIFICATE", "CERTIFICATE REQUEST")
    with pytest.raises(pki.PkiError, match="signature is wrong|not readable"):
        pki.load_request(pem)


def test_lets_encrypts_authorities():
    anchors = trust.lets_encrypt()
    assert len(anchors) == 12 and sum(a.vos for a in anchors) == 10
    assert all(a.cert.ca and a.cert.readable and not a.cert.expired for a in anchors)
    chain = [a.cert for a in anchors if a.name in ("YR1", "Root YR, signed by ISRG Root X1", "ISRG Root X1")]
    assert [c.common_name for c in trust.for_vos(chain)] == ["Root YR", "YR1"]
    assert not trust.unknown(chain, [])
    new = example()[1]
    assert trust.unknown([*chain, new], []) == [new] and trust.unknown([new], [new]) == []


# ----- TLS with a server -----------------------------------------------------------------------


def test_a_servers_own_certificate_identifies_it_whatever_its_name_and_dates():
    ctx = server_context([public_certificate("a.example.net").pem])
    assert ctx.verify_mode == ssl.CERT_REQUIRED and not ctx.check_hostname and ctx.verify_flags & NO_CHECK_TIME


def test_a_self_signed_certificate_marked_as_an_authority_is_still_a_servers():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "exp-e.example.net")])
    now = datetime.now(UTC)

    def own(*names):
        builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), True))
        if names:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
        return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()

    assert not server_context([own("exp-e.example.net")]).check_hostname
    assert server_context([own()]).check_hostname  # an authority: the name is checked


def test_with_an_authority_or_nothing_set_names_and_dates_are_checked():
    root, _issuing, _key, _root_key = example()
    leaf = public_certificate("a.example.net").pem
    for ctx in (server_context([root.pem]), server_context([root.pem], [leaf]), server_context([]), server_context([], [leaf])):
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname and not ctx.verify_flags & NO_CHECK_TIME
    assert len(server_context([], [leaf]).get_ca_certs(binary_form=True)) >= len(server_context([]).get_ca_certs(True))
