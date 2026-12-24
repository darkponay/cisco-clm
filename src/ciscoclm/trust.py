"""The CA certificates every managed server must trust: Let's Encrypt's own, and those an admin adds.

Why the servers get Let's Encrypt's whole set before they need it:

- Let's Encrypt signs with one of several sibling intermediates, chosen at each issuance, and may start
  using a spare one (YR3, YE3) without notice. An Expressway checks the other servers' certificates with
  its own trust list only, never with the intermediates they present: a missing one shows as alarm 25031
  ("FQDN in PTR record ... does not match SAN entries"), which says nothing of the real cause.
- Cisco Unified OS fails on a cross-signed root whose issuer is missing from its trust store (its
  verification throws a NullPointerException). So the self-signed ISRG roots X1 and X2 are kept there: every
  chain ends on one of them. The cross-signed ISRG Root X2 that comes with some chains is never uploaded.

An authority Cisco CLM does not know yet, found in a chain Let's Encrypt delivers, is added to the list
(trusted_ca, 'keep') and reaches every server from then on.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from importlib import resources

from ciscoclm.certinfo import CertInfo, from_pem

ISRG = "Internet Security Research Group"

# (file in anchors/, what the page calls it, also for Cisco Unified OS). The self-signed Root YR and YE
# are for Expressways only: Cisco Unified OS has their cross-signed forms, which Let's Encrypt sends.
_ANCHORS = (
    ("isrg-root-x1", "ISRG Root X1", True),
    ("isrg-root-x2", "ISRG Root X2", True),
    ("root-yr-cross", "Root YR, signed by ISRG Root X1", True),
    ("root-ye-cross", "Root YE, signed by ISRG Root X2", True),
    ("root-yr-self", "Root YR, self-signed", False),
    ("root-ye-self", "Root YE, self-signed", False),
    ("yr1", "YR1", True), ("yr2", "YR2", True), ("yr3", "YR3 (spare)", True),
    ("ye1", "YE1", True), ("ye2", "YE2", True), ("ye3", "YE3 (spare)", True),
)


@dataclass(frozen=True)
class Anchor:
    name: str
    cert: CertInfo
    vos: bool  # belongs in Cisco Unified OS's trust stores too


@cache
def lets_encrypt() -> tuple[Anchor, ...]:
    """Let's Encrypt's authorities, as published at letsencrypt.org/certificates."""
    folder = resources.files("ciscoclm").joinpath("anchors")
    return tuple(Anchor(name, from_pem(folder.joinpath(f"{file}.pem").read_text("ascii"))[0], vos)
                 for file, name, vos in _ANCHORS)


def is_lets_encrypt(cert: CertInfo) -> bool:
    """Was it issued by Let's Encrypt (its staging service excepted)?"""
    return "O=Let's Encrypt" in cert.issuer and not is_staging(cert)


def is_staging(cert: CertInfo) -> bool:
    return "(STAGING)" in cert.issuer or "(STAGING)" in cert.subject


def is_cisco(cert: CertInfo) -> bool:
    """One of Cisco's own authorities (phones' manufacturing certificates, licensing...): never removed."""
    return any(part in cert.subject for part in ("O=Cisco", "CN=Cisco ", "CN=CAP-RTP", "CN=ACT2"))


def for_vos(chain: Iterable[CertInfo]) -> list[CertInfo]:
    """What of a Let's Encrypt chain goes into Cisco Unified OS's trust stores: not the ISRG roots it may
    hold in another form than the self-signed one (see above)."""
    return [c for c in chain if not c.self_signed and "ISRG Root" not in c.common_name and ISRG not in c.subject]


def unknown(chain: Iterable[CertInfo], known: Iterable[CertInfo]) -> list[CertInfo]:
    """The authorities of a chain that are not known yet. Another form of a known one (same subject: the
    cross-signed ISRG Root X2) is not new, and the staging service's are never kept."""
    subjects = {a.cert.subject for a in lets_encrypt()} | {c.subject for c in known}
    return [c for c in chain if c.ca and not is_staging(c) and c.subject not in subjects]


def names(certs: Iterable[CertInfo]) -> str:
    """Their names, each once: Let's Encrypt's roots also exist signed by an older root, under the same name."""
    return ", ".join(dict.fromkeys(c.common_name for c in certs))


def missing(wanted: Iterable[CertInfo], present: Iterable[CertInfo]) -> list[CertInfo]:
    """What a trust store lacks (compared by fingerprint), each once."""
    have = {c.sha256 for c in present}
    return list({c.sha256: c for c in wanted if c.sha256 not in have}.values())
