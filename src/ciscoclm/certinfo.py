"""A certificate as Cisco CLM reads it on a server, whatever that server put in it.

The certificates of trust stores and of appliances are decoded here with a small DER reader: a strict
library refuses some of them (a negative serial number, an extension that is not well-formed), and one
odd certificate in a trust store must not hide the others. Only what Cisco CLM shows or compares is
read, and a certificate it cannot read is still listed with its fingerprint. What Cisco CLM signs or
checks itself (requests, chains, its own CAs) goes through the cryptography library (pki.py).
"""

from __future__ import annotations

import binascii
import hashlib
import ipaddress
import re
import ssl
from base64 import b64decode
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

_NAMES = {  # attribute types as CUCM's (and OpenSSL's) pages name them
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber", "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC",
}
_STRINGS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x14: "latin-1", 0x1E: "utf-16-be", 0x1C: "utf-32-be"}
_SAN = "2.5.29.17"
_BASIC_CONSTRAINTS = "2.5.29.19"
_KEY_TYPES = {"1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC"}
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.DOTALL)


@dataclass(frozen=True)
class CertInfo:
    """One certificate, as the pages show it and as the renewals compare it."""

    der: bytes = field(repr=False)
    subject: str
    issuer: str
    not_before: str  # ISO (UTC), "" when unreadable
    not_after: str
    names: tuple[str, ...]  # subjectAltName: DNS names and IP addresses
    ca: bool  # basicConstraints CA:TRUE
    readable: bool = True
    serial: str = ""  # upper-case hex, no leading zeros ("" when unreadable)
    key: str = ""  # "RSA", "EC", or "" for another type

    @property
    def sha256(self) -> str:
        """As CUCM and OpenSSL write it: upper-case hex pairs separated by ":"."""
        digest = hashlib.sha256(self.der).hexdigest().upper()
        return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))

    @property
    def self_signed(self) -> bool:
        return self.readable and self.subject == self.issuer

    @property
    def expires(self) -> datetime | None:
        """Its last moment (None when unreadable)."""
        return datetime.fromisoformat(self.not_after) if self.not_after else None

    @property
    def expired(self) -> bool:
        return self.expires is not None and self.expires < datetime.now(UTC)

    def expires_within(self, delay: timedelta) -> bool:
        """Will it have expired after `delay`? An unreadable end counts as yes."""
        return self.expires is None or self.expires - datetime.now(UTC) <= delay

    @property
    def days_left(self) -> int | None:
        return None if self.expires is None else (self.expires - datetime.now(UTC)).days

    @property
    def names_lower(self) -> frozenset[str]:
        """Every name it stands for, its common name too: CUCM leaves the alternative names out of some of its
        certificates (CallManager, TVS)."""
        return frozenset(n.lower() for n in (self.common_name, *self.names) if n)

    @property
    def common_name(self) -> str:
        return _attribute(self.subject, "CN") or self.subject

    @property
    def issuer_name(self) -> str:
        """The issuer's common name, as a list shows it."""
        return _attribute(self.issuer, "CN") or self.issuer

    @property
    def pem(self) -> str:
        return ssl.DER_cert_to_PEM_cert(self.der)


def _attribute(name: str, key: str) -> str:
    for part in name.split(", "):
        if part.startswith(f"{key}="):
            return part[len(key) + 1:]
    return ""


def from_pem(text: str) -> list[CertInfo]:
    """Every certificate of a PEM text, in its order. Text around the blocks, CRLF and missing line
    breaks (some of Cisco's APIs return the base64 on one line) do not matter; a block that is not
    base64 is an error (ValueError)."""
    found = []
    for block in _PEM.findall(text.replace("\\n", "\n")):
        try:
            found.append(describe(b64decode("".join(block.split()), validate=True)))
        except (binascii.Error, ValueError):
            raise ValueError("a certificate is not readable (its base64 is damaged)") from None
    return found


def describe(der: bytes) -> CertInfo:
    """What a DER certificate says. One that cannot be read is still described by its fingerprint
    (readable False)."""
    try:
        return _describe(der)
    except (ValueError, IndexError, UnicodeDecodeError):
        return CertInfo(der=der, subject="?", issuer="?", not_before="", not_after="", names=(), ca=False,
                        readable=False)


def _tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """(tag, value, next position) of the DER element at `pos`."""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4:
            raise ValueError("bad DER length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise ValueError("truncated DER")
    return tag, data[pos:end], end


def _items(data: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(data):
        tag, value, pos = _tlv(data, pos)
        out.append((tag, value))
    return out


def _oid(value: bytes) -> str:
    first = value[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    number = 0
    for byte in value[1:]:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(number)
            number = 0
    return ".".join(str(p) for p in parts)


def _text(tag: int, value: bytes) -> str:
    return value.decode(_STRINGS.get(tag, "latin-1"), errors="replace")


def _name(value: bytes) -> str:
    """A Name, as "CN=..., O=..., C=..." in its own order."""
    parts = []
    for _, rdn in _items(value):  # SET OF AttributeTypeAndValue
        for _, pair in _items(rdn):
            (oid_tag, oid), (tag, text) = _items(pair)[:2]
            key = _oid(oid)
            parts.append(f"{_NAMES.get(key, key)}={_text(tag, text)}")
    return ", ".join(parts)


def _time(tag: int, value: bytes) -> str:
    text = value.decode("ascii")
    if tag == 0x17:  # UTCTime: YYMMDDHHMMSSZ
        year = int(text[:2])
        text = f"{2000 + year if year < 50 else 1900 + year}{text[2:]}"
    moment = datetime.strptime(text.rstrip("Z")[:14], "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    return moment.isoformat()


def _describe(der: bytes) -> CertInfo:
    tag, cert, _ = _tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a certificate")
    tbs = _items(_items(cert)[0][1])
    if tbs[0][0] == 0xA0:  # [0] version
        tbs = tbs[1:]
    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, [1], [2], [3] extensions
    serial = tbs[0][1].hex().upper().lstrip("0") or "0"
    issuer = _name(tbs[2][1])
    (t1, v1), (t2, v2) = _items(tbs[3][1])[:2]
    subject = _name(tbs[4][1])
    key = _KEY_TYPES.get(_oid(_items(_items(tbs[5][1])[0][1])[0][1]), "")
    names: list[str] = []
    ca = False
    for ext_tag, ext in tbs[6:]:
        if ext_tag != 0xA3:
            continue
        for _, extension in _items(_items(ext)[0][1]):
            parts = _items(extension)
            oid, payload = _oid(parts[0][1]), parts[-1][1]
            if oid == _SAN:
                for name_tag, name in _items(_items(payload)[0][1]):
                    if name_tag == 0x82:  # dNSName
                        names.append(name.decode("ascii", errors="replace"))
                    elif name_tag == 0x87 and len(name) in (4, 16):  # iPAddress
                        names.append(str(ipaddress.ip_address(name)))
            elif oid == _BASIC_CONSTRAINTS:
                inner = _items(_items(payload)[0][1])
                ca = bool(inner) and inner[0][0] == 0x01 and inner[0][1] != b"\x00"
    return CertInfo(der=der, subject=subject, issuer=issuer, not_before=_time(t1, v1), not_after=_time(t2, v2),
                    names=tuple(names), ca=ca, serial=serial, key=key)
