"""What the public DNS says: who may issue for a domain (CAA), who serves it, and whether a new record has
reached all its name servers."""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

import dns.asyncquery
import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver

ISSUER = "letsencrypt.org"  # what a CAA record calls Let's Encrypt
QUERY_SECONDS = 5.0


class DnsError(Exception):
    """The DNS did not answer, or not usefully: one English sentence."""


@dataclass(frozen=True)
class Caa:
    flags: int
    tag: str
    value: str

    @property
    def domain(self) -> str:
        return self.value.split(";", 1)[0].strip().lower()

    @property
    def parameters(self) -> dict[str, str]:
        pairs = (p.split("=", 1) for p in self.value.split(";")[1:] if "=" in p)
        return {k.strip().lower(): v.strip() for k, v in pairs}


class Lookup:
    """Queries through the DNS servers set for this, else the system's."""

    def __init__(self, servers: Sequence[str] = ()) -> None:
        try:
            self._resolver = dns.asyncresolver.Resolver(configure=not servers)
        except dns.resolver.NoResolverConfiguration:
            raise DnsError("this server has no DNS server set: set one in Let's Encrypt Settings") from None
        if servers:
            self._resolver.nameservers = list(servers)
        self._resolver.lifetime = 3 * QUERY_SECONDS

    async def _ask(self, name: str, kind: str):
        """The records, [] when there are none."""
        try:
            return list(await self._resolver.resolve(dns.name.from_text(name), kind, search=False))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return []
        except dns.exception.DNSException as exc:
            raise DnsError(f"the DNS gives no answer for {name} ({kind}): {_why(exc)}") from None

    async def alias(self, name: str) -> str:
        """Where a chain of CNAME records leads (the name itself when it has none)."""
        for _ in range(8):
            found = await self._ask(name, "CNAME")
            if not found:
                return name
            name = found[0].target.to_text(omit_final_dot=True).lower()
        raise DnsError(f"the CNAME records of {name} never end")

    async def caa(self, domain: str) -> tuple[str, list[Caa]]:
        """(the domain whose records apply, they): the closest one, from `domain` upwards (RFC 8659)."""
        labels = domain.lower().rstrip(".").split(".")
        for start in range(len(labels)):
            owner = ".".join(labels[start:])
            try:
                found = await self._ask(owner, "CAA")
            except DnsError:
                if start < len(labels) - 1:
                    raise
                break  # a top-level domain: some internal DNS servers do not answer for one, and it says nothing here
            if found:
                return owner, [Caa(r.flags, r.tag.decode("ascii").lower(), r.value.decode("ascii", "replace")) for r in found]
        return domain, []

    async def zone(self, name: str) -> str:
        """The zone a name belongs to: where its SOA record is."""
        labels = name.lower().rstrip(".").split(".")
        for start in range(len(labels) - 1):
            if await self._ask(".".join(labels[start:]), "SOA"):
                return ".".join(labels[start:])
        raise DnsError(f"no DNS zone found for {name}")

    async def name_servers(self, zone: str) -> list[str]:
        """The addresses of a zone's name servers."""
        hosts = [r.target.to_text(omit_final_dot=True) for r in await self._ask(zone, "NS")]
        found = await asyncio.gather(*(self._ask(host, kind) for host in hosts for kind in ("A", "AAAA")),
                                     return_exceptions=True)
        return list(dict.fromkeys(r.address for records in found if isinstance(records, list) for r in records))

    async def inside(self, name: str) -> str:
        """The zone of `name`, when none of its name servers has a public address: this DNS is an internal one that
        answers for the domain itself, and Let's Encrypt reads another. "" otherwise."""
        zone = await self.zone(name)
        servers = await self.name_servers(zone)
        return zone if servers and not any(ipaddress.ip_address(s).is_global for s in servers) else ""

    async def texts(self, name: str) -> set[str]:
        """The TXT records the resolver has for a name."""
        return {b"".join(r.strings).decode("utf-8", "replace") for r in await self._ask(name, "TXT")}

    async def texts_at(self, server: str, name: str) -> set[str] | None:
        """The TXT records one name server has for a name; None: it does not answer."""
        query = dns.message.make_query(dns.name.from_text(name), dns.rdatatype.TXT)
        query.flags &= ~dns.flags.RD
        try:
            answer, _tcp = await dns.asyncquery.udp_with_fallback(query, server, timeout=QUERY_SECONDS)
        except (dns.exception.DNSException, OSError):
            return None
        if answer.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            return None
        return {b"".join(r.strings).decode("utf-8", "replace") for rrset in answer.answer
                if rrset.rdtype == dns.rdatatype.TXT for r in rrset}


def _why(exc: dns.exception.DNSException) -> str:
    return "no answer in time" if isinstance(exc, dns.exception.Timeout) else type(exc).__name__


def caa_refuses(records: Iterable[Caa], account: str, *, wildcard: bool = False) -> bool:
    """Do these CAA records keep Let's Encrypt from issuing for the account whose URL is `account`?"""
    records = list(records)
    if any(r.flags & 0x80 and r.tag not in ("issue", "issuewild", "iodef", "issuemail", "issuevmc") for r in records):
        return True  # a critical property nobody here knows
    relevant = [r for r in records if wildcard and r.tag == "issuewild"] or [r for r in records if r.tag == "issue"]
    if not relevant:
        return False
    return not any(_allows(r, account) for r in relevant)


def _allows(record: Caa, account: str) -> bool:
    if record.domain != ISSUER:
        return False
    parameters = record.parameters
    if parameters.get("accounturi", account) != account:
        return False
    methods = parameters.get("validationmethods")
    return methods is None or "dns-01" in {m.strip().lower() for m in methods.split(",")}


async def check_public(lookup: Lookup, names: Iterable[str]) -> None:
    """Refuse to go on with an internal DNS: its CAA records are not the ones Let's Encrypt reads, and a new
    record would be waited for in vain on its name servers."""
    zones = sorted({await lookup.inside(name.removeprefix("*.")) for name in names} - {""})
    if zones:
        raise DnsError(f"the DNS servers Cisco CLM asks answer for {', '.join(zones)} themselves, with internal name "
                       "servers: Let's Encrypt sees another DNS. Set public DNS servers, for example 9.9.9.9 and 1.1.1.1, "
                       "in Let's Encrypt Settings (DNS Servers)")


async def caa_problems(lookup: Lookup, names: Iterable[str], account: str) -> list[str]:
    """What the CAA records refuse, one sentence per domain, each with the record to add. Checked before an
    order: Let's Encrypt refuses the whole certificate for one name, and counts it as a failure."""
    out: dict[str, str] = {}
    for name in names:
        wildcard = name.startswith("*.")
        owner, records = await lookup.caa(name.removeprefix("*."))
        if owner in out or not caa_refuses(records, account, wildcard=wildcard):
            continue
        out[owner] = (f"the CAA records of {owner} do not let this Let's Encrypt account issue for {name}: add this record "
                      f"to {owner} in its DNS, next to the others: CAA 0 issue \"{ISSUER}; accounturi={account}\"")
    return list(out.values())
