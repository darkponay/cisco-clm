"""The records of one order: each written by the DNS account of its domain, all of them waited for, all of
them removed.

One certificate may name domains of several DNS providers: every challenge goes to the account whose
domain is the closest to its name. A name whose _acme-challenge record is an alias (CNAME) of another zone
is followed there, so a domain whose own DNS cannot be changed by a program can still be validated.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence

from ciscoclm.acme import Challenge, Say
from ciscoclm.dns.lookup import DnsError, Lookup
from ciscoclm.dns.providers import Provider, ProviderError

log = logging.getLogger(__name__)

CHECK_SECONDS = 10.0
SETTLE_SECONDS = 5.0  # after every name server has a record: some answer from several machines


def closest(name: str, domains: Mapping[str, int]) -> int | None:
    """Of {domain: account}, the account of the domain `name` is in; the longest one wins."""
    name = name.lower().rstrip(".")
    found = [d for d in domains if name == d or name.endswith(f".{d}")]
    return domains[max(found, key=len)] if found else None


class DnsSolver:
    """acme.Solver, for one order."""

    def __init__(self, lookup: Lookup, domains: Mapping[str, int], providers: Mapping[int, Provider], say: Say, *,
                 seconds: float = 900, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._lookup = lookup
        self._domains, self._providers = domains, providers
        self._say = say
        self._seconds = seconds
        self._sleep, self._clock = sleep, clock
        self._written: list[tuple[Provider, str, str]] = []

    async def _place(self, challenge: Challenge) -> tuple[Provider, str]:
        """(who writes it, the record's real name)."""
        name = await self._lookup.alias(challenge.record)
        account = closest(name, self._domains)
        if account is None:
            raise ProviderError(f"no DNS account holds {challenge.domain}: add its domain to one (Certificates > DNS Account)")
        return self._providers[account], name

    async def publish(self, challenges: Sequence[Challenge]) -> None:
        places = [(*(await self._place(c)), c.value) for c in challenges]  # all of them, before writing any
        for provider, name, value in places:
            self._written.append((provider, name, value))  # first: one cut in the middle is removed too
            await provider.add(name, value)
            self._say(f"{provider.title}: {name} written")
        await self._wait([(name, value) for _provider, name, value in places])

    async def _wait(self, records: list[tuple[str, str]]) -> None:
        """Until every name server of each record's zone has it."""
        servers = {name: await self._lookup.name_servers(await self._lookup.zone(name)) for name in {n for n, _ in records}}
        end = self._clock() + self._seconds
        waiting = list(records)
        while True:
            waiting = [(name, value) for name, value in waiting if not await self._everywhere(name, value, servers[name])]
            if not waiting:
                await self._sleep(SETTLE_SECONDS)
                return
            if self._clock() >= end:
                raise DnsError(f"{waiting[0][0]} has not reached all the name servers of its zone after "
                               f"{self._seconds / 60:.0f} minutes")
            await self._sleep(CHECK_SECONDS)

    async def _everywhere(self, name: str, value: str, servers: list[str]) -> bool:
        found = [t for t in await asyncio.gather(*(self._lookup.texts_at(s, name) for s in servers)) if t is not None]
        if found:
            return all(value in texts for texts in found)
        # No name server answers directly (a firewall lets only the resolver out): what the resolver sees.
        return value in await self._lookup.texts(name)

    async def withdraw(self) -> None:
        """Remove what was written. A record left behind is harmless: said, never an error."""
        while self._written:
            provider, name, value = self._written.pop()
            try:
                await provider.remove(name, value)
            except ProviderError as exc:
                log.warning("the record %s could not be removed: %s", name, exc)
                self._say(f"The record {name} could not be removed ({exc}): remove it by hand if you wish")
