"""Who writes the _acme-challenge records: one class per DNS provider, each with its own API.

A provider adds one TXT value next to those a name already has, and removes that value only: two
certificates, or two names of one certificate, may need the same record at once. To add a provider: write
its class here (fields, zone, add, remove) and put it in PROVIDERS; the pages and the solver follow.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar
from urllib.parse import quote

import dns.asyncquery
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.tsig
import dns.tsigkeyring
import dns.update
import httpx

TIMEOUT = 30.0
TTL = 300


class ProviderError(Exception):
    """A DNS provider refused or could not be reached: one English sentence, never with a key or a token."""


@dataclass(frozen=True)
class ProviderField:
    key: str
    label: str
    note: str
    secret: bool = False
    choices: tuple[tuple[str, str], ...] = ()
    default: str = ""
    required: bool = True


def candidates(name: str) -> list[str]:
    """The zones a name may belong to, the longest first: "_acme-challenge.a.example.net" may be in
    a.example.net or in example.net."""
    labels = name.lower().rstrip(".").split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def relative(name: str, zone: str) -> str:
    """A name inside its zone ("" for the zone itself)."""
    name, zone = name.lower().rstrip("."), zone.lower()
    return "" if name == zone else name.removesuffix(f".{zone}")


def unquoted(text: str) -> str:
    """A TXT value as the DNS holds it, whether the provider writes its quotation marks or not."""
    return text[1:-1] if len(text) >= 2 and text[0] == text[-1] == '"' else text


class Provider(ABC):
    code: ClassVar[str]
    title: ClassVar[str]
    fields: ClassVar[tuple[ProviderField, ...]]

    def __init__(self, settings: Mapping[str, str], *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        """`settings`: every field's value, the secret ones included."""
        missing = [f.label for f in self.fields if f.required and not settings.get(f.key)]
        if missing:
            raise ProviderError(f"{self.title}: {', '.join(missing)} not set")
        self.settings = {f.key: settings.get(f.key) or f.default for f in self.fields}
        self._http = httpx.AsyncClient(timeout=TIMEOUT, transport=transport)

    async def aclose(self) -> None:
        await self._http.aclose()

    @abstractmethod
    async def zone(self, name: str) -> str:
        """The zone of this account that holds a name. ProviderError if none does: the account cannot
        write there. This is also what the page's test asks."""

    @abstractmethod
    async def add(self, name: str, value: str) -> None:
        """Publish a TXT value, next to the ones the name has."""

    @abstractmethod
    async def remove(self, name: str, value: str) -> None:
        """Remove that value (one already gone is no error)."""

    async def _call(self, method: str, url: str, *, body: Any = None, headers: Mapping[str, str] | None = None,
                    absent: tuple[int, ...] = ()) -> Any:
        """A JSON request. None for a status in `absent`; another error is raised in the provider's words."""
        content = None if body is None else json.dumps(body)
        sent = {"Accept": "application/json", **({"Content-Type": "application/json"} if body is not None else {}),
                **(headers or {})}
        try:
            answer = await self._http.request(method, url, content=content, headers=sent)
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.title} cannot be reached ({type(exc).__name__})") from None
        if answer.status_code in absent:
            return None
        try:
            found = answer.json() if answer.content else {}
        except ValueError:
            found = {}
        if answer.status_code >= 400:
            if answer.status_code in (401, 403):
                raise ProviderError(f"{self.title} refuses the account's key (HTTP {answer.status_code}{_said(found)})")
            raise ProviderError(f"{self.title}: HTTP {answer.status_code}{_said(found)}")
        return found

    def _no_zone(self, name: str) -> ProviderError:
        return ProviderError(f"{self.title}: this account holds no zone for {name.removeprefix('_acme-challenge.')}")


def _said(found: Any) -> str:
    """The message of a provider's error answer, wherever it puts it."""
    if isinstance(found, dict):
        for key in ("message", "description", "error", "errors", "detail", "cause"):
            value = found.get(key)
            if isinstance(value, list) and value:
                value = value[0]
            if isinstance(value, dict):
                return _said(value)
            if isinstance(value, str) and value:
                return f": {' '.join(value.split())[:200]}"
    return ""


class Infomaniak(Provider):
    code, title = "infomaniak", "Infomaniak"
    fields = (ProviderField("token", "API Token", "An API token of Infomaniak's manager with the scopes dns:read and "
                                                  "dns:write.", secret=True),)
    API = "https://api.infomaniak.com/2/zones"

    async def _zones(self, method: str, path: str, body: Any = None, absent: tuple[int, ...] = ()) -> Any:
        found = await self._call(method, f"{self.API}/{path}", body=body, absent=absent,
                                 headers={"Authorization": f"Bearer {self.settings['token']}"})
        if found is None:
            return None
        if found.get("result") != "success":
            raise ProviderError(f"{self.title}: unexpected answer{_said(found)}")
        return found.get("data")

    async def zone(self, name: str) -> str:
        for zone in candidates(name):
            # The records' list needs dns:read only (the domain's own page would need domain:read). A name
            # that is no zone of the account answers 403 or 404 alike: only when no zone at all answers
            # may the token be wrong.
            if await self._zones("GET", f"{quote(zone)}/records", absent=(400, 403, 404, 422)) is not None:
                return zone
        raise self._no_zone(name)

    async def add(self, name: str, value: str) -> None:
        zone = await self.zone(name)
        await self._zones("POST", f"{quote(zone)}/records",
                          {"type": "TXT", "source": relative(name, zone), "target": value, "ttl": TTL})

    async def remove(self, name: str, value: str) -> None:
        zone = await self.zone(name)
        source = relative(name, zone)
        for record in await self._zones("GET", f"{quote(zone)}/records") or ():
            if (record.get("type") == "TXT" and str(record.get("source", "")).lower() == source
                    and unquoted(str(record.get("target", ""))) == value):
                await self._zones("DELETE", f"{quote(zone)}/records/{quote(str(record['id']))}", absent=(404,))


class Ovh(Provider):
    code, title = "ovh", "OVHcloud"
    fields = (
        ProviderField("endpoint", "Region", "Where the OVHcloud account is.", default="eu",
                      choices=(("eu", "Europe"), ("ca", "Canada"), ("us", "United States"))),
        ProviderField("application_key", "Application Key", "Created at OVHcloud's createToken page, with the rights GET, "
                                                            "POST and DELETE on /domain/zone/*."),
        ProviderField("application_secret", "Application Secret", "Shown once, with the application key.", secret=True),
        ProviderField("consumer_key", "Consumer Key", "Shown once, with the application key.", secret=True),
    )
    API = {"eu": "https://eu.api.ovh.com/1.0", "ca": "https://ca.api.ovh.com/1.0", "us": "https://api.us.ovhcloud.com/1.0"}

    def __init__(self, settings: Mapping[str, str], **more: Any) -> None:
        super().__init__(settings, **more)
        self._api = self.API.get(self.settings["endpoint"], self.API["eu"])
        self._drift: int | None = None  # OVHcloud's clock less ours: its signatures are dated

    async def _signed(self, method: str, path: str, body: Any = None, absent: tuple[int, ...] = ()) -> Any:
        if self._drift is None:
            self._drift = int(await self._call("GET", f"{self._api}/auth/time")) - int(time.time())
        url = f"{self._api}{path}"
        stamp = str(int(time.time()) + self._drift)
        text = "" if body is None else json.dumps(body)  # as _call sends it
        s = self.settings
        signature = hashlib.sha1("+".join((s["application_secret"], s["consumer_key"], method, url, text, stamp)).encode(),
                                 usedforsecurity=False).hexdigest()
        return await self._call(method, url, body=body, absent=absent, headers={
            "X-Ovh-Application": s["application_key"], "X-Ovh-Consumer": s["consumer_key"], "X-Ovh-Timestamp": stamp,
            "X-Ovh-Signature": f"$1${signature}"})

    async def zone(self, name: str) -> str:
        for zone in candidates(name):
            if await self._signed("GET", f"/domain/zone/{quote(zone)}", absent=(404,)) is not None:
                return zone
        raise self._no_zone(name)

    async def add(self, name: str, value: str) -> None:
        zone = await self.zone(name)
        await self._signed("POST", f"/domain/zone/{quote(zone)}/record",
                           {"fieldType": "TXT", "subDomain": relative(name, zone), "target": value, "ttl": TTL})
        await self._signed("POST", f"/domain/zone/{quote(zone)}/refresh")

    async def remove(self, name: str, value: str) -> None:
        zone = await self.zone(name)
        path = f"/domain/zone/{quote(zone)}/record"
        removed = False
        for id in await self._signed("GET", f"{path}?fieldType=TXT&subDomain={quote(relative(name, zone))}") or ():
            record = await self._signed("GET", f"{path}/{int(id)}", absent=(404,))
            if record is not None and unquoted(str(record.get("target", ""))) == value:
                await self._signed("DELETE", f"{path}/{int(id)}", absent=(404,))
                removed = True
        if removed:
            await self._signed("POST", f"/domain/zone/{quote(zone)}/refresh")


class Cloudflare(Provider):
    code, title = "cloudflare", "Cloudflare"
    fields = (ProviderField("token", "API Token", "An API token with the permissions Zone > Zone > Read and Zone > DNS > "
                                                  "Edit for the domains below.", secret=True),)
    API = "https://api.cloudflare.com/client/v4/zones"

    async def _get(self, method: str, path: str, body: Any = None, absent: tuple[int, ...] = ()) -> Any:
        found = await self._call(method, f"{self.API}{path}", body=body, absent=absent,
                                 headers={"Authorization": f"Bearer {self.settings['token']}"})
        return None if found is None else found.get("result")

    async def _zone(self, name: str) -> tuple[str, str]:
        for zone in candidates(name):
            found = await self._get("GET", f"?name={quote(zone)}")
            if found:
                return zone, str(found[0]["id"])
        raise self._no_zone(name)

    async def zone(self, name: str) -> str:
        return (await self._zone(name))[0]

    async def add(self, name: str, value: str) -> None:
        _zone, id = await self._zone(name)
        await self._get("POST", f"/{quote(id)}/dns_records",
                        {"type": "TXT", "name": name.lower().rstrip("."), "content": f'"{value}"', "ttl": TTL})

    async def remove(self, name: str, value: str) -> None:
        _zone, id = await self._zone(name)
        found = await self._get("GET", f"/{quote(id)}/dns_records?type=TXT&name={quote(name.lower().rstrip('.'))}")
        for record in found or ():
            if unquoted(str(record.get("content", ""))) == value:
                await self._get("DELETE", f"/{quote(id)}/dns_records/{quote(str(record['id']))}", absent=(404,))


class DigitalOcean(Provider):
    code, title = "digitalocean", "DigitalOcean"
    fields = (ProviderField("token", "API Token", "A personal access token with the scopes domain:read, domain:create and "
                                                  "domain:delete.", secret=True),)
    API = "https://api.digitalocean.com/v2/domains"

    async def _domains(self, method: str, path: str, body: Any = None, absent: tuple[int, ...] = ()) -> Any:
        return await self._call(method, f"{self.API}/{path}", body=body, absent=absent,
                                headers={"Authorization": f"Bearer {self.settings['token']}"})

    async def zone(self, name: str) -> str:
        for zone in candidates(name):
            if await self._domains("GET", quote(zone), absent=(404,)) is not None:
                return zone
        raise self._no_zone(name)

    async def add(self, name: str, value: str) -> None:
        zone = await self.zone(name)
        await self._domains("POST", f"{quote(zone)}/records",
                            {"type": "TXT", "name": relative(name, zone) or "@", "data": value, "ttl": TTL})

    async def remove(self, name: str, value: str) -> None:
        zone = await self.zone(name)
        full = quote(name.lower().rstrip("."))
        found = await self._domains("GET", f"{quote(zone)}/records?type=TXT&name={full}&per_page=200")
        for record in found.get("domain_records", ()):
            if unquoted(str(record.get("data", ""))) == value:
                await self._domains("DELETE", f"{quote(zone)}/records/{int(record['id'])}", absent=(404,))


class Gandi(Provider):
    code, title = "gandi", "Gandi LiveDNS"
    fields = (ProviderField("token", "Personal Access Token", "A personal access token with the right to manage the domains' "
                                                              "technical configurations.", secret=True),)
    API = "https://api.gandi.net/v5/livedns/domains"

    async def _domains(self, method: str, path: str, body: Any = None, absent: tuple[int, ...] = ()) -> Any:
        return await self._call(method, f"{self.API}/{path}", body=body, absent=absent,
                                headers={"Authorization": f"Bearer {self.settings['token']}"})

    async def zone(self, name: str) -> str:
        for zone in candidates(name):
            if await self._domains("GET", quote(zone), absent=(404,)) is not None:
                return zone
        raise self._no_zone(name)

    async def _change(self, name: str, *, add: str = "", remove: str = "") -> None:
        """Gandi writes all of a name's values at once: the others are sent back as they are."""
        zone = await self.zone(name)
        path = f"{quote(zone)}/records/{quote(relative(name, zone) or '@')}/TXT"
        found = await self._domains("GET", path, absent=(404,))
        old = [unquoted(str(v)) for v in (found or {}).get("rrset_values", ())]
        new = [v for v in dict.fromkeys([*old, *([add] if add else [])]) if v != remove]
        if new == old:
            return
        if new:
            await self._domains("PUT", path, {"rrset_values": [f'"{v}"' for v in new], "rrset_ttl": TTL})
        else:
            await self._domains("DELETE", path, absent=(404,))

    async def add(self, name: str, value: str) -> None:
        await self._change(name, add=value)

    async def remove(self, name: str, value: str) -> None:
        await self._change(name, remove=value)


class Rfc2136(Provider):
    code, title = "rfc2136", "DNS server (RFC 2136 updates)"
    ALGORITHMS = ("hmac-sha256", "hmac-sha384", "hmac-sha512", "hmac-sha224", "hmac-sha1")
    fields = (
        ProviderField("server", "DNS Server", "The IP address of the zones' primary name server (BIND, Knot, PowerDNS...), "
                                              "which must accept updates signed with this key."),
        ProviderField("port", "Port", "53 on most servers (TCP is used).", default="53", required=False),
        ProviderField("key_name", "Key Name", "The TSIG key's name, as the server has it."),
        ProviderField("algorithm", "Key Algorithm", "The TSIG key's algorithm.", default="hmac-sha256",
                      choices=tuple((a, a.upper()) for a in ALGORITHMS)),
        ProviderField("secret", "Key Secret", "The TSIG key's secret, in base64.", secret=True),
    )

    def __init__(self, settings: Mapping[str, str], **more: Any) -> None:
        super().__init__(settings, **more)
        s = self.settings
        try:
            self._server = str(ipaddress.ip_address(s["server"]))
            self._port = int(s["port"])
        except ValueError:
            raise ProviderError(f"{self.title}: the server is an IP address, and its port a number") from None
        try:
            self._keyring = dns.tsigkeyring.from_text({s["key_name"]: (s["algorithm"], s["secret"])})
        except (ValueError, dns.exception.DNSException):
            raise ProviderError(f"{self.title}: the key's name or secret is not readable (base64 expected)") from None

    async def _send(self, message: dns.message.Message) -> dns.message.Message:
        try:
            return await dns.asyncquery.tcp(message, self._server, timeout=TIMEOUT, port=self._port)
        except dns.tsig.PeerError as exc:
            raise ProviderError(f"{self.title}: {self._server} refuses the key ({type(exc).__name__})") from None
        except (dns.exception.DNSException, OSError) as exc:
            raise ProviderError(f"{self.title}: {self._server} does not answer ({type(exc).__name__})") from None

    async def zone(self, name: str) -> str:
        for zone in candidates(name):
            query = dns.message.make_query(zone, dns.rdatatype.SOA)
            answer = await self._send(query)
            if any(r.rdtype == dns.rdatatype.SOA and r.name == dns.name.from_text(zone) for r in answer.answer):
                return zone
        raise self._no_zone(name)

    async def _update(self, name: str, value: str, *, add: bool) -> None:
        zone = await self.zone(name)
        update = dns.update.UpdateMessage(zone, keyring=self._keyring)
        text = f'"{value}"'
        owner = dns.name.from_text(name)
        if add:
            update.add(owner, TTL, "TXT", text)
        else:
            update.delete(owner, "TXT", text)
        code = (await self._send(update)).rcode()
        if code != dns.rcode.NOERROR:
            raise ProviderError(f"{self.title}: {self._server} refuses the update of {zone} ({dns.rcode.to_text(code)})")

    async def add(self, name: str, value: str) -> None:
        await self._update(name, value, add=True)

    async def remove(self, name: str, value: str) -> None:
        await self._update(name, value, add=False)


PROVIDERS: dict[str, type[Provider]] = {p.code: p for p in (Cloudflare, DigitalOcean, Gandi, Infomaniak, Ovh, Rfc2136)}

_SETTING_RE = re.compile(r"^[\x21-\x7e]{1,512}$")


def check_settings(code: str, settings: Mapping[str, str]) -> dict[str, str]:
    """{field: what is wrong with it}, for the values typed."""
    out = {}
    for f in PROVIDERS[code].fields:
        value = settings.get(f.key) or ""
        if f.choices and (value or f.default) not in {c for c, _name in f.choices}:
            out[f.key] = "Choose one of the values offered."
        elif value and not _SETTING_RE.match(value):
            out[f.key] = "No spaces, accents or control characters, 512 characters at most."
    return out
