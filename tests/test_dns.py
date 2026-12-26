"""The DNS providers' APIs, the CAA rules and the solver, without a network."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re

import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdatatype
import dns.rrset
import httpx
import pytest

from voiceclm.acme import Challenge
from voiceclm.dns import providers
from voiceclm.dns.lookup import Caa, DnsError, Lookup, caa_problems, caa_refuses, check_public
from voiceclm.dns.providers import PROVIDERS, ProviderError, check_settings
from voiceclm.dns.solver import DnsSolver, closest

NAME, ZONE = "_acme-challenge.a.example.net", "example.net"
SETTINGS = {
    "infomaniak": {"token": "secret-t"}, "cloudflare": {"token": "secret-t"}, "digitalocean": {"token": "secret-t"},
    "gandi": {"token": "secret-t"},
    "ovh": {"endpoint": "eu", "application_key": "app", "application_secret": "secret-a", "consumer_key": "secret-c"},
}


class Api:
    """The five HTTP APIs, each with one zone, example.net, that holds a TXT value already."""

    def __init__(self) -> None:
        self.records = {"1": (NAME, "already there"), "2": ("other.example.net", "value")}
        self.next = 3
        self.calls: list[str] = []
        self.status = 0

    def add(self, name: str, value: str) -> str:
        id, self.next = str(self.next), self.next + 1
        self.records[id] = (name, value.strip('"'))
        return id

    def values(self) -> list[str]:
        return [v for n, v in self.records.values() if n == NAME]

    def __call__(self, asked: httpx.Request) -> httpx.Response:
        self.calls.append(f"{asked.method} {asked.url.path}")
        if self.status:
            return httpx.Response(self.status, json={"message": "Invalid token"})
        body = json.loads(asked.content) if asked.content else None
        host = asked.url.host
        if host == "eu.api.ovh.com":
            return self.ovh(asked, body)
        assert asked.headers["authorization"] == "Bearer secret-t"
        return {"api.infomaniak.com": self.infomaniak, "api.cloudflare.com": self.cloudflare,
                "api.digitalocean.com": self.digitalocean, "api.gandi.net": self.gandi}[host](asked, body)

    def infomaniak(self, asked, body):
        zone, _, rest = asked.url.path.removeprefix("/2/zones/").partition("/")
        if zone != ZONE:
            return httpx.Response(403, json={"result": "error", "error": {"description": "Forbidden"}})
        if asked.method == "GET":
            return self.ok([{"id": int(i), "type": "TXT", "source": n.removesuffix(".example.net"), "target": f'"{v}"'}
                            for i, (n, v) in self.records.items()])
        if asked.method == "POST":
            assert body == {"type": "TXT", "source": "_acme-challenge.a", "target": body["target"], "ttl": 300}
            return self.ok({"id": self.add(f"{body['source']}.{ZONE}", body["target"])})
        del self.records[rest.removeprefix("records/")]
        return self.ok(True)

    @staticmethod
    def ok(data):
        return httpx.Response(200, json={"result": "success", "data": data})

    def cloudflare(self, asked, body):
        path = asked.url.path.removeprefix("/client/v4/zones")
        if not path:
            found = [{"id": "z1"}] if asked.url.params["name"] == ZONE else []
            return httpx.Response(200, json={"success": True, "result": found})
        if asked.method == "GET":
            return httpx.Response(200, json={"result": [{"id": i, "content": f'"{v}"'} for i, (n, v) in self.records.items()
                                                        if n == asked.url.params["name"]]})
        if asked.method == "POST":
            return httpx.Response(200, json={"result": {"id": self.add(body["name"], body["content"])}})
        del self.records[path.rsplit("/", 1)[1]]
        return httpx.Response(200, json={"result": {}})

    def digitalocean(self, asked, body):
        zone, _, rest = asked.url.path.removeprefix("/v2/domains/").partition("/")
        if zone != ZONE:
            return httpx.Response(404, json={"message": "not found"})
        if asked.method == "GET":
            wanted = asked.url.params.get("name")
            return httpx.Response(200, json={"domain_records": [
                {"id": int(i), "type": "TXT", "data": v} for i, (n, v) in self.records.items() if n == wanted]})
        if asked.method == "POST":
            return httpx.Response(201, json={"domain_record": {"id": self.add(f"{body['name']}.{ZONE}", body["data"])}})
        del self.records[rest.removeprefix("records/")]
        return httpx.Response(204)

    def gandi(self, asked, body):
        zone, _, rest = asked.url.path.removeprefix("/v5/livedns/domains/").partition("/")
        if zone != ZONE:
            return httpx.Response(404, json={"message": "not found"})
        if not rest:
            return httpx.Response(200, json={"fqdn": ZONE})
        name = f"{rest.split('/')[1]}.{ZONE}"
        if asked.method == "GET":
            values = [f'"{v}"' for n, v in self.records.values() if n == name]
            return httpx.Response(200, json={"rrset_values": values}) if values else httpx.Response(404, json={})
        self.records = {i: r for i, r in self.records.items() if r[0] != name}
        for value in (body or {}).get("rrset_values", ()):
            self.add(name, value)
        return httpx.Response(204 if asked.method == "DELETE" else 201, json=None if asked.method == "DELETE" else {})

    def ovh(self, asked, body):
        path = asked.url.path.removeprefix("/1.0")
        if path == "/auth/time":
            return httpx.Response(200, json=1_900_000_000)
        text = "+".join(("secret-a", "secret-c", asked.method, str(asked.url), asked.content.decode(),
                         asked.headers["x-ovh-timestamp"]))
        assert asked.headers["x-ovh-signature"] == "$1$" + hashlib.sha1(text.encode()).hexdigest()
        assert abs(int(asked.headers["x-ovh-timestamp"]) - 1_900_000_000) < 5
        zone, _, rest = path.removeprefix("/domain/zone/").partition("/")
        if zone != ZONE:
            return httpx.Response(404, json={"message": "This service does not exist"})
        if asked.method == "GET" and rest == "record":
            return httpx.Response(200, json=[int(i) for i, (n, _v) in self.records.items()
                                             if n == f"{asked.url.params['subDomain']}.{ZONE}"])
        if asked.method == "GET":
            id = rest.removeprefix("record/")
            return httpx.Response(200, json={"id": id, "target": f'"{self.records[id][1]}"'} if rest else {"name": ZONE})
        if asked.method == "DELETE":
            del self.records[rest.removeprefix("record/")]
        elif rest == "record":
            self.add(f"{body['subDomain']}.{ZONE}", body["target"])
        return httpx.Response(200, json=None)


@pytest.mark.parametrize("code", SETTINGS)
def test_a_value_is_added_next_to_the_others_and_only_it_is_removed(code):
    api = Api()

    async def go():
        provider = PROVIDERS[code](SETTINGS[code], transport=httpx.MockTransport(api))
        assert await provider.zone(NAME) == ZONE
        await provider.add(NAME, "one")
        await provider.add(NAME, "two")
        assert sorted(api.values()) == ["already there", "one", "two"]
        await provider.remove(NAME, "one")
        assert sorted(api.values()) == ["already there", "two"]
        await provider.remove(NAME, "one")  # already gone: no error
        with pytest.raises(ProviderError, match="holds no zone for a.example.org"):
            await provider.zone("_acme-challenge.a.example.org")
        await provider.aclose()

    asyncio.run(go())
    assert ("other.example.net", "value") in api.records.values()
    if code == "ovh":
        assert api.calls.count("POST /1.0/domain/zone/example.net/refresh") == 3  # not for what was not removed


@pytest.mark.parametrize("code", [c for c in SETTINGS if c != "infomaniak"])
def test_a_refused_key_is_said_without_the_key(code):
    api = Api()
    api.status = 403

    async def go():
        await PROVIDERS[code](SETTINGS[code], transport=httpx.MockTransport(api)).zone(NAME)

    with pytest.raises(ProviderError, match="refuses the account's key") as refused:
        asyncio.run(go())
    assert "secret" not in str(refused.value)


def test_infomaniak_says_a_bad_token_apart_from_a_zone_of_another_account():
    api = Api()
    api.status = 401

    async def go():
        await PROVIDERS["infomaniak"](SETTINGS["infomaniak"], transport=httpx.MockTransport(api)).zone(NAME)

    with pytest.raises(ProviderError, match="refuses the account's key"):
        asyncio.run(go())


RFC2136 = {"server": "192.0.2.53", "port": "53", "key_name": "clm.example.net", "algorithm": "hmac-sha256",
           "secret": "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0"}


def test_rfc2136_signs_an_update_of_the_right_zone(monkeypatch):
    sent = []

    async def tcp(message, where, **options):
        assert (where, options["port"]) == ("192.0.2.53", 53)
        answer = dns.message.make_response(dns.message.from_wire(message.to_wire(), keyring=message.keyring, ignore_trailing=True)
                                           if message.keyring else message)
        if message.opcode() == dns.opcode.UPDATE:
            sent.append(message)
        elif message.question[0].name == dns.name.from_text(ZONE):
            answer.answer.append(dns.rrset.from_text(f"{ZONE}.", 60, "IN", "SOA", "ns. admin. 1 2 3 4 5"))
        return answer

    monkeypatch.setattr(providers.dns.asyncquery, "tcp", tcp)

    async def go():
        provider = PROVIDERS["rfc2136"](RFC2136)
        await provider.add(NAME, "one")
        await provider.remove(NAME, "one")

    asyncio.run(go())
    assert [m.question[0].name.to_text() for m in sent] == ["example.net.", "example.net."]
    assert all(m.keyname == dns.name.from_text("clm.example.net") for m in sent)
    assert '300 IN TXT "one"' in sent[0].to_text() and 'NONE TXT "one"' in sent[1].to_text()


def test_the_settings_are_checked():
    assert check_settings("ovh", {**SETTINGS["ovh"], "endpoint": "mars"}).keys() == {"endpoint"}
    assert check_settings("gandi", {"token": "with a space"}).keys() == {"token"}
    assert not check_settings("rfc2136", RFC2136)
    with pytest.raises(ProviderError, match="Personal Access Token not set"):
        PROVIDERS["gandi"]({})
    with pytest.raises(ProviderError, match="IP address"):
        PROVIDERS["rfc2136"]({**RFC2136, "server": "ns.example.net"})


# ----- CAA -----------------------------------------------------------------------------------

ME, OTHER = "https://acme.example.net/acct/1", "https://acme.example.net/acct/2"


@pytest.mark.parametrize(("records", "refused"), [
    ([], False),
    ([("issue", "letsencrypt.org")], False),
    ([("issue", "example.com")], True),
    ([("issue", ";")], True),
    ([("issue", "example.com"), ("issue", "letsencrypt.org")], False),
    ([("issue", f"letsencrypt.org; accounturi={ME}")], False),
    ([("issue", f"letsencrypt.org;accounturi={OTHER}")], True),
    ([("issue", f"letsencrypt.org; accounturi={OTHER}"), ("issue", f"letsencrypt.org; accounturi={ME}")], False),
    ([("issue", "letsencrypt.org; validationmethods=http-01")], True),
    ([("issue", "letsencrypt.org; validationmethods=http-01,dns-01")], False),
    ([("iodef", "mailto:admin@example.net")], False),
    ([("issuewild", "example.com")], False),
])
def test_caa_records(records, refused):
    assert caa_refuses([Caa(0, *r) for r in records], ME) is refused


def test_caa_for_a_wildcard_and_a_critical_property():
    assert caa_refuses([Caa(0, "issue", "letsencrypt.org"), Caa(0, "issuewild", ";")], ME, wildcard=True)
    assert not caa_refuses([Caa(0, "issue", "letsencrypt.org")], ME, wildcard=True)
    assert caa_refuses([Caa(128, "unknown", "x")], ME)


class Dns:
    """What the public DNS answers."""

    def __init__(self) -> None:
        self.caa_records: dict[str, list[Caa]] = {}
        self.aliases: dict[str, str] = {}
        self.at: dict[str, list[set[str] | None]] = {}  # server -> what it answers, one after the other
        self.resolved: set[str] = set()

    async def caa(self, domain):
        return domain.split(".", 1)[1], self.caa_records.get(domain, [])

    async def alias(self, name):
        return self.aliases.get(name, name)

    async def zone(self, name):
        return ZONE

    async def name_servers(self, zone):
        return list(self.at)

    async def texts_at(self, server, name):
        answers = self.at[server]
        return answers.pop(0) if len(answers) > 1 else answers[0]

    async def texts(self, name):
        return self.resolved


def test_the_record_to_add_is_written_out_once_per_domain():
    look = Dns()
    look.caa_records = {n: [Caa(0, "issue", "example.com")] for n in ("a.example.net", "b.example.net")}
    problems = asyncio.run(caa_problems(look, ["a.example.net", "b.example.net", "c.example.org"], ME))
    assert len(problems) == 1 and f'CAA 0 issue "letsencrypt.org; accounturi={ME}"' in problems[0]


class Internal(Lookup):
    """A company's DNS: it answers for example.net itself, and for no top-level domain."""

    def __init__(self, addresses) -> None:
        super().__init__(["192.0.2.53"])
        self.addresses = addresses

    async def _ask(self, name, kind):
        if name == "net":
            raise DnsError("the DNS gives no answer for net (CAA): NoNameservers")
        if kind == "SOA":
            return [name] if name == "example.net" else []
        if kind == "NS":
            return [dns.rdata.from_text("IN", "NS", "ns.example.net.")]
        if kind == "A":
            return [dns.rdata.from_text("IN", "A", a) for a in self.addresses]
        return []


def test_a_top_level_domain_that_does_not_answer_is_no_error():
    assert asyncio.run(Internal(["10.0.0.53"]).caa("cucm.example.net")) == ("cucm.example.net", [])


@pytest.mark.parametrize(("addresses", "internal"), [
    (["10.0.0.53", "172.16.0.53"], True), (["10.0.0.53", "9.9.9.9"], False), (["9.9.9.9"], False), ([], False)])
def test_an_internal_dns_is_told_from_the_public_one(addresses, internal):
    """Its CAA records are not Let's Encrypt's, and a new record never reaches its name servers."""
    look = Internal(addresses)
    names = ["cucm.example.net", "*.example.net"]
    if not internal:
        return asyncio.run(check_public(look, names))
    with pytest.raises(DnsError, match=r"answer for example\.net themselves.*Set public DNS servers"):
        asyncio.run(check_public(look, names))


# ----- the solver ---------------------------------------------------------------------------------


class Writer:
    title = "Fake"

    def __init__(self, fails: bool = False) -> None:
        self.log, self.fails = [], fails

    async def add(self, name, value):
        self.log.append(("add", name, value))

    async def remove(self, name, value):
        self.log.append(("remove", name, value))
        if self.fails:
            raise ProviderError("no")


def solver(look: Dns, writers, domains, seconds: float = 100):
    now = [0.0]

    async def sleep(delay):
        now[0] += delay

    said = []
    return DnsSolver(look, domains, writers, said.append, seconds=seconds, sleep=sleep, clock=lambda: now[0]), said


def test_the_closest_domain_wins():
    domains = {"example.net": 1, "lab.example.net": 2, "example.org": 3}
    assert closest("_acme-challenge.a.lab.example.net", domains) == 2
    assert closest("_acme-challenge.example.net", domains) == 1
    assert closest("_acme-challenge.notexample.net", domains) is None


def test_each_name_goes_to_its_own_account_and_aliases_are_followed():
    look, one, two = Dns(), Writer(), Writer()
    look.at = {"192.0.2.1": [{"v1", "v2", "v3"}]}
    look.aliases = {"_acme-challenge.c.example.com": "c.validation.example.org"}
    it, _said = solver(look, {1: one, 2: two}, {"example.net": 1, "example.org": 2})

    async def go():
        await it.publish([Challenge("a.example.net", "v1"), Challenge("b.example.org", "v2"), Challenge("c.example.com", "v3")])
        await it.withdraw()

    asyncio.run(go())
    assert one.log == [("add", "_acme-challenge.a.example.net", "v1"), ("remove", "_acme-challenge.a.example.net", "v1")]
    assert [(what, name) for what, name, _v in two.log] == [
        ("add", "_acme-challenge.b.example.org"), ("add", "c.validation.example.org"),
        ("remove", "c.validation.example.org"), ("remove", "_acme-challenge.b.example.org")]


def test_nothing_is_written_when_a_domain_has_no_account():
    one = Writer()
    it, _said = solver(Dns(), {1: one}, {"example.net": 1})
    with pytest.raises(ProviderError, match="no DNS account holds b.example.org"):
        asyncio.run(it.publish([Challenge("a.example.net", "v1"), Challenge("b.example.org", "v2")]))
    assert not one.log


def test_it_waits_for_every_name_server_that_answers():
    look = Dns()
    look.at = {"192.0.2.1": [set(), {"v1"}], "192.0.2.2": [set(), set(), {"v1"}], "192.0.2.3": [None]}
    it, _said = solver(look, {1: Writer()}, {"example.net": 1})
    asyncio.run(it.publish([Challenge("a.example.net", "v1")]))
    assert look.at["192.0.2.2"] == [{"v1"}]


def test_with_no_name_server_reachable_the_resolver_decides():
    look = Dns()
    look.at, look.resolved = {"192.0.2.1": [None]}, {"v1"}
    it, _said = solver(look, {1: Writer()}, {"example.net": 1})
    asyncio.run(it.publish([Challenge("a.example.net", "v1")]))


def test_a_record_that_never_arrives_is_an_error_and_still_removed():
    look, one = Dns(), Writer(fails=True)
    look.at = {"192.0.2.1": [set()]}
    it, said = solver(look, {1: one}, {"example.net": 1})

    async def go():
        with pytest.raises(DnsError, match="has not reached all the name servers"):
            await it.publish([Challenge("a.example.net", "v1")])
        await it.withdraw()

    asyncio.run(go())
    assert one.log[-1][0] == "remove" and re.search("could not be removed", said[-1])
