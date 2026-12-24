"""The ACME client against a Let's Encrypt in memory that checks every signature."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from ciscoclm import ca, pki
from ciscoclm.acme import AcmeClient, AcmeError, Challenge, b64, new_key, thumbprint
from tests.fakenet import authority, public, request

BASE = "https://acme.example.net"


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class LetsEncrypt:
    """RFC 8555, the part Cisco CLM uses. `answers`: what goes wrong."""

    def __init__(self) -> None:
        self.nonces: set[str] = set()
        self.count = 0
        self.keys: dict[str, dict] = {}  # account URL -> its JWK
        self.contacts: list = []
        self.seen: list[str] = []
        self.names: list[str] = []
        self.published: set[tuple[str, str]] = set()
        self.validated: set[str] = set()
        self.bad_nonces = 0
        self.problem: dict | None = None
        self.csr = b""
        self.polls = 1  # answers "processing" this often

    def nonce(self) -> str:
        self.count += 1
        self.nonces.add(f"n{self.count}")
        return f"n{self.count}"

    def answer(self, status: int, body, **headers) -> httpx.Response:
        headers = {"Replay-Nonce": self.nonce(), **headers}
        if isinstance(body, str):
            return httpx.Response(status, text=body, headers=headers)
        return httpx.Response(status, json=body, headers=headers)

    def __call__(self, asked: httpx.Request) -> httpx.Response:
        path = asked.url.path
        if path == "/directory":
            return httpx.Response(200, json={"newNonce": f"{BASE}/nonce", "newAccount": f"{BASE}/account",
                                             "newOrder": f"{BASE}/order", "meta": {"termsOfService": f"{BASE}/terms.pdf"}})
        if path == "/nonce":
            return httpx.Response(200, headers={"Replay-Nonce": self.nonce()})
        assert asked.headers["content-type"] == "application/jose+json"
        message = json.loads(asked.content)
        header = json.loads(unb64(message["protected"]))
        assert header["url"] == str(asked.url) and ("jwk" in header) != ("kid" in header)
        if self.bad_nonces:
            self.bad_nonces -= 1
            return self.answer(400, {"type": "urn:ietf:params:acme:error:badNonce", "detail": "again"})
        self.nonces.remove(header["nonce"])  # each works once
        self.verify(header.get("jwk") or self.keys[header["kid"]], header["alg"], message)
        payload = json.loads(unb64(message["payload"])) if message["payload"] else None
        self.seen.append(path)
        return self.route(path, payload, header)

    @staticmethod
    def verify(jwk: dict, alg: str, message: dict) -> None:
        data = f"{message['protected']}.{message['payload']}".encode()
        signature = unb64(message["signature"])

        def number(name: str) -> int:
            return int.from_bytes(unb64(jwk[name]), "big")

        if alg == "RS256":
            key = rsa.RSAPublicNumbers(number("e"), number("n")).public_key()
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
            return
        assert alg == "ES256" and len(signature) == 64
        key = ec.EllipticCurvePublicNumbers(number("x"), number("y"), ec.SECP256R1()).public_key()
        key.verify(encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")), data,
                   ec.ECDSA(hashes.SHA256()))

    def route(self, path: str, payload, header) -> httpx.Response:
        if path == "/account":
            known = next((url for url, jwk in self.keys.items() if jwk == header["jwk"]), None)
            if payload.get("onlyReturnExisting") and known is None:
                return self.answer(400, {"type": "urn:ietf:params:acme:error:accountDoesNotExist", "detail": "No account"})
            if known is None:
                assert payload["termsOfServiceAgreed"] is True
                known = f"{BASE}/acct/{len(self.keys) + 1}"
                self.keys[known] = header["jwk"]
                self.contacts.append(payload.get("contact"))
            return self.answer(200, {"status": "valid"}, Location=known)
        if self.problem is not None and path == "/order":
            return self.answer(403, self.problem)
        if path == "/order":
            self.names = [i["value"] for i in payload["identifiers"]]
            return self.answer(201, self.order("pending"), Location=f"{BASE}/order/1")
        if path.startswith("/authz/"):
            name = self.names[int(path[7:])]
            done = name in self.validated
            return self.answer(200, {
                "status": "valid" if done else "invalid" if self.problem else "pending",
                "identifier": {"type": "dns", "value": name.removeprefix("*.")},
                "challenges": [{"type": "http-01", "url": "x", "token": "x"},
                               {"type": "dns-01", "url": f"{BASE}/challenge/{path[7:]}", "token": f"token{path[7:]}",
                                **({"error": self.problem} if self.problem else {})}]})
        if path.startswith("/challenge/"):
            assert payload == {}
            name = self.names[int(path[11:])]
            digest = hashlib.sha256(f"token{path[11:]}.{thumbprint(self.keys[header['kid']])}".encode()).digest()
            if (f"_acme-challenge.{name.removeprefix('*.')}", b64(digest)) in self.published:
                self.validated.add(name)
            return self.answer(200, {"status": "processing"})
        if path == "/finalize":
            assert set(self.names) <= self.validated
            self.csr = unb64(payload["csr"])
            return self.answer(200, self.order("processing"))
        if path == "/order/1":
            self.polls -= 1
            return self.answer(200, self.order("processing" if self.polls >= 0 else "valid"))
        if path.startswith("/cert"):
            root, issuing, key = public()
            other_root, other, other_key, _k = authority("Other", "Example")
            pem = x509.load_der_x509_csr(self.csr).public_bytes(serialization.Encoding.PEM).decode()
            if path == "/cert/2":
                from ciscoclm.certinfo import from_pem
                signed = ca.sign_request(pem, from_pem(other_root)[0], from_pem(other)[0], other_key, 90)
                return self.answer(200, signed.leaf.pem + other)
            signed = ca.sign_request(pem, root, issuing, key, 90)
            return self.answer(200, signed.leaf.pem + issuing.pem,
                               Link=f'<{BASE}/directory>;rel="index", <{BASE}/cert/2>;rel="alternate"')
        raise AssertionError(path)

    def order(self, status: str) -> dict:
        return {"status": status, "finalize": f"{BASE}/finalize", "certificate": f"{BASE}/cert/1",
                "authorizations": [f"{BASE}/authz/{i}" for i in range(len(self.names))]}


class Records:
    def __init__(self, server: LetsEncrypt, *, publishes: bool = True) -> None:
        self.server, self.publishes = server, publishes
        self.challenges: list[Challenge] = []
        self.withdrawn = 0

    async def publish(self, challenges) -> None:
        self.challenges = list(challenges)
        if self.publishes:
            self.server.published |= {(c.record, c.value) for c in challenges}

    async def withdraw(self) -> None:
        self.withdrawn += 1


def client(server: LetsEncrypt, key: str | None = None) -> AcmeClient:
    async def no_wait(_seconds: float) -> None:
        pass

    return AcmeClient(f"{BASE}/directory", key or new_key(), transport=httpx.MockTransport(server), sleep=no_wait)


RSA_KEY = pki.key_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))


@pytest.mark.parametrize("key", [None, RSA_KEY])
def test_a_certificate_from_the_account_to_the_chain(key):
    server = LetsEncrypt()
    records = Records(server)
    csr = request("a.example.net", ["b.example.org", "*.c.example.net"])

    async def go():
        acme = client(server, key)
        assert await acme.register("admin@example.net", agreed=True) == f"{BASE}/acct/1"
        return await acme.obtain(csr, records, lambda _text: None)

    signed = asyncio.run(go())
    assert server.contacts == [["mailto:admin@example.net"]]
    assert server.names == ["a.example.net", "b.example.org", "*.c.example.net"]
    assert [c.record for c in records.challenges] == ["_acme-challenge.a.example.net", "_acme-challenge.b.example.org",
                                                      "_acme-challenge.c.example.net"]
    assert records.withdrawn == 1
    assert pki.same_key(pki.load_request(csr), signed.leaf) and [c.common_name for c in signed.chain] == ["YR1"]


def test_an_existing_account_is_found_again_by_its_key():
    server, key = LetsEncrypt(), new_key()

    async def go():
        with pytest.raises(AcmeError) as refused:
            await client(server, key).register(existing=True)
        assert refused.value.kind == "accountDoesNotExist"
        first = await client(server, key).register(agreed=True)
        assert await client(server, key).register(existing=True) == first

    asyncio.run(go())
    assert len(server.keys) == 1


def obtain(server: LetsEncrypt, records: Records, preferred: str = ""):
    async def go():
        acme = client(server)
        await acme.register(agreed=True)
        return await acme.obtain(request("a.example.net"), records, lambda _text: None, preferred)

    return asyncio.run(go())


def test_a_refused_nonce_is_replaced():
    server = LetsEncrypt()
    server.bad_nonces = 2
    assert obtain(server, Records(server)).leaf.names == ("a.example.net",)


def test_a_refused_order_says_why_and_for_which_name():
    server = LetsEncrypt()

    async def go():
        acme = client(server)
        await acme.register(agreed=True)
        server.problem = {"type": "urn:ietf:params:acme:error:caa", "detail": "Refused", "subproblems": [
            {"identifier": {"type": "dns", "value": "a.example.net"}, "detail": "CAA record prevents issuance"}]}
        await acme.obtain(request("a.example.net"), Records(server), lambda _text: None)

    with pytest.raises(AcmeError, match="Refused; a.example.net: CAA record prevents issuance") as refused:
        asyncio.run(go())
    assert refused.value.kind == "caa"


def test_the_records_are_withdrawn_when_the_validation_fails():
    server = LetsEncrypt()
    records = Records(server, publishes=False)

    async def go():
        acme = client(server)
        await acme.register(agreed=True)

        async def publish(challenges):
            server.problem = {"type": "urn:ietf:params:acme:error:dns", "detail": "NXDOMAIN"}

        records.publish = publish
        await acme.obtain(request("a.example.net"), records, lambda _text: None)

    with pytest.raises(AcmeError, match="did not validate a.example.net: NXDOMAIN"):
        asyncio.run(go())
    assert records.withdrawn == 1 and "/finalize" not in server.seen


def test_validate_stops_before_the_certificate():
    server = LetsEncrypt()
    records = Records(server)

    async def go():
        acme = client(server)
        await acme.register(agreed=True)
        await acme.validate(request("a.example.net"), records, lambda _text: None)

    asyncio.run(go())
    assert server.validated == {"a.example.net"} and "/finalize" not in server.seen and records.withdrawn == 1


def test_a_name_validated_already_needs_no_record():
    server = LetsEncrypt()
    server.validated = {"a.example.net"}
    records = Records(server)
    obtain(server, records)
    assert not records.challenges


@pytest.mark.parametrize(("preferred", "issuer"), [("", "YR1"), ("Other Root", "Other"), ("No Such Root", "YR1")])
def test_the_preferred_chain_is_taken_if_offered(preferred, issuer):
    server = LetsEncrypt()
    assert obtain(server, Records(server), preferred).leaf.issuer_name == issuer


def test_an_endless_order_is_given_up():
    server = LetsEncrypt()
    server.polls = 10**6
    with pytest.raises(AcmeError, match="has not finished the certificate"):
        obtain(server, Records(server))


def test_an_unreachable_service_is_one_sentence():
    def refuse(_request):
        raise httpx.ConnectError("no route")

    async def go():
        await AcmeClient(f"{BASE}/directory", new_key(), transport=httpx.MockTransport(refuse)).terms()

    with pytest.raises(AcmeError, match="cannot be reached"):
        asyncio.run(go())
