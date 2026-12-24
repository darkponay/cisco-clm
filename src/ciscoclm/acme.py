"""Let's Encrypt (ACME, RFC 8555): certificates for requests made by the servers themselves.

Only what Cisco CLM needs: one account per service (production, staging), the DNS challenge, an order for
a request it was given. Requests are signed with the account's key (JWS); the key of a certificate never
comes here.

The account matters beyond its key: a domain's CAA record may name it ("accounturi=..."), and then only
this account can get certificates for the domain. So its address is shown, and dns/lookup.py checks the
records before anything is ordered.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import re
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from ciscoclm.pki import PkiError, PrivateKey, Signed, key_pem, load_key, load_request, request_names, sign, split_chain

log = logging.getLogger(__name__)

TIMEOUT = 30.0
POLL_SECONDS = 3.0
POLL_LIMIT = 300.0  # an authorization or an order still pending after this long is given up
NONCE_TRIES = 4
USER_AGENT = "cisco-clm"
ERROR = "urn:ietf:params:acme:error:"

Say = Callable[[str], None]


class AcmeError(Exception):
    """Let's Encrypt refused, or could not be reached. `kind`: the last part of its error type
    ("caa", "rateLimited", "unauthorized"...), "" when it gave none."""

    def __init__(self, message: str, kind: str = "") -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class Challenge:
    """What must be published for one name: the TXT record _acme-challenge.<domain>."""

    domain: str  # without "*."
    value: str

    @property
    def record(self) -> str:
        return f"_acme-challenge.{self.domain}"


class Solver(Protocol):
    """What publishes the challenges' records (dns/solver.py)."""

    async def publish(self, challenges: Sequence[Challenge]) -> None: ...  # returns once they can be read

    async def withdraw(self) -> None: ...


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def new_key() -> str:
    """A new account key (P-256), in PEM."""
    return key_pem(ec.generate_private_key(ec.SECP256R1()))


def _jwk(key: PrivateKey) -> tuple[str, dict[str, str]]:
    """(the signature algorithm, the public key as a JWK)."""
    numbers = key.public_key().public_numbers()
    if isinstance(key, rsa.RSAPrivateKey):
        return "RS256", {"e": b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")), "kty": "RSA",
                         "n": b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big"))}
    curves = {"secp256r1": ("ES256", "P-256", 32), "secp384r1": ("ES384", "P-384", 48)}
    if key.curve.name not in curves:
        raise PkiError(f"Let's Encrypt takes no account key on the curve {key.curve.name}")
    algorithm, curve, size = curves[key.curve.name]
    return algorithm, {"crv": curve, "kty": "EC", "x": b64(numbers.x.to_bytes(size, "big")),
                       "y": b64(numbers.y.to_bytes(size, "big"))}


def thumbprint(jwk: dict[str, str]) -> str:
    """RFC 7638."""
    return b64(hashlib.sha256(json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode()).digest())


class AcmeClient:
    """One of Let's Encrypt's services, for one account."""

    def __init__(self, directory: str, key: str, account: str = "", *, transport: httpx.AsyncBaseTransport | None = None,
                 sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self._key = load_key(key)
        self._algorithm, self._jwk = _jwk(self._key)
        self.account = account  # its URL, "" until register()
        self._directory_url = directory
        self._directory: dict[str, Any] = {}
        self._nonce: str | None = None
        self._sleep = sleep
        self._http = httpx.AsyncClient(timeout=TIMEOUT, transport=transport, headers={"User-Agent": USER_AGENT})

    async def aclose(self) -> None:
        await self._http.aclose()

    # ----- signed requests -------------------------------------------------------------

    async def _send(self, method: str, url: str, **more: Any) -> httpx.Response:
        try:
            return await self._http.request(method, url, **more)
        except httpx.HTTPError as exc:
            raise AcmeError(f"Let's Encrypt cannot be reached ({type(exc).__name__}: {exc})") from None

    async def directory(self) -> dict[str, Any]:
        if not self._directory:
            answer = await self._send("GET", self._directory_url)
            found = _json(answer) if answer.status_code == 200 else {}
            if not {"newNonce", "newAccount", "newOrder"} <= set(found):
                raise AcmeError(f"Let's Encrypt's directory is not readable (HTTP {answer.status_code})")
            self._directory = found
        return self._directory

    async def terms(self) -> str:
        """The address of the subscriber agreement in force."""
        return str((await self.directory()).get("meta", {}).get("termsOfService", ""))

    async def _post(self, url: str, payload: dict[str, Any] | None, *, jwk: bool = False) -> httpx.Response:
        """A signed request; payload None: a "POST-as-GET", which reads. Sent again only when Let's
        Encrypt refused its nonce (it then did nothing with it)."""
        body = "" if payload is None else b64(json.dumps(payload).encode())
        for attempt in range(1, NONCE_TRIES + 1):
            if self._nonce is None:
                answer = await self._send("HEAD", (await self.directory())["newNonce"])
                self._nonce = answer.headers.get("replay-nonce")
                if not self._nonce:
                    raise AcmeError("Let's Encrypt gave no nonce")
            header: dict[str, Any] = {"alg": self._algorithm, "nonce": self._nonce, "url": url}
            header.update({"jwk": self._jwk} if jwk else {"kid": self.account})
            protected = b64(json.dumps(header).encode())
            signature = b64(sign(self._key, f"{protected}.{body}".encode("ascii")))
            self._nonce = None
            answer = await self._send(
                "POST", url, content=json.dumps({"protected": protected, "payload": body, "signature": signature}),
                headers={"Content-Type": "application/jose+json"})
            self._nonce = answer.headers.get("replay-nonce")
            if answer.status_code < 400:
                return answer
            problem = _json(answer)
            if problem.get("type") == f"{ERROR}badNonce" and attempt < NONCE_TRIES:
                continue
            raise _error(problem, answer)
        raise AssertionError("unreachable")

    # ----- the account --------------------------------------------------------------------

    async def register(self, contact: str = "", *, agreed: bool = False, existing: bool = False) -> str:
        """The account's URL. Creates it if this key has none, or only looks it up (`existing`)."""
        payload: dict[str, Any] = {"onlyReturnExisting": True} if existing else {"termsOfServiceAgreed": agreed}
        if contact and not existing:
            payload["contact"] = [f"mailto:{contact}"]
        answer = await self._post((await self.directory())["newAccount"], payload, jwk=True)
        self.account = answer.headers.get("location", "")
        if not self.account:
            raise AcmeError("Let's Encrypt gave no account address")
        return self.account

    # ----- a certificate ------------------------------------------------------------------

    async def obtain(self, request_pem: str, solver: Solver, say: Say, preferred_chain: str = "") -> Signed:
        """The certificate for a server's request."""
        request = load_request(request_pem)
        order, order_url = await self._authorized(request_names(request), solver, say)
        order = _json(await self._post(order["finalize"], {"csr": b64(request.public_bytes(Encoding.DER))}))
        waited = 0.0
        while order.get("status") in ("processing", "pending", "ready"):
            waited = await self._wait(None, waited, "the certificate")
            order = _json(await self._post(order_url, None))
        if order.get("status") != "valid" or not order.get("certificate"):
            raise _error(order.get("error") or {}, None)
        return await self._download(order["certificate"], preferred_chain)

    async def validate(self, request_pem: str, solver: Solver, say: Say) -> None:
        """Everything obtain() does before the certificate: Let's Encrypt validates every name, and the
        order is left there. Nothing is issued, so nothing counts against its weekly limits; the
        validations stay good for a real order made soon after."""
        await self._authorized(request_names(load_request(request_pem)), solver, say)

    async def _authorized(self, names: Sequence[str], solver: Solver, say: Say) -> tuple[dict[str, Any], str]:
        """An order whose names are all validated, and its address. The records `solver` publishes are
        withdrawn whatever happens."""
        if not names:
            raise PkiError("the request names nothing")
        answer = await self._post((await self.directory())["newOrder"],
                                  {"identifiers": [{"type": "dns", "value": n} for n in names]})
        order, order_url = _json(answer), answer.headers.get("location", "")
        waiting: list[tuple[str, dict[str, Any]]] = []  # (authorization's URL, its dns-01 challenge)
        challenges: list[Challenge] = []
        for url in order.get("authorizations", ()):
            authorization = _json(await self._post(url, None))
            if authorization.get("status") == "valid":  # validated for an earlier order, still good
                continue
            domain = str(authorization.get("identifier", {}).get("value", ""))
            found = next((c for c in authorization.get("challenges", ()) if c.get("type") == "dns-01"), None)
            if found is None:
                raise AcmeError(f"Let's Encrypt offers no DNS validation for {domain}")
            waiting.append((url, found))
            digest = hashlib.sha256(f"{found['token']}.{thumbprint(self._jwk)}".encode("ascii")).digest()
            challenges.append(Challenge(domain, b64(digest)))
        if not challenges:
            return order, order_url
        try:
            await solver.publish(challenges)
            say(f"Let's Encrypt validates {', '.join(dict.fromkeys(c.domain for c in challenges))}")
            for _url, challenge in waiting:
                await self._post(challenge["url"], {})
            for url, _challenge in waiting:
                await self._validated(url)
        finally:
            await solver.withdraw()
        return order, order_url

    async def _validated(self, url: str) -> None:
        waited = 0.0
        while True:
            answer = await self._post(url, None)
            authorization = _json(answer)
            status = authorization.get("status")
            if status == "valid":
                return
            if status != "pending":
                domain = authorization.get("identifier", {}).get("value", "?")
                failed = next((c["error"] for c in authorization.get("challenges", ()) if c.get("error")), {})
                error = _error(failed, None)
                raise AcmeError(f"Let's Encrypt did not validate {domain}: {error}", error.kind)
            waited = await self._wait(answer, waited, "the validation")

    async def _wait(self, answer: httpx.Response | None, waited: float, what: str) -> float:
        if waited >= POLL_LIMIT:
            raise AcmeError(f"Let's Encrypt still has not finished {what} after {POLL_LIMIT / 60:.0f} minutes")
        after = answer.headers.get("retry-after", "") if answer is not None else ""
        delay = min(max(float(after), 1.0), 30.0) if after.isdigit() else POLL_SECONDS
        await self._sleep(delay)
        return waited + delay

    async def _download(self, url: str, preferred: str) -> Signed:
        answer = await self._post(url, None)
        first = split_chain(answer.text)
        if not preferred or _ends_with(first, preferred):
            return first
        for other in re.findall(r'<([^>]+)>\s*;\s*rel="?alternate"?', ", ".join(answer.headers.get_list("link"))):
            chain = split_chain((await self._post(other, None)).text)
            if _ends_with(chain, preferred):
                return chain
        log.warning("Let's Encrypt offers no chain ending with %r: the usual one is used", preferred)
        return first


def _ends_with(signed: Signed, root: str) -> bool:
    return bool(signed.chain) and signed.chain[-1].issuer_name.casefold() == root.casefold()


def _json(answer: httpx.Response) -> dict[str, Any]:
    try:
        found = answer.json()
    except ValueError:
        return {}
    return found if isinstance(found, dict) else {}


def _error(problem: dict[str, Any], answer: httpx.Response | None) -> AcmeError:
    """Let's Encrypt's own words, with the names each part of them is about."""
    kind = str(problem.get("type", "")).removeprefix(ERROR)
    detail = " ".join(str(problem.get("detail", "")).split())
    parts = [f"{p.get('identifier', {}).get('value', '?')}: {p.get('detail', '')}" for p in _dicts(problem.get("subproblems"))]
    if not detail and not parts:
        detail = f"HTTP {answer.status_code}" if answer is not None else "no reason given"
    return AcmeError("; ".join([detail, *parts] if detail else parts)[:1000], kind)


def _dicts(value: object) -> Iterable[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []
