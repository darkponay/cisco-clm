"""Cisco Expressway (C or E, X14.3 and later): its certificates, through its REST "provisioning" API.

What this client does, and why it does it that way:
- The key never leaves the server: it generates the key and the request (generate_csr), a CA signs the
  request elsewhere, and only the certificate comes back.
- Basic authentication, and an X-CSRF-Header header on every request that writes (its value does not
  matter, but without it the server refuses, from X14.2 on). Certificates go up as a multipart "file".
- Everything is per server: the peers of a cluster do not replicate certificates, nor their trusted CAs.
  A server checks its peers against its OWN list of trusted CAs only and ignores the intermediates they
  present, so an issuer's chain must be appended on every Expressway, not only on the renewed one. The
  alarm of a missing one (25031, "FQDN in PTR record ... does not match SAN entries") says nothing of it.
- The server takes the certificate alone (the leaf); its chain goes to the list of trusted CAs, first.
- A new certificate is presented only after a full restart of the system.
- One certificate request at a time: uploading a certificate to a slot (server or client) invalidates the
  key pending in the other one. The client slot is therefore only ever filled by a copy of the server's.
- Never a bare TLS connection (as "openssl s_client" makes): the Automated Intrusion Protection counts it
  as a protocol violation and ends up blocking Cisco CLM's address. Only real HTTPS requests are sent.

Requests go one at a time, and nothing is sent twice: neither a request that writes, nor a password the
server refused. When to do what, and in which order, is the caller's.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import html
import json
import logging
import re
import ssl
import textwrap
from collections.abc import Iterable
from dataclasses import dataclass
from html.parser import HTMLParser
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any
from urllib.parse import quote, quote_plus

import httpx

from ciscoclm.certinfo import CertInfo, describe, from_pem
from ciscoclm.devices.errors import DeviceAuthError, DeviceError, DeviceUnreachable, DeviceUntrusted
from ciscoclm.devices.soap import url_host
from ciscoclm.devices.tls import refused

_CERTS = "/api/provisioning/certs"
_CSR = f"{_CERTS}/generate_csr"
_SERVER = f"{_CERTS}/server"
_CLIENT = f"{_CERTS}/client"
_TRUSTED = f"{_CERTS}/root"
_COPY = f"{_CERTS}/copy_server_as_client"
_ACME = f"{_CERTS}/acme/settings"
_RESTART = "/api/provisioning/restart"
_CERT_PAGE = "/servercertificate"  # the web page behind copy_server_as_client on X15.5.0

_MESSAGE_CHARS = 240  # of a server's own message
_REDIRECTS = 5  # followed on the web pages
_BEGIN, _END = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
_CERT_BLOCK = re.compile(f"{_BEGIN}.*?{_END}", re.DOTALL)
_CSR_BLOCK = re.compile(r"-----BEGIN CERTIFICATE REQUEST-----(.*?)-----END CERTIFICATE REQUEST-----", re.DOTALL)
_TAGS = re.compile(r"<(script|style)\b.*?</\1\s*>|<[^>]*>", re.DOTALL | re.IGNORECASE)

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Subject:
    """The names of a certificate request. The server requires the country, the province, the locality and
    the organization."""

    common_name: str
    country: str
    province: str
    locality: str
    organization: str
    organizational_unit: str = ""
    email: str = ""


class ExpresswayClient:
    """One Expressway, for one run. `tls`: whom to trust (tls.server_context); it is always checked before
    the password is sent. After a refusal (401 or 403) the instance sends the password no more."""

    def __init__(self, host: str, username: str, password: str, tls: ssl.SSLContext, *, timeout: float = 90.0,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.host = host
        self._base = f"https://{url_host(host)}"
        self._username = username
        self._password = password
        self._tls = tls
        self._timeout = timeout
        self._transport = transport
        self._lock = asyncio.Lock()  # one request at a time: two together could both be refused
        self._refused: str | None = None  # the account is refused: no request with it any more
        self._web_refused: str | None = None  # only its web login is: the API still answers
        token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        self._secrets = {s for s in (password, quote(password, safe=""), quote_plus(password),
                                     json.dumps(password)[1:-1], html.escape(password), token) if s}
        # The API needs no session, so it keeps no cookie: each request stands by its Basic credentials.
        self._api_http = self._http(auth=httpx.BasicAuth(username, password),
                                    cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])))

    def _http(self, **options: Any) -> httpx.AsyncClient:
        """trust_env=False: an appliance is reached directly, never through a proxy of the environment."""
        return httpx.AsyncClient(verify=self._tls, timeout=self._timeout, transport=self._transport,
                                 trust_env=False, follow_redirects=False, **options)

    async def aclose(self) -> None:
        await self._api_http.aclose()

    async def __aenter__(self) -> ExpresswayClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # The certificates in place

    async def server_certificate(self) -> CertInfo | None:
        """The certificate installed as the server's (None: none is). It may not be the one presented yet:
        see served_certificate."""
        return await self._installed(_SERVER, "give its server certificate")

    async def client_certificate(self) -> CertInfo | None:
        """The certificate it presents as a client, to its peers (None: none is installed)."""
        return await self._installed(_CLIENT, "give its client certificate")

    async def served_certificate(self) -> CertInfo:
        """The certificate the server presents now, read from the connection of a real HTTPS request: "GET /",
        without the password. A new connection each time, so it is never the certificate of an earlier one.
        Whatever the server answers (an error while it starts, say), its certificate was presented.

        The connection is checked like any other. To see a renewal through, the caller needs a client whose
        TLS context accepts both certificates: the one presented until the restart AND the one just
        installed, server_context([*what is set for the server, new_leaf_pem]). With only the old one, the
        renewed server raises DeviceUntrusted; with only the new one, the server not restarted yet does. If
        one of these certificates is a CA's, the name and the dates are checked too (see tls.py).

        While the server restarts this raises DeviceUnreachable: ask again later, with a short timeout."""
        async with self._http() as http:
            try:
                async with http.stream("GET", f"{self._base}/") as response:
                    stream = response.extensions.get("network_stream")
                    connection = stream.get_extra_info("ssl_object") if stream is not None else None
                    der = connection.getpeercert(binary_form=True) if connection is not None else None
                    await response.aread()  # a whole request, as a browser's
            except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
                raise self._transport_error(exc, "show its web page") from None
        if not der:
            raise DeviceError(f"{self.host} showed no TLS certificate on its web page's connection")
        return describe(der)

    async def _installed(self, path: str, what: str) -> CertInfo | None:
        try:
            response = await self._api("GET", path, what)
        except DeviceError as exc:
            if exc.status == 404:
                return None
            raise
        certs, damaged = self._certificates(response.text, what)
        if damaged:  # even with others after it: they are not the slot's
            raise DeviceError(f"{self.host} gave a damaged certificate when asked to {what}")
        return certs[0] if certs else None

    # A new server certificate

    async def delete_csr(self) -> bool:
        """Discard the server slot's pending certificate request and its key. False: there was none.

        To be called before generate_csr, which the server refuses (HTTP 409) while a request is pending: its
        own ACME client leaves one behind. When the server refuses to discard, whether there was anything
        to discard is read, not guessed from its message."""
        try:
            await self._api("DELETE", _CSR, "discard its pending certificate request")
        except (DeviceAuthError, DeviceUnreachable, DeviceUntrusted):
            raise
        except DeviceError as exc:
            if await self._csr_pending():
                raise
            log.debug("%s had no pending certificate request: %s", self.host, exc)
            return False
        return True

    async def _csr_pending(self) -> bool:
        try:
            response = await self._api("GET", _CSR, "give its pending certificate request")
        except DeviceError as exc:
            if exc.status is not None and 400 <= exc.status < 500 and not isinstance(exc, DeviceAuthError):
                return False  # it answers, and has none to give
            raise
        return "BEGIN CERTIFICATE REQUEST" in response.text

    async def generate_csr(self, subject: Subject, sans: Iterable[str], key_length: int, key_type: str) -> str:
        """Have the server generate a key and a certificate request for its server certificate; the request's
        PEM. `key_type`: "RSA" or "ECDSA" ("" : the server's default); `key_length` 0: the server's default.
        The names go as given. The certificate in place stays until upload_server_certificate."""
        body: dict[str, Any] = {
            "Country": subject.country,
            "Province": subject.province,
            "Locality": subject.locality,
            "Organization": subject.organization,
        }
        optional = {
            "CommonName": subject.common_name,
            "OrganizationalUnit": subject.organizational_unit,
            "Email": subject.email,
            "KeyLength": key_length,
            "PublicKeyAlgorithm": key_type,
            "SubjectAlternativeNames": list(sans),
        }
        body.update({key: value for key, value in optional.items() if value})
        await self._api("POST", _CSR, "generate a certificate request", json=body)
        response = await self._api("GET", _CSR, "give its pending certificate request")
        return self._csr_pem(response.text)

    def _csr_pem(self, body: str) -> str:
        """The request in an answer: PEM text as is, or in JSON (alone, or in an object)."""
        found = _CSR_BLOCK.search("\n".join(_texts(body)).replace("\\n", "\n"))
        if found is None:
            raise DeviceError(f"{self.host} generated a certificate request but did not give it")
        try:
            der = base64.b64decode("".join(found[1].split()), validate=True)
        except (binascii.Error, ValueError):
            raise DeviceError(f"{self.host} gave a damaged certificate request") from None
        lines = textwrap.wrap(base64.b64encode(der).decode("ascii"), 64)
        return "\n".join(["-----BEGIN CERTIFICATE REQUEST-----", *lines, "-----END CERTIFICATE REQUEST-----", ""])

    async def upload_server_certificate(self, leaf_pem: str) -> None:
        """Install the certificate signed from the last generate_csr. The certificate alone: append its chain
        first (append_trusted). The server presents it after its next restart."""
        certs = self._given([leaf_pem])
        if len(certs) != 1:
            raise DeviceError(f"{self.host} takes the server certificate alone, without its chain: nothing was sent")
        await self._upload(_SERVER, "server.pem", certs[0], "install its server certificate")

    async def copy_server_as_client(self) -> None:
        """Make the server certificate, with its key, also the one it presents as a client to its peers; then
        check that it is. Applied by the next restart, too.

        A copy, because uploading to the client slot refuses a certificate without the clientAuth usage,
        which public CAs no longer issue; the copy does not look at it. X15.5.1 has it in the API; on X15.5.0
        (HTTP 404) it goes through the web page's form. Not between generate_csr and
        upload_server_certificate: it would invalidate the pending key. If client_certificate() already is
        server_certificate(), there is nothing to copy."""
        server = await self.server_certificate()
        if server is None:
            raise DeviceError(f"{self.host} has no server certificate to copy as its client certificate")
        try:
            await self._api("POST", _COPY, "copy its server certificate as its client certificate", json={})
        except DeviceError as exc:
            if exc.status != 404:
                raise
            await self._copy_by_form(server)
        client = await self.client_certificate()
        if client is None or client.der != server.der:
            now = "it has none" if client is None else (
                f"it still is {client.common_name}, valid from {client.not_before[:10]}")
            raise DeviceError(f"{self.host} did not copy its server certificate as its client certificate: {now}")

    # The trusted CAs

    async def trusted_cas(self) -> list[CertInfo]:
        """Its list of trusted CAs. A certificate Cisco CLM cannot read is in it all the same (readable
        False); one whose PEM text is damaged is left out, with a warning in the log. An answer that is not
        a list of certificates raises: it is never taken for an empty list."""
        certs, damaged = await self._trusted()
        if damaged:
            log.warning("%s: %d certificate(s) of its list of trusted CAs are damaged and left out",
                        self.host, damaged)
        return certs

    async def _trusted(self) -> tuple[list[CertInfo], int]:
        what = "list its trusted CAs"
        response = await self._api("GET", _TRUSTED, what)
        certs, damaged = self._certificates(response.text, what)
        if not certs and not damaged and response.text.strip() not in ("", '""', "[]", "{}", "null"):
            raise DeviceError(f"{self.host} answered without any certificate when asked to {what}: "
                              f"{self._said(response)}")
        return certs, damaged

    async def append_trusted(self, pems: Iterable[str]) -> int:
        """Add to its list of trusted CAs the certificates (PEM texts, of one or several each) that are not in
        it; how many were added. It takes effect without a restart.

        They are compared by their whole content, not by their subject: a CA can have several certificates of
        one subject (self-signed and cross-signed, or renewed), and each counts. The server refuses one it
        already has, hence the reading first (some versions answer HTTP 500, not "already exists"). One it
        says it has although it is not in the list is not counted, and is logged."""
        wanted = self._given([pems] if isinstance(pems, str) else pems)
        if not wanted:
            return 0
        present = {c.der for c in await self.trusted_cas()}
        added = 0
        for cert in wanted:
            if cert.der in present:
                continue
            present.add(cert.der)
            try:
                await self._upload(_TRUSTED, "ca.pem", cert, "add a trusted CA")
            except DeviceError as exc:
                if exc.status is None or "already exists" not in str(exc).lower():
                    raise
                log.warning("%s says that it already trusts %s (SHA-256 %s), which its list did not show: not added",
                            self.host, cert.common_name, cert.sha256)
            else:
                added += 1
        return added

    async def remove_trusted(self, cert: CertInfo) -> bool:
        """Remove one certificate from its list of trusted CAs. False: it was not in it.

        The API cannot remove one: the whole list is reset to the factory's, then the others are put back and
        checked. Meanwhile the server may refuse its peers, and nothing else may write to the list. If that
        fails, the list as it was is put back, and the error says so; those that could not be are named in
        it, and written in the log to be added by hand. Refused beforehand: to empty the list, or to
        reset one with a damaged certificate, which could not be put back. Some versions do not reset a list
        an administrator filled: nothing is lost then, and it raises. Not to be cancelled halfway."""
        listed, damaged = await self._trusted()
        others = [c for c in listed if c.der != cert.der]
        if len(others) == len(listed):
            return False
        name = cert.common_name
        if not others:
            raise DeviceError(f"{name} is the only trusted CA of {self.host}: it is not removed")
        if damaged:
            raise DeviceError(f"{name} is not removed from the trusted CAs of {self.host}: that resets the whole list, "
                              f"and {damaged} damaged certificate(s) of it could not be put back")
        why = ""
        try:
            await self._api("DELETE", _TRUSTED, "reset its list of trusted CAs")
        except (DeviceAuthError, DeviceUntrusted):
            raise  # refused before it did anything
        except DeviceError as exc:
            why = str(exc)  # it may have done it all the same: the list says
        now, reason = await self._put_back(others)
        if _lacking(others, now):
            now, again = await self._put_back(listed)
            why = again or why or reason
            lost = _lacking(others, now)
            for c in lost:
                log.error("%s: may be missing from its list of trusted CAs, to be checked and added by hand: %s\n%s",
                          self.host, c.common_name, c.pem)
            if lost:
                names = ", ".join(c.common_name for c in lost)
                raise DeviceError(f"the list of trusted CAs of {self.host} was to be reset to remove {name}, and is "
                                  f"not whole or cannot be checked: see that {names} are on its Trusted CA "
                                  f"certificate page, or add them there (their text is in the log). {why}")
        if now is not None and cert.der not in now:
            return True
        if why:
            raise DeviceError(f"{name} could not be removed from the trusted CAs of {self.host}, whose list is as it "
                              f"was: {why}")
        raise DeviceError(f"{self.host} still trusts {name} after its list was reset: this version's API cannot remove "
                          "it. Nothing was lost; remove it on its Trusted CA certificate page")

    async def _put_back(self, certs: list[CertInfo]) -> tuple[set[bytes] | None, str]:
        """Add those that its list of trusted CAs lacks. Returns what the list then holds (None: it cannot be
        read) and the last error. One the server refuses does not keep the next ones from being put back."""
        why = ""
        present: set[bytes] = set()
        try:
            present = {c.der for c in await self.trusted_cas()}
        except (DeviceAuthError, DeviceUnreachable, DeviceUntrusted) as exc:
            return None, str(exc)
        except DeviceError as exc:  # then all are sent: the server refuses those it has
            why = str(exc)
        for cert in certs:
            if cert.der in present:
                continue
            try:
                await self._upload(_TRUSTED, "ca.pem", cert, "add a trusted CA")
            except (DeviceAuthError, DeviceUnreachable, DeviceUntrusted) as exc:
                why = str(exc)
                break
            except DeviceError as exc:
                why = str(exc)
        try:
            return {c.der for c in await self.trusted_cas()}, why
        except DeviceError as exc:
            return None, str(exc)

    # The server itself

    async def set_native_acme(self, enabled: bool) -> None:
        """Switch the server's own ACME client for its server certificate: "Automated" or "Disabled". To be
        disabled before Cisco CLM manages the certificate, or it renews over it. Only that setting changes:
        the others are read and sent back, and nothing is sent when they cannot be read, or when the setting
        already is right."""
        wanted = "Automated" if enabled else "Disabled"
        which = {"certType": "server"}
        response = await self._api("GET", _ACME, "give its ACME settings", params=which)
        try:
            settings = json.loads(response.text)
        except ValueError:
            settings = None
        if not isinstance(settings, dict):
            raise DeviceError(f"{self.host} answered something that is not its ACME settings: {self._said(response)}")
        if settings.get("AcmeManaged") == wanted:
            return
        settings.pop("Message", None)  # the answer's, not a setting
        settings["AcmeManaged"] = wanted
        await self._api("POST", _ACME, "change its ACME settings", params=which, json=settings)

    async def restart(self) -> None:
        """Ask for a full restart of the system, which applies a new certificate, and do not wait for it: calls
        and remote access drop for a few minutes. DeviceUnreachable here may mean that it is restarting:
        served_certificate tells."""
        await self._api("POST", _RESTART, "restart", json={})

    # The web page's form (X15.5.0)

    async def _copy_by_form(self, server: CertInfo) -> None:
        """Send the server certificate in place again on the web page that uploads it, with its key kept and
        "also as the client certificate" ticked. Whether it worked is for the caller to check: the page
        ignores in silence a form it does not like."""
        log.info("%s has no API to copy its server certificate as its client certificate: through its web page",
                 self.host)
        button = "Upload server certificate data"
        async with self._http() as web:  # a session of its own, with its cookies
            login = await self._web(web, "POST", "/login", "log in to its web pages", data={
                "submitbutton": "Login", "formbutton": "Login", "username": self._username, "password": self._password})
            if _is_login_page(login.text):
                raise self._web_login_refused()
            page = await self._web(web, "GET", _CERT_PAGE, "show its server certificate page")
            if _is_login_page(page.text):
                raise self._web_login_refused()
            session = next((i.get("value") for i in _inputs(page.text) if i.get("name") == "sessionid"), None)
            if not session:
                # A refused login, or a page that changed: the password is not sent again to find out.
                self._web_refused = (f"{self.host} did not show its server certificate page as Cisco CLM knows it (no "
                                     f"sessionid): check that the account {self._username} has web access, or copy the "
                                     "server certificate as the client certificate there by hand")
                raise DeviceError(self._web_refused)
            self._secrets.add(session)
            # submitbutton: the page's script fills it on a click; without it the form does nothing.
            await self._web(web, "POST", _CERT_PAGE, "copy its server certificate as its client certificate", data={
                "sessionid": session,
                "submitbutton": button,
                "action": ["set_private_key", "set_server_cert"],
                "skip_key_reupload": "skip_key_reupload",
                "cert_context_client_and_server": "true",
                "formbutton": button,
            }, files={"server_certificate": _file("server.pem", server)})

    async def _web(self, web: httpx.AsyncClient, method: str, path: str, what: str, **content: Any) -> httpx.Response:
        """A request to the web pages and the page it leads to: redirections are followed on this server only,
        by a GET, so that a form (and the password in it) is never sent a second time."""
        response = await self._send(web, method, self._base + path, what, web=True, **content)
        for _ in range(_REDIRECTS):
            if not response.has_redirect_location:
                break
            try:
                target = response.url.join(response.headers["location"])
            except httpx.InvalidURL:
                raise DeviceError(f"{self.host} redirected to an invalid address when asked to {what}") from None
            here = response.url
            if (target.scheme, target.host, target.port) != (here.scheme, here.host, here.port):
                raise DeviceError(f"{self.host} redirected to another server when asked to {what}: not followed")
            if response.request.method != "GET" and response.status_code in (307, 308):
                raise DeviceError(f"{self.host} asked to send a form again when asked to {what}: not sent")
            response = await self._send(web, "GET", target, what, web=True)
        if not response.is_success:
            raise self._http_error(response, what)
        return response

    def _web_login_refused(self) -> DeviceAuthError:
        self._web_refused = (f"{self.host} refuses the web login of the account {self._username}, although its API "
                             "accepts it: check that the account has web access (Users > Administrator accounts)")
        return DeviceAuthError(self._web_refused)

    # Requests

    async def _api(self, method: str, path: str, what: str, **content: Any) -> httpx.Response:
        """One request to the API; `what` completes "when asked to" in the errors."""
        headers = {} if method == "GET" else {"X-CSRF-Header": "cisco-clm"}
        response = await self._send(self._api_http, method, self._base + path, what, headers=headers, **content)
        if not response.is_success:
            raise self._http_error(response, what)
        if method == "GET" and response.text.lstrip()[:1] == "<":
            raise DeviceError(f"{self.host} answered with a web page, not its API's answer, when asked to {what}")
        return response

    async def _upload(self, path: str, filename: str, cert: CertInfo, what: str) -> None:
        await self._api("POST", path, what, files={"file": _file(filename, cert)})

    async def _send(self, http: httpx.AsyncClient, method: str, url: httpx.URL | str, what: str, *, web: bool = False,
                    **content: Any) -> httpx.Response:
        """Send one request once. Any status is returned, except a refusal of the account."""
        async with self._lock:
            known = self._refused or (self._web_refused if web else None)
            if known:
                raise DeviceAuthError(f"{known} (not sent again)")
            try:
                response = await http.request(method, url, **content)
            except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
                raise self._transport_error(exc, what) from None
            # A server may repeat a cookie in an error; a very short one is no secret.
            self._secrets.update(c.value for c in response.cookies.jar if c.value and len(c.value) >= 8)
            status = response.status_code
            if status not in (401, 403):
                return response
            if web:
                self._web_refused = (f"{self.host} refuses the account {self._username} on its web pages (HTTP "
                                     f"{status}): check that it has web access (Users > Administrator accounts)")
                raise DeviceAuthError(self._web_refused, status=status)
            self._refused = (f"{self.host} refuses the account {self._username} or its password (HTTP {status}): check "
                             "the password, and that the account has API access (Users > Administrator accounts)")
            raise DeviceAuthError(self._refused, status=status)

    def _transport_error(self, exc: Exception, what: str) -> DeviceError:
        reason = refused(exc)
        if reason is not None:
            return DeviceUntrusted(f"{self.host} presents a TLS certificate that is not trusted ({reason}): nothing "
                                   "was sent. If its certificate was replaced, compare it and set it, or its CA, on "
                                   "the server's page")
        text = self._clean(str(exc)) or type(exc).__name__
        if isinstance(exc, httpx.TransportError | OSError):
            return DeviceUnreachable(f"no answer from {self.host} when asked to {what}: {text}")
        return DeviceError(f"{self.host} could not be asked to {what}: {text}")

    def _http_error(self, response: httpx.Response, what: str) -> DeviceError:
        said = self._said(response)
        return DeviceError(f"{self.host} answered HTTP {response.status_code} when asked to {what}"
                           + (f": {said}" if said else ""), status=response.status_code)

    def _said(self, response: httpx.Response) -> str:
        """The server's own message: its JSON's "Message", else its text without tags."""
        text = response.text
        try:
            answer = json.loads(text)
        except ValueError:
            answer = None
        if isinstance(answer, dict) and isinstance(answer.get("Message"), str) and answer["Message"].strip():
            text = answer["Message"]
        elif text.lstrip()[:1] == "<":
            text = html.unescape(_TAGS.sub(" ", self._redact(text)))
        return self._clean(text)

    def _clean(self, text: str) -> str:
        """On one line, short, and without a password, a cookie or a token (removed before it is cut, so that
        no half of one is left)."""
        text = self._redact(text)
        text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
        return text if len(text) <= _MESSAGE_CHARS else text[:_MESSAGE_CHARS].rstrip() + "..."

    def _redact(self, text: str) -> str:
        for secret in sorted(self._secrets, key=len, reverse=True):
            text = text.replace(secret, "***")
        return text

    # Certificates in and out

    def _certificates(self, body: str, what: str) -> tuple[list[CertInfo], int]:
        """The certificates of an answer, in PEM whatever is around it (a multipart body, JSON), and how many
        of them are damaged. A cut answer raises: it would hide the certificates after the cut."""
        text = "\n".join(_texts(body))
        if text.count(_BEGIN) != text.count(_END):
            raise DeviceError(f"{self.host} gave an incomplete answer when asked to {what}")
        certs: list[CertInfo] = []
        damaged = 0
        for block in _CERT_BLOCK.findall(text):
            try:
                certs += from_pem(block)
            except ValueError:
                damaged += 1
        return certs, damaged

    def _given(self, pems: Iterable[str]) -> list[CertInfo]:
        """The certificates the caller gives to send."""
        certs: list[CertInfo] = []
        for pem in pems:
            try:
                found = from_pem(pem)
            except ValueError as exc:
                raise DeviceError(f"nothing was sent to {self.host}: {exc}") from None
            if not found:
                raise DeviceError(f"nothing was sent to {self.host}: there is no certificate in the text to send")
            certs += found
        return certs


def _lacking(certs: list[CertInfo], present: set[bytes] | None) -> list[CertInfo]:
    return [c for c in certs if present is None or c.der not in present]


def _file(filename: str, cert: CertInfo) -> tuple[str, bytes, str]:
    return filename, cert.pem.encode("ascii"), "application/octet-stream"


def _texts(body: str) -> list[str]:
    """The texts of an answer: itself or, when it is JSON, every string in it."""
    try:
        answer = json.loads(body)
    except ValueError:
        return [body]
    found: list[str] = []

    def walk(value: object) -> None:
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, dict | list):
            for item in value.values() if isinstance(value, dict) else value:
                walk(item)

    walk(answer)
    return found


class _Inputs(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "input":
            self.found.append({name: value or "" for name, value in attrs})


def _inputs(page: str) -> list[dict[str, str]]:
    """The attributes of each <input> of a web page."""
    parser = _Inputs()
    parser.feed(page)
    parser.close()
    return parser.found


def _is_login_page(page: str) -> bool:
    """The page that asks for the account: after a login, it was refused."""
    return {"username", "password"} <= {i.get("name", "") for i in _inputs(page)}
