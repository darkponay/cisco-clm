"""The certificates of a Cisco VOS server: CUCM, IM&P or Unity Connection, release 14 or later.

Two interfaces of the server, both with the platform (OS) administrator's account:

- the certificate management REST interface ("platformcom"): the certificates in use, the trust
  stores, the requests (CSRs) and the uploads;
- the "Generate CSR" form of Cisco Unified OS Administration ("cmplatform"), for cup-xmpp and
  cup-xmpp-ECDSA only. The REST interface ignores every name it is given for them and puts only the
  server's own name in the request; the form is where the server adds the presence domains.

What was learned on real servers, and must stay so:

- An identity upload takes the leaf certificate only. With the whole chain, the server compares its
  request with one of the CAs and answers "CSR SAN and Certificate SAN does not match". The CAs go to
  the trust store, first (upload_trust).
- A certificate already in a trust store, uploaded again, makes the server answer HTTP 500 "Unknown
  Error Occured": read the store (trust) and upload only what is missing.
- An identity upload can answer HTTP 500 although the certificate is installed: read it back
  (identity), for up to a minute, before calling that a failure.
- A multi-server CSR is pushed by the publisher to the other servers over HTTPS. One that serves an
  expired certificate makes the push fail with a message that does not say so: look at what each
  serves first (served_certificate).
- The interface runs in Cisco Tomcat. While that restarts it answers HTTP 503, then 404, and the CLI
  says STARTED a little before it answers again: a 404 is not always "no such certificate".
"""

from __future__ import annotations

import asyncio
import binascii
import html
import json
import logging
import re
import secrets
import ssl
from base64 import b64decode, b64encode
from collections.abc import Iterable, Iterator, Sequence
from http.cookiejar import CookieJar, DefaultCookiePolicy

import httpx

from ciscoclm.certinfo import CertInfo, from_pem
from ciscoclm.cucm.soap import url_host
from ciscoclm.cucm.uds import basic_auth_header
from ciscoclm.devices.errors import DeviceAuthError, DeviceError, DeviceUnreachable, DeviceUntrusted
from ciscoclm.devices.tls import refused

API = "/platformcom/api/v1/certmgr/config"
CSR = f"{API}/csr"
IDENTITY = f"{API}/identity/certificate"
IDENTITY_UPLOAD = f"{API}/identity/certificates"
TRUST = f"{API}/trust/certificate"
TRUST_UPLOAD = f"{API}/trust/certificates"

GUI = "/cmplatform/"
GUI_LOGIN = "/cmplatform/j_security_check"
GUI_CSR = "/cmplatform/certificateGenerateNewCsr.do"
GUI_HELPER = "/cmplatform/ajaxHelper.do"

MAX_MESSAGE = 240  # characters of a server's own words in an error
MAX_REDIRECTS = 10

# What the helper adds to a presence domain, and the page removes before it sends the form: "-xmpp",
# which some releases return masked.
_DOMAIN_MARKERS = ("-xmpp", "-***p")

_CSR_PEM = re.compile(r"-----BEGIN CERTIFICATE REQUEST-----(.+?)-----END CERTIFICATE REQUEST-----", re.DOTALL)
_FORM_TOKEN = re.compile(r'name="token"[^>]*value="([^"]+)"')
_LOGIN_FORM = re.compile(r"""name\s*=\s*["']?j_password\b""", re.IGNORECASE)
_GUI_STATUS = re.compile(r'<(\w+)\b[^>]*class="?(?:ErrorText|SuccessText|status)"?[^>]*>(.*?)</\1',
                         re.IGNORECASE | re.DOTALL)
_HIDDEN = re.compile(r"<(script|style)\b.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_TAG = re.compile(r"<[^>]+>")
_ABSENT = re.compile(r"not found|does(?: not|n't) exist|no such|no (?:pending )?(?:csr|certificate)\b", re.IGNORECASE)
_COMMON_NAME = re.compile(r"(?:^|, )CN=(.*?)(?=, (?:[A-Za-z]+|[0-9.]+)=|$)", re.DOTALL)

log = logging.getLogger(__name__)


class VosClient:
    """One server, for one run. Requests go one at a time, and nothing is sent again by itself. Once the
    server has refused the account, nothing more is sent to it: each refusal counts toward its lockout."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        tls: ssl.SSLContext,
        *,
        timeout: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.host = host
        self._username = username
        self._password = password
        self._tls = tls
        self._timeout = timeout
        self._transport = transport
        self._lock = asyncio.Lock()
        self._refused = ""
        self._api = self._client(
            headers={"Authorization": basic_auth_header(username, password), "Accept": "application/json"},
            # No session: each request logs in by itself, so none depends on one that a restart of
            # Cisco Tomcat has ended.
            cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])),
        )

    def _client(self, **settings) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=f"https://{url_host(self.host)}",
            verify=self._tls,
            timeout=self._timeout,
            transport=self._transport,
            # A connection per request: one the server has closed meanwhile would fail an upload, which
            # cannot be sent again without knowing whether it was done.
            limits=httpx.Limits(max_keepalive_connections=0),
            trust_env=False,  # straight to the server, never through a proxy of the environment
            **settings,
        )

    async def aclose(self) -> None:
        await self._api.aclose()

    async def __aenter__(self) -> VosClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # --- certificates in use ---

    async def identity(self, service: str) -> CertInfo | None:
        """The certificate the server holds for `service` ("tomcat", "CallManager-ECDSA"...), None if it
        has none. It is the installed one: the service serves it only once restarted."""
        what = f"reading the {service} certificate"
        response = await self._request(what, "GET", IDENTITY, params={"service": service})
        if _absent(response):
            return None
        self._check(response, what)
        texts = list(_texts(response))
        try:
            for text in texts:
                if found := from_pem(text):
                    return found[0]
        except ValueError as exc:
            raise DeviceError(f"{self.host}: {what} failed: {exc}") from None
        if _says_none(response, "certificate"):
            return None
        raise DeviceError(f"{self.host}: {what} failed: the answer holds no certificate")

    async def upload_identity(self, service: str, leaf_pem: str) -> None:
        """Install the certificate signed for the pending CSR of `service`. The leaf only, never its
        chain (see above): a text with several certificates is a ValueError, and nothing is sent.

        An error does not prove that nothing was installed: read identity() back before giving up."""
        if len(from_pem(leaf_pem)) != 1:
            raise ValueError("an identity upload takes one certificate, the leaf, without its chain")
        what = f"uploading the {service} certificate"
        body = {"service": service, "certificates": [leaf_pem.strip()]}
        self._check(await self._request(what, "POST", IDENTITY_UPLOAD, json=body), what)

    # --- trust stores ---

    async def trust(self, service: str) -> list[CertInfo]:
        """The certificates of the <service>-trust store.

        One that is not well-formed is listed all the same, and one whose base64 is damaged is left out
        (and logged). A store that cannot be read is an error, never an empty list: an empty list means
        "upload everything", and what is already there makes the server answer HTTP 500."""
        what = f"reading the {service}-trust store"
        response = await self._request(what, "GET", TRUST, params={"service": service})
        self._check(response, what)
        data = _json(response)
        if not isinstance(data, dict) or not isinstance(entries := data.get("certificates", ""), list | None):
            raise DeviceError(f"{self.host}: {what} failed: the answer is not the list of certificates expected")
        certs: list[CertInfo] = []
        damaged = 0
        for entry in entries or []:  # {"certificate": "<PEM>"}, or the PEM itself
            text = entry.get("certificate") if isinstance(entry, dict) else entry
            try:
                found = from_pem(_unescaped(text)) if isinstance(text, str) else []
            except ValueError:
                found = []
            certs += found
            damaged += not found
        if damaged and not certs:
            raise DeviceError(f"{self.host}: {what} failed: none of its {damaged} entries is a readable certificate")
        if damaged:
            log.warning("%s: %d entries of the %s-trust store are not readable certificates: left out",
                        self.host, damaged, service)
        return certs

    async def upload_trust(self, services: Sequence[str], pems: Sequence[str], description: str) -> None:
        """Add CA certificates to the trust stores of `services`. Only certificates that are missing
        there: the server answers HTTP 500 for one it already has."""
        if not pems:
            return
        what = f"uploading {len(pems)} CA certificate(s) to {', '.join(f'{s}-trust' for s in services)}"
        body = {"service": list(services), "certificates": list(pems), "description": description}
        self._check(await self._request(what, "POST", TRUST_UPLOAD, json=body), what)

    async def delete_trust(self, service: str, cert: CertInfo) -> None:
        """Remove one certificate from the <service>-trust store. It cannot be undone.

        The server wants the name of its file, not the certificate's (keystore_filename); a name it does
        not have is an error and removes nothing."""
        what = f'removing "{one_line(cert.common_name, 80)}" from the {service}-trust store'
        try:
            filename = keystore_filename(cert)
        except ValueError as exc:
            raise DeviceError(f"{self.host}: {what} failed: {exc}") from None
        params = {"service": service, "filename": filename}
        self._check(await self._request(what, "DELETE", TRUST, params=params), what)

    # --- certificate signing requests ---

    async def generate_csr(self, service: str, distribution: str, common_name: str, sans: Iterable[str]) -> str:
        """A new CSR for `service`, in PEM. `distribution`: "this-server", or "multi-server", which the
        publisher pushes to the other servers of the cluster.

        HTTP 409 means that a CSR is already pending: it is deleted, and the request sent once more."""
        what = f"generating the {service} CSR"
        body = {"service": service, "distribution": distribution, "commonName": common_name, "altNames": list(sans)}
        response = await self._request(what, "POST", CSR, json=body)
        if response.status_code == 409:
            await self.delete_csr(service)
            response = await self._request(what, "POST", CSR, json=body)
        self._check(response, what)
        csr = self._csr_of(response, what)
        if csr is None:
            raise DeviceError(f"{self.host}: {what} failed: the answer holds no CSR")
        return csr

    async def pending_csr(self, service: str) -> str | None:
        """The CSR the server keeps for `service` until its certificate is uploaded, None if there is none."""
        what = f"reading the pending {service} CSR"
        response = await self._request(what, "GET", CSR, params={"service": service})
        if _absent(response):
            return None
        self._check(response, what)
        csr = self._csr_of(response, what)
        if csr is None and not _says_none(response, "csr"):
            raise DeviceError(f"{self.host}: {what} failed: the answer holds no CSR")
        return csr

    async def delete_csr(self, service: str) -> None:
        """Delete the pending CSR of `service`; that there is none is not an error.

        Also for after an upload: the server's Certificate List shows "CSR Only" as long as the used CSR
        is there, although the new certificate is installed."""
        what = f"deleting the pending {service} CSR"
        response = await self._request(what, "DELETE", CSR, params={"service": service})
        if not _absent(response):
            self._check(response, what)

    async def generate_csr_gui(self, service: str, common_name: str) -> tuple[str, list[str]]:
        """A new CSR for cup-xmpp or cup-xmpp-ECDSA, made with the form of Cisco Unified OS Administration
        as a browser does. Returns its PEM and the names the form was filled in with.

        The names are the ones the server proposes on that page, so a presence domain added on IM&P is
        in the next certificate with nothing to set. With no `common_name`, the server's own is used,
        with "-EC" after the host name for an ECDSA certificate, as the page does: the two certificates
        then have different subjects. The new CSR replaces a pending one."""
        ecdsa = service.upper().endswith("-ECDSA")
        what = f"generating the {service} CSR in OS Administration"
        async with self._client() as web:  # its cookies are the session; it ends with this method
            # The first page gives the session the login then belongs to.
            await self._browse(web, what, "GET", GUI)
            login = await self._browse(
                web, what, "POST", GUI_LOGIN, data={"j_username": self._username, "j_password": self._password}
            )
            self._check_login(login)
            page = await self._browse(web, what, "GET", GUI_CSR)
            token = _FORM_TOKEN.search(page.text)  # good for one use
            if token is None:
                self._check_login(page)
                raise DeviceError(f"{self.host}: {what} failed: the page has no form token (HTTP {page.status_code}, "
                                  f"after a login answered with HTTP {login.status_code})")
            sans, parent_domain, found_name = await self._proposed(web, what, service)
            if not common_name:
                name, dot, domain = found_name.partition(".")
                common_name = f"{name}-EC{dot}{domain}" if ecdsa and name and dot else found_name
            if not common_name:
                raise DeviceError(f"{self.host}: {what} failed: the server proposes no common name")
            content, content_type = _form([
                ("struts.token.name", "token"), ("token", html.unescape(token[1])),
                ("name", service), ("distribution", "This-server"),
                ("commonName", common_name), ("parentDomain", parent_domain),
                ("key", "384" if ecdsa else "2048"), ("algorithm", "SHA384" if ecdsa else "SHA256"),
                *(("sanField", san) for san in sans),
            ], empty_file="file")
            answer = await self._browse(web, what, "POST", GUI_CSR, content=content,
                                        headers={"Content-Type": content_type})
        if "Success" not in answer.text:
            status = _GUI_STATUS.search(answer.text)
            message = self._clean(status[2] if status else "", token[1])
            raise DeviceError(f"{self.host}: {what} failed: {message or 'the page does not report a success'} "
                              f"(HTTP {answer.status_code})")
        csr = await self.pending_csr(service)
        if csr is None:
            raise DeviceError(f"{self.host}: {what} failed: the page reports a success, but no CSR is pending")
        return csr, sans

    async def _proposed(self, web: httpx.AsyncClient, what: str, service: str) -> tuple[list[str], str, str]:
        """(names, parent domain, common name) the server proposes for a CSR, from the helper that the page
        itself calls."""
        params = {"param": "certBasedInformation", "param1": service, "param2": "This-server"}
        response = await self._browse(web, what, "GET", GUI_HELPER, params=params)
        data = _json(response)
        found = data.get("certInfo") if isinstance(data, dict) else None
        if not isinstance(found, list) or not found or not isinstance(found[0], dict):
            raise DeviceError(f"{self.host}: {what} failed: the names the server proposes cannot be read "
                              f"(HTTP {response.status_code})")
        info = {key: value if isinstance(value, str) else "" for key, value in found[0].items()}
        sans = []
        for san in info.get("sanInfo", "").split(","):
            san = san.strip()
            for marker in _DOMAIN_MARKERS:
                if san.endswith(marker):
                    san = san.removesuffix(marker)
                    break
            if san:
                sans.append(san)
        return sans, info.get("parentDomain", ""), info.get("commonName", "").strip()

    # --- requests and answers ---

    async def _request(self, what: str, method: str, url: str | httpx.URL, *,
                       client: httpx.AsyncClient | None = None, **kwargs) -> httpx.Response:
        """One request, sent once. The answer may be an error (_check), but not a refusal of the account."""
        async with self._lock:
            if self._refused:
                raise DeviceAuthError(f"{self._refused}; nothing more is sent in this run")
            try:
                response = await (client or self._api).request(method, url, **kwargs)
            except httpx.HTTPError as exc:
                raise transport_error(self.host, what, exc) from None
            if response.status_code in (401, 403):
                raise self._refusal(response.status_code)
            return response

    def _refusal(self, status: int) -> DeviceAuthError:
        self._refused = (
            f"{self.host} does not allow this to the account {self._username} (HTTP 403)" if status == 403
            else f"{self.host} refuses the account {self._username} or its password (HTTP {status})"
        )
        return DeviceAuthError(self._refused, status=status)

    def _check(self, response: httpx.Response, what: str) -> None:
        """An error unless the server did what was asked."""
        if response.is_success:
            return
        status = response.status_code
        messages, tracking = _api_error(response)
        text = self._clean(" | ".join(messages)) or self._clean(response.text)
        if status in (404, 503) and not messages:
            text = "nothing answers there: Cisco Tomcat is restarting, or the release is older than 14"
        elif not text:
            text = response.reason_phrase or "no explanation"
        details = f"HTTP {status}, tracking ID {one_line(tracking, 60)}" if tracking else f"HTTP {status}"
        raise DeviceError(f"{self.host}: {what} failed: {text} ({details})", status=status)

    def _clean(self, text: str, *hidden: str) -> str:
        """A server's words as an error may show them: one short line, without markup or secrets."""
        text = html.unescape(_TAG.sub(" ", _HIDDEN.sub(" ", text)))
        for secret in (self._password, *hidden):
            if secret:
                text = text.replace(secret, "***")
        return one_line(text)

    def _csr_of(self, response: httpx.Response, what: str) -> str | None:
        """The CSR of an answer, as PEM with the usual line length; None if it holds none."""
        for text in _texts(response):
            if block := _CSR_PEM.search(text):
                try:
                    der = b64decode("".join(block[1].split()), validate=True)
                except (binascii.Error, ValueError):
                    raise DeviceError(f"{self.host}: {what} failed: the CSR's base64 is damaged") from None
                data = b64encode(der).decode("ascii")
                lines = "\n".join(data[i:i + 64] for i in range(0, len(data), 64))
                return f"-----BEGIN CERTIFICATE REQUEST-----\n{lines}\n-----END CERTIFICATE REQUEST-----\n"
        return None

    async def _browse(self, web: httpx.AsyncClient, what: str, method: str, url: str, **kwargs) -> httpx.Response:
        """One request to OS Administration and the redirections it leads to, on this server only: the
        session (and, at the login, the password) is for no other. Other answers than HTTP 5xx are for the
        caller to judge: it is what a page contains that tells whether a step worked."""
        target: str | httpx.URL = url
        for _ in range(MAX_REDIRECTS):
            response = await self._request(what, method, target, client=web, **kwargs)
            if response.status_code >= 500:
                self._check(response, what)
            if not response.has_redirect_location:
                return response
            try:
                target = response.url.join(response.headers["Location"])
            except httpx.InvalidURL:
                raise DeviceError(f"{self.host}: {what} failed: a redirection cannot be read") from None
            if target.scheme != "https" or target.host != web.base_url.host:
                raise DeviceError(f"{self.host}: {what} failed: it redirects to {target.scheme}://{target.host}, "
                                  "which is not this server over HTTPS")
            method, kwargs = "GET", {}  # as browsers do after a form: its fields are not sent again
        raise DeviceError(f"{self.host}: {what} failed: too many redirections")

    def _check_login(self, response: httpx.Response) -> None:
        """OS Administration refuses a login by showing its login page again, with HTTP 200."""
        if _LOGIN_FORM.search(response.text):
            self._refused = (f"{self.host} refuses the account {self._username} or its password "
                             "(Cisco Unified OS Administration)")
            raise DeviceAuthError(self._refused)


def keystore_filename(cert: CertInfo) -> str:
    """The name of a trusted certificate's file on the server, as "show cert list trust" shows it: the
    common name, with "_" for each character other than letters, digits, "." and "-", then "_" and the
    serial number in lower-case hex, as DER holds it (with the zero byte that keeps it positive).

    Cisco does not document this rule; it was found by comparing with real trust stores. ValueError for
    a certificate that is not readable."""
    if not cert.readable or not cert.serial:
        raise ValueError("the certificate is not readable, so the name of its file is not known")
    names = _COMMON_NAME.findall(cert.subject)
    name = re.sub(r"[^A-Za-z0-9.-]", "_", names[-1] if names else "")
    serial = cert.serial.lower()
    serial = serial.zfill(len(serial) + len(serial) % 2)
    if int(serial[:2], 16) & 0x80:
        serial = f"00{serial}"
    return f"{name}_{serial}.pem"


async def served_certificate(host: str, port: int, timeout: float) -> CertInfo:
    """The certificate that `host` presents on a TLS port, read without trusting it: nothing is sent
    after the handshake. It is what the service uses now, which may be older than the installed one."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    try:
        async with asyncio.timeout(timeout):
            _, writer = await asyncio.open_connection(host, port, ssl=tls, server_hostname=host)
    except TimeoutError:
        raise DeviceUnreachable(f"{host}:{port} did not answer within {timeout:g} s") from None
    except ssl.SSLError as exc:
        raise DeviceUnreachable(f"TLS failed with {host}:{port}: {getattr(exc, 'reason', None) or exc}") from None
    except OSError as exc:
        raise DeviceUnreachable(f"cannot connect to {host}:{port}: {exc.strerror or exc}") from None
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    finally:
        writer.transport.abort()  # no goodbye to wait for
    if not der:
        raise DeviceError(f"{host}:{port} presents no certificate")
    return from_pem(ssl.DER_cert_to_PEM_cert(der))[0]


def transport_error(host: str, what: str, exc: httpx.HTTPError) -> DeviceError:
    """A request that got no answer, as Cisco CLM's own error."""
    if reason := refused(exc):
        return DeviceUntrusted(
            f"{host} presents a TLS certificate that does not match the one set for it ({one_line(reason, 120)}): "
            "nothing was sent. If its certificate was changed, compare it with the server's own and set it on the "
            "server's page"
        )
    detail = one_line(str(exc), 120) or type(exc).__name__
    if isinstance(exc, httpx.ConnectError | httpx.ConnectTimeout | httpx.PoolTimeout):
        return DeviceUnreachable(f"cannot connect to {host}: {detail}")
    if isinstance(exc, httpx.TimeoutException):
        return DeviceUnreachable(f"{host} did not answer in time while {what}")
    if isinstance(exc, httpx.TransportError):
        return DeviceUnreachable(f"the connection with {host} was lost while {what}: {detail}")
    return DeviceError(f"{host}: {what} failed: {detail}")


def one_line(text: str, limit: int = MAX_MESSAGE) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else f"{text[:limit]}…"


def _json(response: httpx.Response) -> object:
    """The JSON of an answer, None if it is something else."""
    try:
        return response.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _unescaped(text: str) -> str:
    """A PEM whose line breaks were escaped twice, "\\n" in the JSON text itself."""
    return text.replace("\\r", "").replace("\\n", "\n")


def _texts(response: httpx.Response) -> Iterator[str]:
    """Every text of a JSON answer, or the answer itself: some releases send the bare PEM."""
    waiting = [_json(response)]
    if waiting[0] is None:
        yield _unescaped(response.text)
    while waiting:
        value = waiting.pop(0)
        if isinstance(value, str):
            yield _unescaped(value)
        elif isinstance(value, dict):
            waiting += value.values()
        elif isinstance(value, list):
            waiting += value


def _api_error(response: httpx.Response) -> tuple[list[str], str]:
    """(messages, tracking ID) of an error the interface itself answered; ([], "") for another page."""
    data = _json(response)
    if not isinstance(data, dict):
        return [], ""
    messages = data.get("messages")
    messages = messages if isinstance(messages, list) else [messages]
    tracking = data.get("trackingID") or data.get("trackingId")
    return [m for m in messages if isinstance(m, str) and m], tracking if isinstance(tracking, str) else ""


def _absent(response: httpx.Response) -> bool:
    """Does an error say that there is no such certificate or CSR? Only the interface's own answer can:
    while Cisco Tomcat restarts, any address answers 404 with a page of Tomcat's."""
    if response.status_code < 400:
        return False
    messages, tracking = _api_error(response)
    if response.status_code == 404:
        return bool(messages or tracking)
    return any(_ABSENT.search(message) for message in messages)


def _says_none(response: httpx.Response, field: str) -> bool:
    """A success whose `field` is there and empty."""
    data = _json(response)
    return isinstance(data, dict) and field in data and not data[field]


def _form(fields: Iterable[tuple[str, str]], *, empty_file: str) -> tuple[bytes, str]:
    """(body, content type) of a form with a file field left empty, as browsers send it. By hand: httpx
    leaves out an empty file name, and the server would take the field for a text."""
    boundary = secrets.token_hex(16)
    parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
             for name, value in fields]
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{empty_file}"; filename=""\r\n'
                 f"Content-Type: application/octet-stream\r\n\r\n\r\n--{boundary}--\r\n")
    return "".join(parts).encode("utf-8"), f"multipart/form-data; boundary={boundary}"
