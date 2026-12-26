"""The Expressway client against a small imitation of the server (httpx.MockTransport, no network)."""

from __future__ import annotations

import asyncio
import base64
import datetime
import json
import logging
import ssl
from email import message_from_bytes
from urllib.parse import parse_qsl

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from voiceclm.certinfo import describe, from_pem
from voiceclm.devices.errors import DeviceAuthError, DeviceError, DeviceUnreachable, DeviceUntrusted
from voiceclm.devices.expressway import ExpresswayClient, Subject

HOST = "expressway-e1.example.net"
PASSWORD = "S3cret&<pass> \"word\""
BASIC = "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode()
CERTS = "/api/provisioning/certs"
CSR, SERVER, CLIENT, ROOT = (f"{CERTS}/{name}" for name in ("generate_csr", "server", "client", "root"))
COPY, ACME, RESTART = f"{CERTS}/copy_server_as_client", f"{CERTS}/acme/settings", "/api/provisioning/restart"
SESSION = "0a1b2c3d4e5f60718293"
LOGIN_PAGE = '<html><form><input name="username"><input type="password" name="password"></form></html>'
CERT_PAGE = f'<html><form><input type="hidden" name="sessionid" value="{SESSION}"/><input name="q"></form></html>'
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
SUBJECT = Subject("expressway-e1.example.net", "FR", "Ile-de-France", "Paris", "Example")
KEY = ec.generate_private_key(ec.SECP256R1())


def make(name: str, serial: int = 1) -> str:
    """A certificate's PEM."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(KEY.public_key())
            .serial_number(serial).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3650))
            .sign(KEY, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


OLD, NEW = make(HOST, 1), make(HOST, 2)
CA_A, CA_B, CA_C = make("Example CA A"), make("Example CA B"), make("Example CA C")
CA_A2 = make("Example CA A", 2)  # the same subject, another certificate
REQUEST = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(KEY, hashes.SHA256())
           .public_bytes(serialization.Encoding.PEM).decode())
UNREADABLE = ssl.DER_cert_to_PEM_cert(b"\x30\x03\x02\x01\x05")
DAMAGED = "-----BEGIN CERTIFICATE-----\nMII!!not base64!!\n-----END CERTIFICATE-----\n"


def negative_serial() -> str:
    """A certificate that strict libraries refuse."""
    der = ssl.PEM_cert_to_DER_cert(make("Odd CA", 0x11))
    odd = der.replace(b"\x02\x01\x11", b"\x02\x01\x91", 1)
    assert odd != der
    return ssl.DER_cert_to_PEM_cert(odd)


def der(pem: str) -> bytes:
    return ssl.PEM_cert_to_DER_cert(pem)


def wrapped(pem: str) -> str:
    """As the server gives a certificate: in a multipart body."""
    return (f'--xyz\r\nContent-Disposition: form-data; name="file"; filename="server.pem"\r\n\r\n{pem}\r\n--xyz--\r\n')


def message(status: int, text: str) -> httpx.Response:
    return httpx.Response(status, json={"Message": text})


def parts(request: httpx.Request) -> list[tuple[str, str | None, str, str]]:
    """(name, file name, type, content) of each part of a multipart request, in its order."""
    head = b"Content-Type: " + request.headers["Content-Type"].encode() + b"\r\n\r\n"
    return [(p.get_param("name", header="content-disposition"), p.get_filename(), p.get_content_type(),
             p.get_payload(decode=True).decode()) for p in message_from_bytes(head + request.content).get_payload()]


class Server:
    """An Expressway: what it holds, and every request it got. `answers` replaces its answer to (method,
    path): a response, an exception to raise, or a list of them, one per request (then its own again)."""

    def __init__(self, **state) -> None:
        self.requests: list[httpx.Request] = []
        self.answers: dict[tuple[str, str], object] = {}
        self.server: str | None = OLD
        self.client: str | None = OLD
        self.csr: str | None = None
        self.trusted: list[str] = [CA_A, CA_B]
        self.factory: list[str] = [CA_C]
        self.acme = {"Message": "OK", "AcmeManaged": "Automated", "Provider": "LetsEncrypt", "Schedule": {"Days": [1]}}
        self.logged_in = False
        for name, value in state.items():
            assert hasattr(self, name)
            setattr(self, name, value)

    @property
    def calls(self) -> list[tuple[str, str]]:
        return [(r.method, r.url.path) for r in self.requests]

    def last(self, method: str, path: str) -> httpx.Request:
        return [r for r in self.requests if (r.method, r.url.path) == (method, path)][-1]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        call = (request.method, request.url.path)
        answer = self.answers.get(call)
        if isinstance(answer, list):
            answer = answer.pop(0) if answer else None
        if isinstance(answer, Exception):
            raise answer
        if answer is not None:
            return answer
        if call[1].startswith("/api/"):
            if request.headers.get("Authorization") != BASIC:
                return httpx.Response(401)
            if call[0] != "GET" and "X-CSRF-Header" not in request.headers:
                return message(403, "missing CSRF header")
        return getattr(self, "on_" + call[0].lower())(call[1], request)

    def on_get(self, path: str, request: httpx.Request) -> httpx.Response:
        if path in (SERVER, CLIENT):
            pem = self.server if path == SERVER else self.client
            return httpx.Response(200, text=wrapped(pem)) if pem else message(200, "No certificate installed")
        if path == ROOT:
            return httpx.Response(200, text="".join(self.trusted))
        if path == CSR:
            return httpx.Response(200, text=self.csr) if self.csr else message(404, "No CSR in progress")
        if path == ACME:
            return httpx.Response(200, json=self.acme)
        if path == "/servercertificate":
            if self.logged_in and "SHARPID=session-cookie" in request.headers.get("Cookie", ""):
                return httpx.Response(200, html=CERT_PAGE)
            return httpx.Response(302, headers={"Location": "/login"})
        return httpx.Response(200, html=LOGIN_PAGE if path == "/login" else "<html>Overview</html>")

    def on_post(self, path: str, request: httpx.Request) -> httpx.Response:
        if path == CSR:
            if self.csr:
                return message(409, "A CSR is already in progress")
            self.csr = REQUEST
        elif path == SERVER:
            self.server = parts(request)[0][3]
        elif path == ROOT:
            pem = parts(request)[0][3]
            if der(pem) in map(der, self.trusted):
                return message(400, "Certificate already exists")
            self.trusted.append(pem)
        elif path == COPY:
            self.client = self.server
        elif path == "/login":
            form = dict(parse_qsl(request.content.decode()))
            self.logged_in = (form["username"], form["password"]) == ("admin", PASSWORD)
            if not self.logged_in:
                return httpx.Response(200, html=LOGIN_PAGE)
            return httpx.Response(302, headers={
                "Location": "/overview", "Set-Cookie": "SHARPID=session-cookie; path=/"})
        elif path == "/servercertificate":
            fields = [(name, text) for name, filename, _, text in parts(request) if not filename]
            if ("sessionid", SESSION) in fields and ("submitbutton", "Upload server certificate data") in fields:
                self.client = self.server
            return httpx.Response(200, html=CERT_PAGE)
        return message(200, "OK")

    def on_delete(self, path: str, request: httpx.Request) -> httpx.Response:
        if path == CSR:
            if not self.csr:
                return message(404, "No CSR in progress")
            self.csr = None
        elif path == ROOT:
            self.trusted = list(self.factory)
        return message(200, "OK")


def ask(server, *calls, password: str = PASSWORD):
    """Runs the calls ("method", arguments...) on one client; the last one's result."""
    async def go():
        async with ExpresswayClient(HOST, "admin", password, TLS, transport=httpx.MockTransport(server)) as client:
            result = None
            for name, *arguments in calls:
                result = await getattr(client, name)(*arguments)
            return result
    return asyncio.run(go())


# The certificates in place


def test_server_certificate_is_read_from_its_multipart_answer():
    server = Server()
    assert ask(server, ("server_certificate",)).der == der(OLD)
    [request] = server.requests
    assert (request.method, str(request.url)) == ("GET", f"https://{HOST}{SERVER}")
    assert request.headers["Authorization"] == BASIC
    assert "X-CSRF-Header" not in request.headers


def test_client_certificate_is_the_other_slot():
    server = Server(client=NEW)
    assert ask(server, ("client_certificate",)).der == der(NEW)
    assert server.calls == [("GET", CLIENT)]


def test_the_first_certificate_of_a_slot_is_its_certificate():
    assert ask(Server(server=NEW + CA_A), ("server_certificate",)).der == der(NEW)


@pytest.mark.parametrize("answer", [message(200, "No certificate installed"), message(404, "Not found")])
def test_an_empty_slot_is_none(answer):
    server = Server()
    server.answers["GET", CLIENT] = answer
    assert ask(server, ("client_certificate",)) is None


@pytest.mark.parametrize(("answer", "error"), [
    (message(500, "Internal error"), "HTTP 500 when asked to give its server certificate: Internal error"),
    (httpx.Response(200, html=LOGIN_PAGE), "a web page"),
    (httpx.Response(200, text=OLD[:300]), "incomplete"),
    (httpx.Response(200, text=DAMAGED), "damaged"),
    (httpx.Response(200, text=DAMAGED + CA_A), "damaged"),
])
def test_a_slot_that_cannot_be_read_is_an_error_not_an_empty_one(answer, error):
    server = Server()
    server.answers["GET", SERVER] = answer
    with pytest.raises(DeviceError, match=error):
        ask(server, ("server_certificate",))


def test_the_api_keeps_no_cookie():
    server = Server()
    server.answers["GET", SERVER] = [
        httpx.Response(200, text=OLD, headers={"Set-Cookie": "SHARPID=api-session; path=/"})]
    ask(server, ("server_certificate",), ("server_certificate",))
    assert len(server.requests) == 2 and "Cookie" not in server.requests[1].headers


# The certificate presented


class Connection:
    """httpx's network stream over TLS."""

    def __init__(self, presented: bytes | None) -> None:
        self.presented = presented

    def get_extra_info(self, info: str):
        assert info == "ssl_object"
        return self

    def getpeercert(self, binary_form: bool = False) -> bytes | None:
        assert binary_form
        return self.presented


@pytest.mark.parametrize("status", [200, 302, 401, 503])
def test_served_certificate_is_the_connections_whatever_the_answer(status):
    server = Server()
    server.answers["GET", "/"] = httpx.Response(status, html=LOGIN_PAGE, extensions={
        "network_stream": Connection(der(NEW))})
    assert ask(server, ("served_certificate",)).der == der(NEW)
    [request] = server.requests  # a real request, and only one: a redirection is not followed
    assert (request.method, str(request.url)) == ("GET", f"https://{HOST}/")
    assert "Authorization" not in request.headers  # a poll during a restart sends no password


def test_served_certificate_opens_a_connection_each_time(monkeypatch):
    server = Server()
    server.answers["GET", "/"] = [httpx.Response(200, extensions={"network_stream": Connection(der(pem))})
                                  for pem in (OLD, NEW)]

    async def go():
        async with ExpresswayClient(HOST, "admin", PASSWORD, TLS, transport=httpx.MockTransport(server)) as client:
            opened = []
            create = client._http
            monkeypatch.setattr(client, "_http", lambda **options: opened.append(create(**options)) or opened[-1])
            seen = [(await client.served_certificate()).der for _ in range(2)]
            return seen, opened

    seen, opened = asyncio.run(go())
    assert seen == [der(OLD), der(NEW)]
    assert len(opened) == 2 and all(http.is_closed for http in opened)


@pytest.mark.parametrize("extensions", [{}, {"network_stream": Connection(None)}])
def test_served_certificate_without_one_is_an_error(extensions):
    server = Server()
    server.answers["GET", "/"] = httpx.Response(200, extensions=extensions)
    with pytest.raises(DeviceError, match="no TLS certificate"):
        ask(server, ("served_certificate",))


# The certificate request


def test_delete_csr():
    server = Server(csr=REQUEST)
    assert ask(server, ("delete_csr",)) is True
    assert server.csr is None
    assert server.calls == [("DELETE", CSR)]
    assert server.requests[0].headers["X-CSRF-Header"]


@pytest.mark.parametrize("refusal", [message(404, "No CSR"), message(400, "No CSR"), message(500, "No CSR")])
@pytest.mark.parametrize("pending", [message(404, "No CSR"), message(400, "No CSR"), message(200, "No CSR")])
def test_delete_csr_when_there_is_none(refusal, pending):
    server = Server()
    server.answers = {("DELETE", CSR): refusal, ("GET", CSR): pending}
    assert ask(server, ("delete_csr",)) is False
    assert server.calls == [("DELETE", CSR), ("GET", CSR)]


def test_delete_csr_that_is_refused_is_an_error_while_one_is_pending():
    server = Server(csr=REQUEST)
    server.answers["DELETE", CSR] = message(400, "Cannot discard now")
    with pytest.raises(DeviceError, match="Cannot discard now"):
        ask(server, ("delete_csr",))


def test_delete_csr_does_not_guess_when_the_server_is_in_trouble():
    server = Server()
    server.answers = {("DELETE", CSR): message(503, "Busy"), ("GET", CSR): message(503, "Still busy")}
    with pytest.raises(DeviceError, match="Still busy"):
        ask(server, ("delete_csr",))


def test_generate_csr():
    server = Server()
    subject = Subject("e1.example.net", "FR", "Ile-de-France", "Paris", "Example", "Voice", "pki@example.net")
    assert ask(server, ("generate_csr", subject, ("e1.example.net", "example.net"), 4096, "RSA")) == REQUEST
    assert server.calls == [("POST", CSR), ("GET", CSR)]
    post = server.requests[0]
    assert post.headers["Content-Type"] == "application/json" and post.headers["X-CSRF-Header"]
    assert json.loads(post.content) == {
        "Country": "FR", "Province": "Ile-de-France", "Locality": "Paris", "Organization": "Example",
        "CommonName": "e1.example.net", "OrganizationalUnit": "Voice", "Email": "pki@example.net",
        "KeyLength": 4096, "PublicKeyAlgorithm": "RSA", "SubjectAlternativeNames": ["e1.example.net", "example.net"]}


def test_generate_csr_leaves_out_what_is_not_set():
    server = Server()
    ask(server, ("generate_csr", Subject("", "FR", "", "Paris", "Example"), [], 0, ""))
    # The four names the server requires are always sent: it says itself which one is missing.
    assert json.loads(server.requests[0].content) == {
        "Country": "FR", "Province": "", "Locality": "Paris", "Organization": "Example"}


@pytest.mark.parametrize("body", [
    REQUEST, REQUEST.replace("\n", "\r\n"), json.dumps(REQUEST), json.dumps(REQUEST).replace("/", "\\/"),
    '"' + REQUEST.replace("\n", "\\n") + '" ', json.dumps({"csr-pem": REQUEST, "Message": "OK"}),
    wrapped(REQUEST.replace("\n", "\\n")),
])
def test_the_request_is_read_however_it_is_wrapped(body):
    server = Server()
    server.answers["GET", CSR] = httpx.Response(200, text=body)
    assert ask(server, ("generate_csr", SUBJECT, [HOST], 4096, "RSA")) == REQUEST


@pytest.mark.parametrize(("body", "error"), [
    ('{"Message": "none"}', "did not give it"),
    ("-----BEGIN CERTIFICATE REQUEST-----\nMII!\n-----END CERTIFICATE REQUEST-----", "damaged"),
])
def test_a_request_that_cannot_be_read_is_an_error(body, error):
    server = Server()
    server.answers["GET", CSR] = httpx.Response(200, text=body)
    with pytest.raises(DeviceError, match=error):
        ask(server, ("generate_csr", SUBJECT, [HOST], 4096, "RSA"))


def test_generate_csr_while_one_is_pending_does_not_take_the_old_one():
    server = Server(csr=REQUEST)
    with pytest.raises(DeviceError, match="HTTP 409.*A CSR is already in progress") as error:
        ask(server, ("generate_csr", SUBJECT, [HOST], 4096, "RSA"))
    assert error.value.status == 409
    assert server.calls == [("POST", CSR)]


# The upload


def test_upload_server_certificate():
    server = Server()
    assert ask(server, ("upload_server_certificate", "Subject: e1\r\n" + NEW.replace("\n", "\r\n"))) is None
    [request] = server.requests
    assert (request.method, request.url.path) == ("POST", SERVER)
    assert request.headers["X-CSRF-Header"]
    assert parts(request) == [("file", "server.pem", "application/octet-stream", NEW)]


@pytest.mark.parametrize("text", [NEW + CA_A, "", DAMAGED])
def test_upload_takes_one_certificate_and_sends_nothing_otherwise(text):
    server = Server()
    with pytest.raises(DeviceError, match="nothing was sent"):
        ask(server, ("upload_server_certificate", text))
    assert server.requests == []


def test_upload_refused():
    server = Server()
    server.answers["POST", SERVER] = message(400, "Certificate does not match\n the private key")
    with pytest.raises(DeviceError, match="HTTP 400 .*Certificate does not match the private key$") as error:
        ask(server, ("upload_server_certificate", NEW))
    assert type(error.value) is DeviceError and error.value.status == 400
    assert len(server.requests) == 1


# The copy as client certificate


def test_copy_through_the_api():
    server = Server(server=NEW)
    ask(server, ("copy_server_as_client",))
    assert server.calls == [("GET", SERVER), ("POST", COPY), ("GET", CLIENT)]
    post = server.requests[1]
    assert json.loads(post.content) == {} and post.headers["X-CSRF-Header"]
    assert der(server.client) == der(NEW)


def without_copy_api(**state) -> Server:
    server = Server(server=NEW, **state)
    server.answers["POST", COPY] = message(404, "Not found")
    return server


def test_copy_through_the_web_page_when_the_api_lacks_it():
    server = without_copy_api()
    ask(server, ("copy_server_as_client",))
    assert server.calls == [
        ("GET", SERVER), ("POST", COPY), ("POST", "/login"), ("GET", "/overview"), ("GET", "/servercertificate"),
        ("POST", "/servercertificate"), ("GET", CLIENT)]
    login, form = server.last("POST", "/login"), server.last("POST", "/servercertificate")
    assert dict(parse_qsl(login.content.decode())) == {
        "submitbutton": "Login", "formbutton": "Login", "username": "admin", "password": PASSWORD}
    assert login.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert parts(form) == [
        ("sessionid", None, "text/plain", SESSION),
        ("submitbutton", None, "text/plain", "Upload server certificate data"),
        ("action", None, "text/plain", "set_private_key"),
        ("action", None, "text/plain", "set_server_cert"),
        ("skip_key_reupload", None, "text/plain", "skip_key_reupload"),
        ("cert_context_client_and_server", None, "text/plain", "true"),
        ("formbutton", None, "text/plain", "Upload server certificate data"),
        ("server_certificate", "server.pem", "application/octet-stream", NEW),
    ]
    assert form.headers["Cookie"] == "SHARPID=session-cookie"
    assert "Authorization" not in login.headers and "Authorization" not in form.headers
    assert "Cookie" not in server.requests[-1].headers  # the web session stays out of the API's requests


def test_copy_goes_to_the_web_page_only_when_the_api_lacks_it():
    server = Server(server=NEW)
    server.answers["POST", COPY] = message(500, "Copy failed")
    with pytest.raises(DeviceError, match="Copy failed"):
        ask(server, ("copy_server_as_client",))
    assert server.calls == [("GET", SERVER), ("POST", COPY)]


@pytest.mark.parametrize(("client", "error"), [(OLD, "it still is .*valid from 2026-01-01"), (None, "it has none")])
def test_copy_without_effect_is_an_error(client, error):
    server = Server(server=NEW, client=client)
    server.answers["POST", COPY] = message(200, "OK")
    with pytest.raises(DeviceError, match=error):
        ask(server, ("copy_server_as_client",))


def test_copy_without_a_server_certificate():
    server = Server(server=None)
    with pytest.raises(DeviceError, match="no server certificate"):
        ask(server, ("copy_server_as_client",))
    assert server.calls == [("GET", SERVER)]


@pytest.mark.parametrize(("path", "answer"), [
    (("POST", "/login"), httpx.Response(200, html=LOGIN_PAGE)),  # the login page again
    (("POST", "/login"), httpx.Response(302, headers={"Location": "/login?failed=1"})),
    (("POST", "/login"), httpx.Response(401)),
    (("POST", "/login"), httpx.Response(403)),
    (("GET", "/servercertificate"), httpx.Response(302, headers={"Location": "/login"})),
    (("GET", "/servercertificate"), httpx.Response(200, html=LOGIN_PAGE)),
])
def test_a_refused_web_login_is_sent_once(path, answer):
    server = without_copy_api()
    server.answers[path] = answer

    async def go():
        async with ExpresswayClient(HOST, "admin", PASSWORD, TLS, transport=httpx.MockTransport(server)) as client:
            for _ in range(2):
                with pytest.raises(DeviceAuthError, match="web access"):
                    await client.copy_server_as_client()
            await client.restart()  # the API did accept the account: the renewed certificate can be applied

    asyncio.run(go())
    assert server.calls.count(("POST", "/login")) == 1
    assert (("GET", "/servercertificate") in server.calls) == (path == ("GET", "/servercertificate"))
    assert ("POST", "/servercertificate") not in server.calls
    assert server.calls[-1] == ("POST", RESTART)


def test_a_certificate_page_without_session_is_not_submitted_and_the_password_not_sent_again():
    server = without_copy_api()
    server.answers["GET", "/servercertificate"] = httpx.Response(200, html="<html><input name='sessionid'></html>")

    async def go():
        async with ExpresswayClient(HOST, "admin", PASSWORD, TLS, transport=httpx.MockTransport(server)) as client:
            for _ in range(2):
                with pytest.raises(DeviceError, match="no sessionid"):
                    await client.copy_server_as_client()

    asyncio.run(go())
    assert server.calls.count(("POST", "/login")) == 1
    assert ("POST", "/servercertificate") not in server.calls


@pytest.mark.parametrize(("answer", "error"), [
    (httpx.Response(302, headers={"Location": "https://other.example.net/login"}), "another server"),
    (httpx.Response(302, headers={"Location": "http://expressway-e1.example.net/"}), "another server"),
    (httpx.Response(307, headers={"Location": "/login2"}), "send a form again"),
])
def test_the_login_follows_no_redirection_that_could_leak_the_password(answer, error):
    server = without_copy_api()
    server.answers["POST", "/login"] = answer
    with pytest.raises(DeviceError, match=error):
        ask(server, ("copy_server_as_client",))
    assert server.calls[-1] == ("POST", "/login")


def test_endless_redirections_end():
    server = without_copy_api()
    server.answers["GET", "/overview"] = httpx.Response(302, headers={"Location": "/overview"})
    with pytest.raises(DeviceError, match="HTTP 302"):
        ask(server, ("copy_server_as_client",))
    assert server.calls.count(("GET", "/overview")) == 5


# The trusted CAs


def test_trusted_cas_with_odd_certificates(caplog):
    odd = negative_serial()
    server = Server(trusted=[CA_A, odd, UNREADABLE, DAMAGED, CA_B])
    with caplog.at_level(logging.WARNING):
        found = ask(server, ("trusted_cas",))
    assert [c.der for c in found] == [der(CA_A), der(odd), der(UNREADABLE), der(CA_B)]
    assert [c.common_name for c in found] == ["Example CA A", "Odd CA", "?", "Example CA B"]
    assert [c.readable for c in found] == [True, True, False, True]
    assert "1 certificate(s) of its list of trusted CAs are damaged" in caplog.text
    assert server.calls == [("GET", ROOT)]


def test_trusted_cas_in_json():
    server = Server()
    text = json.dumps({"Message": "OK", "certs": CA_A + CA_B}).replace("/", "\\/")
    server.answers["GET", ROOT] = httpx.Response(200, text=text)
    assert [c.der for c in ask(server, ("trusted_cas",))] == [der(CA_A), der(CA_B)]


@pytest.mark.parametrize("body", ["", "\r\n", "{}", "[]", '""'])
def test_an_empty_list(body):
    server = Server()
    server.answers["GET", ROOT] = httpx.Response(200, text=body)
    assert ask(server, ("trusted_cas",)) == []


@pytest.mark.parametrize(("answer", "error"), [
    (message(500, "Internal error"), "Internal error"),
    (message(200, "Not now"), "without any certificate .*Not now"),
    (httpx.Response(200, html=LOGIN_PAGE), "a web page"),
    (httpx.Response(200, text=CA_A + CA_B[:200]), "incomplete"),
])
def test_a_list_that_cannot_be_read_is_an_error_and_nothing_is_added(answer, error):
    server = Server()
    server.answers["GET", ROOT] = answer
    with pytest.raises(DeviceError, match=error):
        ask(server, ("trusted_cas",))
    with pytest.raises(DeviceError, match=error):
        ask(server, ("append_trusted", [CA_C]))
    assert server.calls == [("GET", ROOT)] * 2


def test_append_trusted_adds_only_what_is_missing():
    server = Server(trusted=[CA_A, CA_B.replace("\n", "\r\n")])
    # CA_A2 has CA_A's subject and is another certificate: it is needed too. CA_C comes twice.
    assert ask(server, ("append_trusted", [CA_A + CA_C, CA_B, CA_A2, CA_C])) == 2
    assert server.calls == [("GET", ROOT), ("POST", ROOT), ("POST", ROOT)]
    assert [parts(r) for r in server.requests[1:]] == [
        [("file", "ca.pem", "application/octet-stream", pem)] for pem in (CA_C, CA_A2)]  # one certificate each
    assert all(r.headers["X-CSRF-Header"] for r in server.requests[1:])


def test_append_trusted_with_nothing_missing_only_reads():
    server = Server()
    assert ask(server, ("append_trusted", [CA_B, CA_A])) == 0
    assert server.calls == [("GET", ROOT)]


def test_append_trusted_takes_one_text_too():
    server = Server()
    assert ask(server, ("append_trusted", CA_C)) == 1


def test_append_trusted_when_the_server_says_it_already_has_it(caplog):
    server = Server()
    server.answers["POST", ROOT] = [message(400, "The certificate Already Exists in the store")]
    with caplog.at_level(logging.WARNING):
        assert ask(server, ("append_trusted", [CA_A2, CA_C])) == 1  # the next one is still added
    assert "already trusts Example CA A" in caplog.text
    assert server.calls.count(("POST", ROOT)) == 2


def test_append_trusted_refused_for_another_reason():
    server = Server()
    server.answers["POST", ROOT] = message(400, "Not a CA")
    with pytest.raises(DeviceError, match="Not a CA"):
        ask(server, ("append_trusted", [CA_A2, CA_C]))
    assert server.calls == [("GET", ROOT), ("POST", ROOT)]


@pytest.mark.parametrize("pems", [[DAMAGED], [CA_C, "no certificate"]])
def test_append_trusted_given_something_else_sends_nothing(pems):
    server = Server()
    with pytest.raises(DeviceError, match="nothing was sent"):
        ask(server, ("append_trusted", pems))
    assert server.requests == []


def cert(pem: str):
    return from_pem(pem)[0]


def held(server: Server) -> set[bytes]:
    return set(map(der, server.trusted))


def test_remove_trusted_resets_the_list_and_puts_the_others_back():
    odd = negative_serial()
    server = Server(trusted=[CA_A, CA_A2, odd, UNREADABLE, CA_C])  # CA_C: also in the factory's list
    assert ask(server, ("remove_trusted", cert(CA_A))) is True
    assert held(server) == set(map(der, [CA_A2, odd, UNREADABLE, CA_C]))
    assert server.calls == [("GET", ROOT), ("DELETE", ROOT), ("GET", ROOT), *[("POST", ROOT)] * 3, ("GET", ROOT)]
    assert server.requests[1].headers["X-CSRF-Header"]


def test_remove_trusted_that_is_not_there():
    server = Server()
    assert ask(server, ("remove_trusted", cert(CA_C))) is False
    assert server.calls == [("GET", ROOT)]


@pytest.mark.parametrize(("trusted", "error"), [([CA_A], "the only trusted CA"), ([CA_A, CA_B, DAMAGED], "1 damaged")])
def test_remove_trusted_never_empties_nor_loses(trusted, error):
    server = Server(trusted=trusted)
    with pytest.raises(DeviceError, match=error):
        ask(server, ("remove_trusted", cert(CA_A)))
    assert server.calls == [("GET", ROOT)]


def test_remove_trusted_on_a_version_that_does_not_reset():
    server = Server()
    server.answers["DELETE", ROOT] = message(200, "OK")
    with pytest.raises(DeviceError, match="still trusts Example CA A.*Nothing was lost"):
        ask(server, ("remove_trusted", cert(CA_A)))
    assert held(server) == {der(CA_A), der(CA_B)}


def test_remove_trusted_refused():
    server = Server()
    server.answers["DELETE", ROOT] = message(400, "Not allowed")
    with pytest.raises(DeviceError, match="could not be removed.*as it was.*Not allowed"):
        ask(server, ("remove_trusted", cert(CA_A)))
    assert ("POST", ROOT) not in server.calls


def test_remove_trusted_whose_reset_gets_no_answer_but_is_done():
    server = Server()

    def handler(request):
        response = server(request)
        if request.method == "DELETE":
            raise httpx.ReadTimeout("")
        return response

    assert ask(handler, ("remove_trusted", cert(CA_A))) is True
    assert held(server) == {der(CA_B), der(CA_C)}  # CA_B was put back
    assert server.calls.count(("DELETE", ROOT)) == 1


def test_remove_trusted_puts_everything_back_when_one_cannot_be_at_first():
    server = Server(trusted=[CA_A, CA_A2, CA_B])
    server.answers["POST", ROOT] = [message(500, "Try later")]
    with pytest.raises(DeviceError, match="could not be removed.*as it was.*Try later"):
        ask(server, ("remove_trusted", cert(CA_A)))
    assert held(server) == set(map(der, [CA_A, CA_A2, CA_B, CA_C]))


def test_remove_trusted_says_what_is_lost(caplog):
    server = Server(trusted=[CA_A, CA_A2, CA_B])

    def handler(request):
        if request.method == "POST" and parts(request)[0][3] == CA_A2:
            server.requests.append(request)
            return message(500, "Refused")
        return server(request)

    with pytest.raises(DeviceError, match="not whole.*see that Example CA A are.*Refused"):
        ask(handler, ("remove_trusted", cert(CA_A)))
    assert der(CA_B) in held(server)  # the one after the refused one is back
    assert CA_A2 in caplog.text and CA_B not in caplog.text


# The server itself


@pytest.mark.parametrize(("enabled", "before", "after"), [
    (False, "Automated", "Disabled"), (False, "Manual", "Disabled"), (True, "Disabled", "Automated")])
def test_native_acme_changes_only_its_mode(enabled, before, after):
    server = Server()
    server.acme["AcmeManaged"] = before
    ask(server, ("set_native_acme", enabled))
    assert server.calls == [("GET", ACME), ("POST", ACME)]
    assert [str(r.url) for r in server.requests] == [f"https://{HOST}{ACME}?certType=server"] * 2
    assert json.loads(server.requests[1].content) == {
        "AcmeManaged": after, "Provider": "LetsEncrypt", "Schedule": {"Days": [1]}}
    assert server.requests[1].headers["X-CSRF-Header"]


def test_native_acme_already_set():
    server = Server()
    ask(server, ("set_native_acme", True))
    assert server.calls == [("GET", ACME)]


@pytest.mark.parametrize("answer", [message(500, "Broken"), httpx.Response(200, text="Broken"),
                                    httpx.Response(200, json=["Broken"])])
def test_native_acme_settings_that_cannot_be_read_are_not_overwritten(answer):
    server = Server()
    server.answers["GET", ACME] = answer
    with pytest.raises(DeviceError, match="Broken"):
        ask(server, ("set_native_acme", False))
    assert server.calls == [("GET", ACME)]


def test_restart():
    server = Server()
    ask(server, ("restart",))
    [request] = server.requests
    assert (request.method, request.url.path, json.loads(request.content)) == ("POST", RESTART, {})
    assert request.headers["X-CSRF-Header"]


# Refusals and failures

EVERY_CALL = [
    ("server_certificate",), ("client_certificate",), ("trusted_cas",), ("delete_csr",),
    ("generate_csr", SUBJECT, [HOST], 4096, "RSA"), ("append_trusted", [CA_C]), ("remove_trusted", cert(CA_A)),
    ("upload_server_certificate", NEW), ("copy_server_as_client",), ("set_native_acme", False), ("restart",),
]


@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("call", EVERY_CALL, ids=lambda c: c[0])
def test_a_refused_account_is_sent_once_whatever_is_asked_next(call, status):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(status, html="<h1>No</h1>")

    async def go():
        async with ExpresswayClient(HOST, "admin", PASSWORD, TLS, transport=httpx.MockTransport(handler)) as client:
            with pytest.raises(DeviceAuthError, match=f"HTTP {status}.*API access") as error:
                await getattr(client, call[0])(*call[1:])
            assert error.value.status == status
            for name, *arguments in (call, ("server_certificate",), ("restart",)):
                with pytest.raises(DeviceAuthError, match="not sent again"):
                    await getattr(client, name)(*arguments)

    asyncio.run(go())
    assert len(requests) == 1


def test_requests_together_send_a_refused_password_once():
    requests = []

    async def handler(request):
        requests.append(request)
        await asyncio.sleep(0)  # the others get their turn before the answer
        return httpx.Response(401)

    async def go():
        async with ExpresswayClient(HOST, "admin", PASSWORD, TLS, transport=httpx.MockTransport(handler)) as client:
            return await asyncio.gather(client.trusted_cas(), client.server_certificate(), client.client_certificate(),
                                        return_exceptions=True)

    assert [type(r) for r in asyncio.run(go())] == [DeviceAuthError] * 3
    assert len(requests) == 1


def test_a_refusal_in_the_middle_of_a_removal_sends_nothing_more(caplog):
    server = Server(trusted=[CA_A, CA_A2, CA_B])
    server.answers["POST", ROOT] = httpx.Response(401)
    with pytest.raises(DeviceError, match="not whole"):
        ask(server, ("remove_trusted", cert(CA_A)))
    assert server.calls == [("GET", ROOT), ("DELETE", ROOT), ("GET", ROOT), ("POST", ROOT)]
    assert CA_A2 in caplog.text and CA_B in caplog.text


FAILURES = [httpx.ConnectError("refused"), httpx.ConnectTimeout(""), httpx.ReadTimeout(""), httpx.ReadError(""),
            httpx.RemoteProtocolError("Server disconnected"), ssl.SSLError(1, "bad record")]


@pytest.mark.parametrize("failure", FAILURES, ids=lambda f: type(f).__name__)
@pytest.mark.parametrize(("call", "path"), [
    (("generate_csr", SUBJECT, [HOST], 4096, "RSA"), ("POST", CSR)), (("delete_csr",), ("DELETE", CSR)),
    (("append_trusted", [CA_C, CA_A2]), ("POST", ROOT)), (("upload_server_certificate", NEW), ("POST", SERVER)),
    (("copy_server_as_client",), ("POST", COPY)), (("set_native_acme", False), ("POST", ACME)),
    (("restart",), ("POST", RESTART)),
], ids=lambda c: c[0])
def test_a_write_without_an_answer_is_sent_once(call, path, failure):
    server = Server()
    server.answers[path] = failure
    with pytest.raises(DeviceUnreachable, match=f"no answer from {HOST} when asked to .*: .+"):
        ask(server, call)
    assert server.calls.count(path) == 1
    assert server.calls[-1] == path  # and nothing after it


def tls_refusal() -> httpx.ConnectError:
    cause = ssl.SSLCertVerificationError(1, "certificate verify failed")
    cause.verify_message = "self-signed certificate"
    error = httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]")
    error.__cause__ = cause
    return error


@pytest.mark.parametrize("call", [*EVERY_CALL, ("served_certificate",)], ids=lambda c: c[0])
def test_an_untrusted_certificate(call):
    requests = []

    def handler(request):
        requests.append(request)
        raise tls_refusal()

    with pytest.raises(DeviceUntrusted, match="self-signed certificate.*nothing was sent.*set it, or its CA"):
        ask(handler, call)
    assert len(requests) == 1


def test_served_certificate_while_the_server_restarts():
    server = Server()
    server.answers["GET", "/"] = httpx.ConnectError("refused")
    with pytest.raises(DeviceUnreachable, match="refused"):
        ask(server, ("served_certificate",))


# The server's messages


def test_messages_hold_no_secret_and_one_short_line():
    said = f"Bad\r\n request {BASIC} for {PASSWORD}\x07 with cookie abcdef0123456789 " + "x" * 500
    server = Server()
    server.answers["POST", RESTART] = httpx.Response(400, json={"Message": said}, headers={
        "Set-Cookie": "SHARPID=abcdef0123456789; path=/"})
    with pytest.raises(DeviceError) as error:
        ask(server, ("restart",))
    text = str(error.value)
    assert "Bad request Basic *** for *** with cookie *** xxx" in text
    assert text.endswith("x...") and len(text) < 350


@pytest.mark.parametrize("echo", [
    PASSWORD, "S3cret&amp;&lt;pass&gt; &quot;word&quot;", "S3cret%26%3Cpass%3E%20%22word%22",
    "S3cret%26%3Cpass%3E+%22word%22"])
def test_an_echoed_password_is_removed_from_a_web_page_too(echo):
    server = without_copy_api()
    server.answers["POST", "/login"] = httpx.Response(
        500, html=f"<html><style>p {{}}</style><h1>Error</h1><p>Login with {echo} failed</p></html>")
    with pytest.raises(DeviceError, match=r"HTTP 500 when .* its web pages: Error Login with \*\*\* failed$"):
        ask(server, ("copy_server_as_client",))


@pytest.mark.parametrize("answer", [
    message(400, "Not for S3cret&amp;&lt;pass&gt; &quot;word&quot;"),
    httpx.Response(400, json={"error": f"Not for {PASSWORD}"}),
])
def test_an_echoed_password_is_removed_from_a_message_that_escapes_it(answer):
    server = Server()
    server.answers["POST", RESTART] = answer
    with pytest.raises(DeviceError, match=r'Not for \*\*\*("})?$'):
        ask(server, ("restart",))


def test_a_password_split_by_the_cut_leaves_no_half():
    server = Server()
    server.answers["POST", RESTART] = message(400, "x" * 230 + PASSWORD)
    with pytest.raises(DeviceError) as error:
        ask(server, ("restart",))
    assert "S3" not in str(error.value)


def test_the_web_sessions_token_is_not_shown():
    server = without_copy_api()
    server.answers["POST", "/servercertificate"] = httpx.Response(500, text=f"bad session {SESSION} session-cookie")
    with pytest.raises(DeviceError, match=r"bad session \*\*\* \*\*\*$"):
        ask(server, ("copy_server_as_client",))


def test_an_ipv6_address_is_written_in_brackets():
    urls = []

    async def go():
        def handler(request):
            urls.append(str(request.url))
            return httpx.Response(200, text=OLD)

        async with ExpresswayClient("2001:db8::5", "admin", PASSWORD, TLS,
                                    transport=httpx.MockTransport(handler)) as client:
            await client.server_certificate()

    asyncio.run(go())
    assert urls == [f"https://[2001:db8::5]{SERVER}"]


def test_the_imitation_is_right_about_the_odd_certificate():
    # The test data itself: a negative serial number, which describe() reads.
    odd = describe(der(negative_serial()))
    assert odd.readable and odd.serial == "91"
