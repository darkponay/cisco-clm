"""The clients of CUCM, IM&P and Unity Connection (devices/vos.py, devices/vos_services.py): what they
send, and what they make of the answers. No network: httpx.MockTransport, and a fake SSH channel."""

from __future__ import annotations

import asyncio
import json
import ssl
from collections import deque
from datetime import UTC, datetime, timedelta

import httpx
import paramiko
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ciscoclm.certinfo import CertInfo, describe, from_pem
from ciscoclm.devices import vos, vos_services
from ciscoclm.devices.errors import DeviceAuthError, DeviceError, DeviceUnreachable, DeviceUntrusted
from ciscoclm.devices.vos import VosClient, keystore_filename, served_certificate
from ciscoclm.devices.vos_services import VosShell, parse_states, restart_feature_service, service_name

HOST = "cucm-pub.example.net"
PASSWORD = "Pa55-word"
TOMCAT_404 = "<html><head><title>HTTP Status 404 – Not Found</title></head><body><h1>Not Found</h1></body></html>"


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(cn: str, serial: int = 0x1234) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name("Example Issuing CA"))
            .public_key(key.public_key()).serial_number(serial).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def make_csr(cn: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(name(cn)).sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM).decode()


LEAF = make_cert(HOST)
ROOT = make_cert("Example Root CA", 0x0AC3)
ISSUING = make_cert("Example Issuing CA", 0xF24B)
CSR_PEM = make_csr(HOST)
DAMAGED = "-----BEGIN CERTIFICATE-----\nM!!\n-----END CERTIFICATE-----"
NO_CSR = httpx.Response(404, json={"key": 404, "messages": ["Resource not found"], "trackingID": "UC_1"})


class Server:
    """Answers with `answers` in turn, and keeps the requests."""

    def __init__(self, *answers: httpx.Response | Exception) -> None:
        self.answers = deque(answers)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.popleft()  # one request too many is an error
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer.status_code, headers=answer.headers, content=answer.content)

    @property
    def seen(self) -> list[tuple[str, str]]:
        return [(r.method, r.url.raw_path.decode()) for r in self.requests]

    def body(self, index: int = -1) -> dict:
        return json.loads(self.requests[index].content)


def ask(server, method: str, *args):
    """One call of a VosClient's method, on its own client."""
    async def go():
        async with client(server) as vos_client:
            return await getattr(vos_client, method)(*args)

    return asyncio.run(go())


def client(server, host: str = HOST) -> VosClient:
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    return VosClient(host, "osadmin", PASSWORD, tls, transport=httpx.MockTransport(server))


def error(kind: type[DeviceError], server, method: str, *args) -> str:
    """The message of the error a call raises: of exactly this kind, one line, without the password."""
    with pytest.raises(DeviceError) as caught:
        ask(server, method, *args)
    assert type(caught.value) is kind
    message = str(caught.value)
    assert PASSWORD not in message and "\n" not in message
    return message


# --- certificates in use ---

@pytest.mark.parametrize("answer", [
    httpx.Response(200, json={"certificate": LEAF}),
    httpx.Response(200, json={"certificate": LEAF.replace("\n", "\\n")}),  # escaped twice
    httpx.Response(200, json={"service": "tomcat", "certificates": [{"certificate": LEAF.replace("\n", "\r\n")}]}),
    httpx.Response(200, text=LEAF),
])
def test_identity(answer):
    server = Server(answer)
    cert = ask(server, "identity", "tomcat-ECDSA")
    assert cert.der == from_pem(LEAF)[0].der
    assert server.seen == [("GET", "/platformcom/api/v1/certmgr/config/identity/certificate?service=tomcat-ECDSA")]
    request = server.requests[0]
    assert request.url.host == HOST and request.url.port is None and request.url.scheme == "https"
    assert request.headers["Authorization"] == httpx.BasicAuth("osadmin", PASSWORD)._auth_header
    assert request.headers["Accept"] == "application/json"


@pytest.mark.parametrize("answer", [
    NO_CSR,
    httpx.Response(400, json={"key": 400, "messages": ["The certificate does not exist"]}),
    httpx.Response(200, json={"certificate": None}),
])
def test_identity_none(answer):
    assert ask(Server(answer), "identity", "tomcat") is None


@pytest.mark.parametrize("answer, said", [
    (httpx.Response(404, text=TOMCAT_404), "Cisco Tomcat is restarting"),  # not "no certificate"
    (httpx.Response(503, text="<html>busy</html>"), "Cisco Tomcat is restarting"),
    (httpx.Response(500, json={"messages": ["Unknown Error Occured"], "trackingID": "UC_9"}),
     "Unknown Error Occured (HTTP 500, tracking ID UC_9)"),
    (httpx.Response(200, json={"status": "ok"}), "holds no certificate"),
    (httpx.Response(200, text="<html>Welcome</html>"), "holds no certificate"),
    (httpx.Response(200, json={"certificate": DAMAGED}), "damaged"),
    (httpx.Response(302, headers={"Location": "https://other.example.net/"}), "HTTP 302"),
])
def test_identity_that_cannot_be_read_is_an_error(answer, said):
    server = Server(answer)
    assert said in error(DeviceError, server, "identity", "tomcat")
    assert len(server.requests) == 1


def test_upload_identity_sends_the_leaf_only():
    server = Server(httpx.Response(200, json={"messages": ["done"]}))
    ask(server, "upload_identity", "tomcat", f"\n{LEAF}\n")
    assert server.seen == [("POST", "/platformcom/api/v1/certmgr/config/identity/certificates")]
    assert server.body() == {"service": "tomcat", "certificates": [LEAF.strip()]}


@pytest.mark.parametrize("text", [LEAF + ISSUING, "", "not a certificate"])
def test_upload_identity_refuses_anything_but_one_certificate(text):
    server = Server()
    with pytest.raises(ValueError, match="the leaf"):
        ask(server, "upload_identity", "tomcat", text)
    assert server.requests == []


def test_a_failed_upload_is_not_sent_again():
    server = Server(httpx.Response(500, json={"key": 500, "messages": ["CSR SAN and\nCertificate SAN does not match"]}))
    with pytest.raises(DeviceError) as caught:
        ask(server, "upload_identity", "tomcat", LEAF)
    assert caught.value.status == 500 and "CSR SAN and Certificate SAN does not match (HTTP 500)" in str(caught.value)
    assert len(server.requests) == 1


# --- trust stores ---

def test_trust_reads_both_shapes_and_odd_certificates(caplog):
    odd = ssl.DER_cert_to_PEM_cert(b"\x30\x03\x02\x01\x01")  # base64 of something that is not a certificate
    server = Server(httpx.Response(200, json={"certificates": [
        {"certificate": ROOT}, DAMAGED, odd, {"certificate": None}, ISSUING.replace("\n", "\\n")]}))
    certs = ask(server, "trust", "CallManager")
    assert server.seen == [("GET", "/platformcom/api/v1/certmgr/config/trust/certificate?service=CallManager")]
    assert [c.common_name for c in certs if c.readable] == ["Example Root CA", "Example Issuing CA"]
    assert [c.der for c in certs if not c.readable] == [b"\x30\x03\x02\x01\x01"]
    assert "2 entries of the CallManager-trust store" in caplog.text


@pytest.mark.parametrize("certificates", [[], None])
def test_an_empty_trust_store(certificates):
    assert ask(Server(httpx.Response(200, json={"certificates": certificates})), "trust", "tomcat") == []


@pytest.mark.parametrize("answer", [
    httpx.Response(200, text="<html>login</html>"),
    httpx.Response(200, json={"messages": []}),
    httpx.Response(200, json=[ROOT]),
    httpx.Response(200, json={"certificates": "none"}),
    httpx.Response(200, json={"certificates": [{"pem": ROOT}]}),  # another shape than the one known
    httpx.Response(404, json={"messages": ["Resource not found"]}),
    httpx.Response(500, text=""),
])
def test_a_trust_store_that_cannot_be_read_is_never_empty(answer):
    assert "reading the tomcat-trust store failed" in error(DeviceError, Server(answer), "trust", "tomcat")


def test_upload_trust():
    server = Server(httpx.Response(201, json={"messages": ["done"]}))
    ask(server, "upload_trust", ["tomcat", "CallManager"], [ROOT, ISSUING], "Cisco CLM")
    assert server.seen == [("POST", "/platformcom/api/v1/certmgr/config/trust/certificates")]
    assert server.body() == {"service": ["tomcat", "CallManager"], "certificates": [ROOT, ISSUING],
                             "description": "Cisco CLM"}
    nothing = Server()
    ask(nothing, "upload_trust", ["tomcat"], [], "Cisco CLM")
    assert nothing.requests == []


def test_delete_trust():
    server = Server(httpx.Response(200, json={}))
    ask(server, "delete_trust", "tomcat", from_pem(make_cert("(Old) Root & CA", 0xF24B))[0])
    assert server.seen == [("DELETE", "/platformcom/api/v1/certmgr/config/trust/certificate"
                                      "?service=tomcat&filename=_Old__Root___CA_00f24b.pem")]
    refused = Server(httpx.Response(400, json={"messages": ["Invalid File Name!"]}))
    assert "Invalid File Name!" in error(DeviceError, refused, "delete_trust", "tomcat", from_pem(ROOT)[0])
    nothing = Server()
    assert "not readable" in error(DeviceError, nothing, "delete_trust", "tomcat", describe(b"\x30\x00"))
    assert nothing.requests == []


@pytest.mark.parametrize("subject, serial, expected", [  # as "show cert list trust" shows them
    ("CN=(STAGING) Baloney Bulgur YE2, O=Let's Encrypt", "AC32E08D1C67D2A6F92051C05BF71F0",
     "_STAGING__Baloney_Bulgur_YE2_0ac32e08d1c67d2a6f92051c05bf71f0.pem"),
    ("C=US, O=ISRG, CN=Root YR", "F24B6D17F9D9AD7CB1C9FEA78782699F", "Root_YR_00f24b6d17f9d9ad7cb1c9fea78782699f.pem"),
    ("CN=YR2", "4EBD24947E24D394802D84A52FD5B319", "YR2_4ebd24947e24d394802d84a52fd5b319.pem"),
    ("CN=QuoVadis Root CA 2", "509", "QuoVadis_Root_CA_2_0509.pem"),
    ("CN=cucm-pub.example.net", "3C7D91E5A2B4F6081927A3B4C5D6E7F8091",
     "cucm-pub.example.net_03c7d91e5a2b4f6081927a3b4c5d6e7f8091.pem"),
    ("CN=Example, Inc. Root, O=Example", "0", "Example__Inc._Root_00.pem"),
])
def test_keystore_filename(subject, serial, expected):
    cert = CertInfo(der=b"", subject=subject, issuer="", not_before="", not_after="", names=(), ca=True, serial=serial)
    assert keystore_filename(cert) == expected


# --- certificate signing requests ---

def test_generate_csr():
    server = Server(httpx.Response(200, json={"csr": CSR_PEM.replace("\n", "\\n"), "trackingId": "UC_2"}))
    assert ask(server, "generate_csr", "tomcat", "multi-server", HOST, (HOST, "example.net")) == CSR_PEM
    assert server.seen == [("POST", "/platformcom/api/v1/certmgr/config/csr")]
    assert server.body() == {"service": "tomcat", "distribution": "multi-server", "commonName": HOST,
                             "altNames": [HOST, "example.net"]}


def test_generate_csr_discards_the_pending_one_once():
    conflict = httpx.Response(409, json={"messages": ["A CSR is pending"]})
    server = Server(conflict, httpx.Response(200, json={}), httpx.Response(200, json={"csr": CSR_PEM}))
    assert ask(server, "generate_csr", "tomcat", "this-server", HOST, [HOST]) == CSR_PEM
    path = "/platformcom/api/v1/certmgr/config/csr"
    assert server.seen == [("POST", path), ("DELETE", f"{path}?service=tomcat"), ("POST", path)]
    assert server.body(0) == server.body(2)

    server = Server(conflict, httpx.Response(200, json={}), conflict)
    message = error(DeviceError, server, "generate_csr", "tomcat", "this-server", HOST, [])
    assert "A CSR is pending (HTTP 409)" in message
    assert len(server.requests) == 3


def test_generate_csr_without_a_csr_in_the_answer():
    server = Server(httpx.Response(200, json={"messages": ["CSR Push operation failed"]}))
    assert "holds no CSR" in error(DeviceError, server, "generate_csr", "tomcat", "multi-server", HOST, [])


def test_pending_csr():
    server = Server(httpx.Response(200, text=CSR_PEM))
    assert ask(server, "pending_csr", "cup-xmpp") == CSR_PEM
    assert server.seen == [("GET", "/platformcom/api/v1/certmgr/config/csr?service=cup-xmpp")]
    assert ask(Server(NO_CSR), "pending_csr", "cup-xmpp") is None
    assert "holds no CSR" in error(DeviceError, Server(httpx.Response(200, text="?")), "pending_csr", "cup-xmpp")
    assert "HTTP 404" in error(DeviceError, Server(httpx.Response(404, text=TOMCAT_404)), "pending_csr", "cup-xmpp")


def test_delete_csr():
    server = Server(httpx.Response(200, json={}))
    ask(server, "delete_csr", "cup-xmpp-ECDSA")
    assert server.seen == [("DELETE", "/platformcom/api/v1/certmgr/config/csr?service=cup-xmpp-ECDSA")]
    ask(Server(NO_CSR), "delete_csr", "tomcat")  # there is none: not an error
    failure = Server(httpx.Response(500, json={"messages": ["Unknown Error Occured"]}))
    assert "Unknown Error Occured" in error(DeviceError, failure, "delete_csr", "tomcat")


# --- refusals and failures ---

@pytest.mark.parametrize("status, said", [(401, "refuses the account osadmin or its password"),
                                          (403, "does not allow this to the account osadmin")])
def test_a_refused_account_is_never_sent_again(status, said):
    server = Server(httpx.Response(status, text=f"no {PASSWORD}"))

    async def go():
        async with client(server) as vos_client:
            with pytest.raises(DeviceAuthError, match=said) as first:
                await vos_client.trust("tomcat")
            with pytest.raises(DeviceAuthError, match="nothing more is sent"):
                await vos_client.identity("tomcat")
            with pytest.raises(DeviceAuthError, match="nothing more is sent"):
                await vos_client.generate_csr_gui("cup-xmpp", "")
            return first.value

    assert asyncio.run(go()).status == status
    assert len(server.requests) == 1


def test_a_refusal_during_requests_running_together_is_the_only_one():
    server = Server(httpx.Response(401))

    async def go():
        async with client(server) as vos_client:
            return await asyncio.gather(vos_client.trust("tomcat"), vos_client.trust("CAPF"), return_exceptions=True)

    assert [type(e) for e in asyncio.run(go())] == [DeviceAuthError] * 2
    assert len(server.requests) == 1


def connect_error(cause: Exception) -> httpx.ConnectError:
    exc = httpx.ConnectError(str(cause))
    exc.__cause__ = cause
    return exc


def untrusted() -> httpx.ConnectError:
    """What httpx raises for a certificate that TLS refuses."""
    cause = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    cause.verify_message = "self-signed certificate"
    return connect_error(cause)


def test_transport_failures():
    message = error(DeviceUntrusted, Server(untrusted()), "identity", "tomcat")
    assert "(self-signed certificate): nothing was sent" in message and "server's page" in message
    message = error(DeviceUnreachable, Server(connect_error(OSError("Connection refused"))), "identity", "tomcat")
    assert message == f"cannot connect to {HOST}: Connection refused"
    server = Server(httpx.ReadTimeout(""))
    message = error(DeviceUnreachable, server, "upload_identity", "tomcat", LEAF)
    assert "did not answer in time while uploading the tomcat certificate" in message
    assert len(server.requests) == 1  # it may have been installed: not sent again
    message = error(DeviceUnreachable, Server(httpx.RemoteProtocolError("")), "delete_csr", "tomcat")
    assert "was lost while deleting the pending tomcat CSR: RemoteProtocolError" in message


def test_errors_are_short_and_without_the_password():
    page = f"<html><style>b {{}}</style><body><b>Bad</b>\n password &quot;{PASSWORD}&quot; {'x' * 900}</body></html>"
    message = error(DeviceError, Server(httpx.Response(500, text=page)), "trust", "tomcat")
    assert 'Bad password "***" xxx' in message and len(message) < 400


def test_no_session_is_kept_between_requests():
    answer = httpx.Response(200, headers={"Set-Cookie": "JSESSIONID=abc; Path=/"}, json={"certificates": []})
    server = Server(answer, answer)

    async def go():
        async with client(server) as vos_client:
            await vos_client.trust("tomcat")
            await vos_client.trust("tomcat")

    asyncio.run(go())
    assert "Cookie" not in server.requests[1].headers


# --- the form of OS Administration ---

LOGIN_PAGE = '<form action="j_security_check"><input name="j_username"><input type="password" name="j_password"></form>'
FORM_PAGE = '<form><input type="hidden" name="token" value="TOKEN1"><select name="certName"></select></form>'
IMP = "imp-pub.example.net"


def proposed(sans: str, common_name: str = IMP) -> httpx.Response:
    return httpx.Response(200, json={"certInfo": [
        {"commonName": common_name, "parentDomain": "example.net", "sanInfo": sans}]})


def gui(*, login=httpx.Response(302, headers={"Location": "/cmplatform/showHome.do"}),
        home=(httpx.Response(200, text="<html>Welcome</html>"),),
        page=httpx.Response(200, text=FORM_PAGE), helper=proposed(f"{IMP}, example.net-xmpp,example.org-***p,"),
        submitted=httpx.Response(200, text='<div class="status">Success: CSR Generated</div>'),
        pending=httpx.Response(200, json={"csr": CSR_PEM})) -> Server:
    first = httpx.Response(200, text=LOGIN_PAGE, headers={"Set-Cookie": "JSESSIONID=s1; Path=/cmplatform; Secure"})
    return Server(first, login, *home, page, helper, submitted, pending)


def form_of(request: httpx.Request) -> str:
    """A multipart body with its random boundary replaced."""
    kind, _, boundary = request.headers["Content-Type"].partition("; boundary=")
    assert kind == "multipart/form-data" and len(boundary) >= 16
    return request.content.decode().replace(boundary, "B")


def field(key: str, value: str) -> str:
    return f'--B\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'


def test_generate_csr_gui():
    server = gui()
    csr, sans = ask(server, "generate_csr_gui", "cup-xmpp-ECDSA", "")
    assert csr == CSR_PEM and sans == [IMP, "example.net", "example.org"]
    assert server.seen == [
        ("GET", "/cmplatform/"),
        ("POST", "/cmplatform/j_security_check"),
        ("GET", "/cmplatform/showHome.do"),
        ("GET", "/cmplatform/certificateGenerateNewCsr.do"),
        ("GET", "/cmplatform/ajaxHelper.do?param=certBasedInformation&param1=cup-xmpp-ECDSA&param2=This-server"),
        ("POST", "/cmplatform/certificateGenerateNewCsr.do"),
        ("GET", "/platformcom/api/v1/certmgr/config/csr?service=cup-xmpp-ECDSA"),
    ]
    assert server.requests[1].content == b"j_username=osadmin&j_password=Pa55-word"
    assert all(r.headers["Cookie"] == "JSESSIONID=s1" for r in server.requests[1:6])
    assert not any("Authorization" in r.headers for r in server.requests[:6])
    assert "Cookie" not in server.requests[6].headers
    assert form_of(server.requests[5]) == (
        field("struts.token.name", "token") + field("token", "TOKEN1") + field("name", "cup-xmpp-ECDSA")
        + field("distribution", "This-server") + field("commonName", "imp-pub-EC.example.net")
        + field("parentDomain", "example.net") + field("key", "384") + field("algorithm", "SHA384")
        + field("sanField", IMP) + field("sanField", "example.net") + field("sanField", "example.org")
        # With its empty file name, or the server takes the field for a text.
        + '--B\r\nContent-Disposition: form-data; name="file"; filename=""\r\n'
          "Content-Type: application/octet-stream\r\n\r\n\r\n--B--\r\n"
    )


@pytest.mark.parametrize("service, common_name, found, expected", [
    ("cup-xmpp", "", IMP, IMP),
    ("cup-xmpp", "chat.example.net", IMP, "chat.example.net"),
    ("cup-xmpp-ECDSA", "chat.example.net", IMP, "chat.example.net"),
    ("cup-xmpp-ECDSA", "", "imp-pub", "imp-pub"),
])
def test_the_common_name_and_the_key_of_the_form(service, common_name, found, expected):
    server = gui(helper=proposed(IMP, found))
    ask(server, "generate_csr_gui", service, common_name)
    form = form_of(server.requests[5])
    assert field("commonName", expected) in form
    key, algorithm = ("384", "SHA384") if service.endswith("ECDSA") else ("2048", "SHA256")
    assert field("key", key) + field("algorithm", algorithm) in form


def test_a_login_refused_by_os_administration_is_not_tried_again():
    server = gui(login=httpx.Response(200, text=f"<p>Log on failed</p>{LOGIN_PAGE}"))

    async def go():
        async with client(server) as vos_client:
            for _ in range(2):
                with pytest.raises(DeviceAuthError, match="refuses the account osadmin"):
                    await vos_client.generate_csr_gui("cup-xmpp", "")

    asyncio.run(go())
    assert [method for method, _ in server.seen] == ["GET", "POST"]


def test_the_login_page_instead_of_the_form_is_a_refusal():
    server = gui(page=httpx.Response(200, text=LOGIN_PAGE))
    error(DeviceAuthError, server, "generate_csr_gui", "cup-xmpp", "")
    assert len(server.requests) == 4


@pytest.mark.parametrize("steps, said, sent", [
    ({"login": httpx.Response(302, headers={"Location": "https://other.example.net/cmplatform/"})},
     "redirects to https://other.example.net", 2),
    ({"login": httpx.Response(302, headers={"Location": f"http://{HOST}/cmplatform/"})},
     f"redirects to http://{HOST}", 2),
    ({"login": httpx.Response(503, text="busy")}, "HTTP 503", 2),
    ({"page": httpx.Response(200, text="<html>new page</html>")}, "no form token", 4),
    ({"helper": httpx.Response(200, text="<html>TOKEN1</html>")}, "the names the server proposes cannot be read", 5),
    ({"helper": httpx.Response(200, json={"certInfo": []})}, "the names the server proposes cannot be read", 5),
    ({"helper": proposed(IMP, "")}, "no common name", 5),
    ({"submitted": httpx.Response(200, text='<td class="ErrorText"><b>Invalid</b> SAN TOKEN1</td>')},
     "failed: Invalid SAN ***", 6),
    ({"submitted": httpx.Response(200, text="<html></html>")}, "does not report a success", 6),
    ({"pending": NO_CSR}, "no CSR is pending", 7),
])
def test_generate_csr_gui_failures(steps, said, sent):
    server = gui(**steps)
    message = error(DeviceError, server, "generate_csr_gui", "cup-xmpp", "")
    assert said in message and "TOKEN1" not in message
    assert len(server.requests) == sent


def test_redirections_have_an_end():
    loop = httpx.Response(302, headers={"Location": "/cmplatform/"})
    server = Server(*[loop] * 20)
    assert "too many redirections" in error(DeviceError, server, "generate_csr_gui", "cup-xmpp", "")
    assert len(server.requests) == vos.MAX_REDIRECTS


# --- the certificate a port presents ---

class FakeWriter:
    def __init__(self, der: bytes) -> None:
        self.der = der
        self.transport = self
        self.aborted = False

    def get_extra_info(self, key: str):
        assert key == "ssl_object"
        return self

    def getpeercert(self, binary_form: bool) -> bytes:
        assert binary_form  # the other form is empty for a certificate that is not verified
        return self.der

    def abort(self) -> None:
        self.aborted = True


def test_served_certificate(monkeypatch):
    writer = FakeWriter(from_pem(LEAF)[0].der)
    asked = {}

    async def open_connection(host, port, **kwargs):
        asked.update(kwargs, host=host, port=port)
        return None, writer

    monkeypatch.setattr(asyncio, "open_connection", open_connection)
    assert asyncio.run(served_certificate(HOST, 8443, 5)).common_name == HOST
    assert (asked["host"], asked["port"], asked["server_hostname"]) == (HOST, 8443, HOST)
    assert asked["ssl"].verify_mode == ssl.CERT_NONE and not asked["ssl"].check_hostname
    assert writer.aborted


@pytest.mark.parametrize("failure, said", [
    (ConnectionRefusedError(111, "Connection refused"), f"cannot connect to {HOST}:8443: Connection refused"),
    (ssl.SSLError(1, "handshake failure"), "TLS failed"),
    (None, "did not answer within 0.01 s"),
])
def test_served_certificate_unreachable(monkeypatch, failure, said):
    async def open_connection(host, port, **kwargs):
        if failure is None:
            await asyncio.Event().wait()
        raise failure

    monkeypatch.setattr(asyncio, "open_connection", open_connection)
    with pytest.raises(DeviceUnreachable) as caught:
        asyncio.run(served_certificate(HOST, 8443, 0.01))
    assert said in str(caught.value)


# --- the command line ---

BANNER = [b"Command Line Interface is starting up, please wait ...\r\n\r\n",
          b"   Welcome to the Platform Command Line Interface\r\n\r\n\x1b[0madmin:"]
SERVICE_LIST = (
    "Requesting service status, please wait...\r\nSystem SSH [STARTED]\r\nCluster Manager [STARTED]\r\n"
    "Name Service Caching Daemon [STARTED]\r\nService Manager is running\r\nGetting list of all services\r\n"
    ">> Return code = 0\r\nA Cisco DB[STARTED]\r\nCisco CTL Provider[STOPPED]  Service Not Activated\r\n"
    "Cisco DRF Local[STARTED]\r\nCisco Tomcat[STARTED]\r\nCisco XCP Connection Manager[STARTED]\r\n"
    "Cisco XCP Router[{state}]\r\nPrimary Node =true\r\n\r\nadmin:"
)
RESTARTED = (
    "Do not press Ctrl+C while the service is restarting. If the service has not restarted properly, execute the "
    "same command again.\r\nService Manager is running\r\nCisco Tomcat[STOPPING]\r\nCommanded Out of Service\r\n"
    "Cisco Tomcat[NOTRUNNING]\r\nService Manager is running\r\nCisco Tomcat[STARTING]\r\n"
    "Cisco Tomcat[STARTED]\r\nadmin:"
)
ROUTER = "utils service restart Cisco XCP Router"
LIST = "utils service list"


class FakeServer:
    """The SSH side of a server: transport and channel in one, with a clock that only its silences move.
    What it says: bytes, None (silence, for `quiet` seconds) or b"" (it closes the session)."""

    def __init__(self, answers: dict[str, list], banner=BANNER) -> None:
        self.answers = {command: deque(said) for command, said in answers.items()}
        self.coming = deque(banner)
        self.now = 0.0
        self.quiet = 0.0
        self.sent: list[str] = []
        self.slept: list[float] = []
        self.terminal = None
        self.closed = False

    def shell(self) -> VosShell:
        return VosShell(HOST, 22, "osadmin", PASSWORD, "SHA256:key", connect=self.connect, clock=lambda: self.now,
                        sleep=self.sleep)

    def connect(self, *args):
        self.connected_with = args
        return self

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def open_session(self, timeout=None):
        return self

    def set_combine_stderr(self, combine: bool) -> None:
        pass

    def get_pty(self, term: str, width: int, height: int) -> None:
        self.terminal = (term, width, height)

    def invoke_shell(self) -> None:
        assert self.terminal, "the command line needs a terminal"

    def settimeout(self, seconds: float) -> None:
        self.quiet = seconds

    def recv_ready(self) -> bool:
        return bool(self.coming) and self.coming[0] is not None

    def recv(self, size: int) -> bytes:
        said = self.coming.popleft() if self.coming else None
        if said is None:
            self.now += self.quiet
            raise TimeoutError
        return said

    def sendall(self, data: bytes) -> None:
        if self.closed:
            raise OSError("Socket is closed")
        line = data.decode()
        assert line.endswith("\n")
        self.sent.append(line[:-1])
        if line != "quit\n":
            said = self.answers[line[:-1]].popleft()
            if isinstance(said, Exception):
                raise said
            self.coming += [f"{line[:-1]}\r\n".encode(), *said]

    def close(self) -> None:
        self.closed = True


def test_run_returns_the_answer_alone():
    server = FakeServer({"show version active": [[b"Active Version: 15.0.1.\x1b[1m", None, b"13901-2\r\nadmin:"]]})
    with server.shell() as shell:
        assert shell.run("show version active") == "Active Version: 15.0.1.13901-2"
    assert server.connected_with == (HOST, 22, "osadmin", PASSWORD, "SHA256:key")
    assert server.terminal == ("vt100", 80, 200)  # tall: a long list is not cut into pages
    assert server.sent == ["show version active", "quit"] and server.closed


def test_a_prompt_followed_by_more_is_not_the_end():
    server = FakeServer({LIST: [[b"\radmin:", b"utils service list\r\nCisco Tomcat[STARTED]\r\n", b"admin:"]]})
    with server.shell() as shell:
        assert shell.service_states() == {"Cisco Tomcat": "STARTED"}


def test_what_came_after_the_last_prompt_is_not_the_next_answer():
    server = FakeServer({LIST: [[None, None, b"Cisco Tomcat[STARTED]\r\nadmin:"]]})
    with server.shell() as shell:
        server.coming.append(b"Backup [DONE]\r\nadmin:")
        assert shell.service_states() == {"Cisco Tomcat": "STARTED"}


def test_a_command_that_does_not_finish():
    late = [None] * 60 + [b"late answer\r\nadmin:"]
    server = FakeServer({"utils diagnose test": [[b"working\r\n", *late]], LIST: [[b"A Cisco DB[STARTED]\r\nadmin:"]]})
    with server.shell() as shell:
        with pytest.raises(DeviceUnreachable, match='within 5 s while running "utils diagnose test".* working'):
            shell.run("utils diagnose test", timeout=5)
        assert shell.run(LIST) == "A Cisco DB[STARTED]"  # not the late answer of the other command


def test_a_command_line_that_never_comes_or_closes():
    server = FakeServer({}, banner=[b"starting up, please wait ..."])
    with pytest.raises(DeviceUnreachable, match="within 120 s while opening the command line"), server.shell():
        pass
    assert server.closed
    server = FakeServer({LIST: [[b"A Cisco", b""]]})
    with server.shell() as shell:
        with pytest.raises(DeviceUnreachable, match="closed the command line"):
            shell.run(LIST)
        with pytest.raises(DeviceUnreachable, match="is closed"):
            shell.run(LIST)


def test_no_terminal():
    server = FakeServer({})

    def refuse(*args):
        raise paramiko.SSHException("Channel closed.")

    server.get_pty = refuse
    with pytest.raises(DeviceUnreachable, match="opens no command line"), server.shell():
        pass
    assert server.closed


def test_service_states():
    server = FakeServer({LIST: [[SERVICE_LIST.format(state="STARTING").encode()], [b"Command failed\r\nadmin:"]]})
    with server.shell() as shell:
        states = shell.service_states()
        assert states == {
            "System SSH": "STARTED", "Cluster Manager": "STARTED", "Name Service Caching Daemon": "STARTED",
            "A Cisco DB": "STARTED", "Cisco CTL Provider": "STOPPED", "Cisco DRF Local": "STARTED",
            "Cisco Tomcat": "STARTED", "Cisco XCP Connection Manager": "STARTED", "Cisco XCP Router": "STARTING",
        }
        assert "Cisco XCP" not in states  # only the beginning of other names
        with pytest.raises(DeviceError, match="shows no service"):
            shell.service_states()


def test_the_last_state_of_a_service_counts():
    assert parse_states("Cisco Tomcat[STARTED]\nCisco Tomcat[STOPPING]\n") == {"Cisco Tomcat": "STOPPING"}


def restart(server: FakeServer, service: str, **kwargs) -> tuple[bool, list[str]]:
    said: list[str] = []
    with server.shell() as shell:
        return shell.restart_service(service, say=said.append, **kwargs), said


def test_restart_service():
    server = FakeServer({"utils service restart Cisco Tomcat": [[None, RESTARTED.encode()]]})
    done, said = restart(server, "Cisco Tomcat")
    assert done and said == ["Restarting Cisco Tomcat", "Cisco Tomcat is STARTED"]
    assert server.sent == ["utils service restart Cisco Tomcat", "quit"] and server.slept == []


def test_a_feature_service_is_not_restarted_here():
    server = FakeServer({"utils service restart Cisco CallManager": [
        [b"Service Manager is running\r\nInvalid service name for restart\r\nadmin:"]]})
    assert restart(server, "Cisco CallManager")[0] is False
    assert server.sent == ["utils service restart Cisco CallManager", "quit"]


def states_in_turn(*states: str) -> list[list[bytes]]:
    return [[SERVICE_LIST.format(state=state).encode()] for state in states]


def test_a_service_still_starting_is_waited_for():
    server = FakeServer({ROUTER: [[b"Cisco XCP Router[STOPPING]\r\nCisco XCP Router[STARTING]\r\nadmin:"]],
                         LIST: states_in_turn("STARTING", "STARTING", "STARTED")})
    done, said = restart(server, "Cisco XCP Router")
    assert done and server.sent == [ROUTER, LIST, LIST, LIST, "quit"]
    assert server.slept == [vos_services.LIST_EVERY] * 3
    assert said == ["Restarting Cisco XCP Router", "Cisco XCP Router is not STARTED yet (STARTING): waiting for it",
                    "Cisco XCP Router is STARTED"]


def test_another_service_started_does_not_count():
    server = FakeServer({ROUTER: [[b"Cisco XCP Router[STARTING]\r\nCisco XCP Connection Manager[STARTED]\r\nadmin:"]],
                         LIST: states_in_turn("STARTED")})
    assert restart(server, "Cisco XCP Router")[0] is True
    assert server.sent == [ROUTER, LIST, "quit"]


def test_a_slow_list_of_services_is_asked_again():
    server = FakeServer({ROUTER: [[b"Cisco XCP Router[STARTING]\r\nadmin:"]],
                         LIST: [[*[None] * 700, b"admin:"], *states_in_turn("STARTED")]})
    done, said = restart(server, "Cisco XCP Router")
    assert done and "did not come in time" in said[2]


def test_a_service_that_never_starts():
    server = FakeServer({ROUTER: [[b"Cisco XCP Router[STARTING]\r\nadmin:"]], LIST: states_in_turn(*["STOPPED"] * 9)})
    with pytest.raises(DeviceError, match="Cisco XCP Router is not STARTED on .* after 60 s: STOPPED"):
        restart(server, "Cisco XCP Router", deadline=60)
    assert server.sent.count(LIST) == 4


def test_a_session_lost_during_the_wait():
    server = FakeServer({ROUTER: [[b"Cisco XCP Router[STARTING]\r\nadmin:"]], LIST: [[b""]]})
    with pytest.raises(DeviceUnreachable, match="closed the command line"):
        restart(server, "Cisco XCP Router")


def test_a_refused_command_is_not_a_restart():
    server = FakeServer({ROUTER: [[b"Executed command unsuccessfully\r\nNo valid command entered\r\nadmin:"]]})
    with pytest.raises(DeviceError, match="did not restart Cisco XCP Router: Executed command unsuccessfully"):
        restart(server, "Cisco XCP Router")
    assert server.sent == [ROUTER, "quit"]


@pytest.mark.parametrize("bad", ["", " ", " Cisco Tomcat", "Cisco Tomcat\n", "Cisco Tomcat\nutils system restart",
                                 "Cisco Tomcat; reboot", "a|b", "<b>", "a&b", "Cisco\tTomcat", "Café"])
def test_service_names(bad):
    server = FakeServer({})
    with pytest.raises(ValueError, match="not the name of a service"):
        restart(server, bad)
    assert server.sent == ["quit"]
    soap_server = Server()
    with pytest.raises(ValueError, match="not the name of a service"):
        restart_feature(soap_server, bad)
    assert soap_server.requests == []


def test_known_service_names():
    for known in ("Cisco Tomcat", "Cisco CallManager", "SOAP -Real-Time Service APIs", "Media (A/B)_1.0"):
        assert service_name(known) == known
    server = FakeServer({})
    with server.shell() as shell, pytest.raises(ValueError):
        shell.run("show version\nutils system restart")
    assert server.sent == ["quit"]


# --- Serviceability ---

MANAGER = "Cisco CallManager"
NOT_SUPPORTED = ("<ns1:ReasonString>Operation not supported</ns1:ReasonString>"
                 '<ns1:ServiceInfoList xsi:nil="1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>')


def soap_answer(operation: str, inner: str, status: int = 200) -> httpx.Response:
    return httpx.Response(status, text=(
        '<?xml version="1.0" encoding="utf-8"?><soapenv:Envelope '
        'xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>'
        f'<ns1:{operation}Response xmlns:ns1="http://schemas.cisco.com/ast/soap"><ns1:{operation}Return>{inner}'
        f"</ns1:{operation}Return></ns1:{operation}Response></soapenv:Body></soapenv:Envelope>"))


def status_answer(status: str, *, service: str = MANAGER, operation: str = "soapGetServiceStatus") -> httpx.Response:
    return soap_answer(operation, (
        "<ns1:ReturnCode>0</ns1:ReturnCode><ns1:ServiceInfoList><ns1:item><ns1:ServiceName>Cisco Tftp"
        "</ns1:ServiceName><ns1:ServiceStatus>Started</ns1:ServiceStatus></ns1:item><ns1:item>"
        f"<ns1:ServiceName>{service}</ns1:ServiceName><ns1:ServiceStatus>{status}</ns1:ServiceStatus>"
        "<ns1:UpTime>3</ns1:UpTime></ns1:item></ns1:ServiceInfoList>"))


FAULT = httpx.Response(500, text=(
    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault>'
    f"<faultcode>soapenv:Server</faultcode><faultstring>Unexpected subelement {PASSWORD}</faultstring></soapenv:Fault>"
    "</soapenv:Body></soapenv:Envelope>"))


def restart_feature(server: Server, service: str = MANAGER, timeout: float = 360) -> list[float]:
    """Returns the waits, which take no time."""
    now = [0.0]
    slept = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    asyncio.run(restart_feature_service(
        HOST, "appadmin", PASSWORD, ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), service, timeout=timeout,
        transport=httpx.MockTransport(server), clock=lambda: now[0], sleep=sleep))
    return slept


def test_restart_feature_service():
    server = Server(status_answer("Starting", operation="soapDoControlServices"), status_answer("Starting"),
                    status_answer("Started", service="cisco callmanager"))
    assert restart_feature(server) == [vos_services.STATUS_EVERY] * 2
    assert {str(r.url) for r in server.requests} == {
        f"https://{HOST}:8443/controlcenterservice2/services/ControlCenterServices"}
    first, *others = [r.content.decode() for r in server.requests]
    assert first == (
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:soap="http://schemas.cisco.com/ast/soap"><soapenv:Body><soap:soapDoControlServices>'
        f"<soap:ControlServiceRequest><soap:NodeName>{HOST}</soap:NodeName><soap:ControlType>Restart</soap:ControlType>"
        f"<soap:ServiceList><soap:item>{MANAGER}</soap:item></soap:ServiceList></soap:ControlServiceRequest>"
        "</soap:soapDoControlServices></soapenv:Body></soapenv:Envelope>")
    assert len(others) == 2 and all(
        f"<soap:soapGetServiceStatus><soap:ServiceStatus>{MANAGER}</soap:ServiceStatus></soap:soapGetServiceStatus>"
        in body and "Restart" not in body for body in others)
    headers = server.requests[0].headers
    assert headers["SOAPAction"] == '""' and headers["Content-Type"] == "text/xml; charset=utf-8"
    assert headers["Authorization"] == httpx.BasicAuth("appadmin", PASSWORD)._auth_header


def test_a_feature_service_started_at_once():
    assert restart_feature(Server(status_answer("Started", operation="soapDoControlServices"))) == []


def test_one_failed_reading_of_the_status_does_not_end_the_wait():
    server = Server(status_answer("Starting"), httpx.ReadTimeout(""), FAULT, status_answer("Started"))
    assert len(restart_feature(server)) == 3


@pytest.mark.parametrize("answers, kind, said, sent", [
    ([httpx.Response(401)], DeviceAuthError, "refuses the application administrator appadmin", 1),
    ([httpx.Response(403)], DeviceAuthError, "does not let the application administrator appadmin", 1),
    ([status_answer("Starting"), httpx.Response(401)], DeviceAuthError, "HTTP 401", 2),
    ([FAULT], DeviceError, "Unexpected subelement *** (HTTP 500)", 1),
    ([soap_answer("soapDoControlServices", NOT_SUPPORTED)], DeviceError, "no status for it (Operation not", 1),
    ([httpx.Response(404, text=TOMCAT_404.replace("404", "&nbsp;"))], DeviceError, "not XML (HTTP 404)", 1),
    ([httpx.Response(200, text='<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>')], DeviceError, "not XML", 1),
    ([httpx.ReadTimeout("")], DeviceUnreachable, "did not answer in time while restarting Cisco CallManager", 1),
    ([untrusted()], DeviceUntrusted, "nothing was sent", 1),
    ([status_answer("Stopped")] * 9, DeviceError, "is not Started on cucm-pub.example.net after 20 s: Stopped", 5),
])
def test_restart_feature_service_failures(answers, kind, said, sent):
    server = Server(*answers)
    with pytest.raises(DeviceError) as caught:
        restart_feature(server, timeout=20)
    assert type(caught.value) is kind and said in str(caught.value) and PASSWORD not in str(caught.value)
    assert len(server.requests) == sent
