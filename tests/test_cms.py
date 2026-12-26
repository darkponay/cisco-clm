"""The Meeting Server client (devices/cms.py), against a fake MMP that behaves as the real one does: one
channel per connection, exit status 0 even for a refusal, SFTP paths from "/"."""

import errno
import logging
import threading
from datetime import UTC, datetime, timedelta

import paramiko
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from voiceclm.devices import cms, ssh
from voiceclm.devices.cms import SERVICES, CmsClient, SlotFiles, choose_slot, ordered, slot_files
from voiceclm.devices.errors import DeviceAuthError, DeviceError, DeviceUnreachable, DeviceUntrusted

HOST = "cms1.example.net"
OK = "SUCCESS"

WEBADMIN = """\
Enabled                 : true
TLS listening interface : a
TLS listening port      : 445
Key file                : clma.key
Certificate file        : clma-fchain.pem
CA Bundle file          : none
HTTP redirect           : Enabled
STATUS                  : webadmin running
"""
CALLBRIDGE = """\
Listening interfaces : a
Preferred interface  : none
Key file             : clma.key
Certificate file     : clma-fchain.pem
Address              : none
CA Bundle file       : none
C2W trusted certs    : clma-c2w.pem
"""
WEBBRIDGE3 = """\
Enabled                                    : true
HTTPS listening ports and interfaces       : a:443
HTTPS Key file                             : wb3.key
HTTPS Full chain certificate file          : wb3-fchain.pem
HTTPS Frame-Ancestors                      : none
HTTP redirect                              : Enabled, Port:80
C2W Allowed listening ports and interfaces : a:9999
C2W Key file                               : c2w.key
C2W Full chain certificate file            : c2w-fchain.pem
C2W Trust bundle                           : none
"""
PKI_LIST = "User supplied certificates and keys:\r\nclma.key\r\nclma.csr\r\nclma-fchain.pem\r\nroot.crt\r\n"
CLUSTERED = """\
Status                  : Enabled
Interface               : a

Nodes:
    192.0.2.11 (me)     : Connected Primary
    192.0.2.12          : Connected Replica ( In Sync )
"""


def certificate(name: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    built = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now)
             .not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256()))
    return built.public_bytes(serialization.Encoding.PEM).decode("ascii")


LEAF, CA, OTHER_CA = certificate("cms1.example.net"), certificate("Example CA"), certificate("Old CA")


class Mmp:
    """What the server holds and answers. `answers`: per command, an answer or a list of successive ones
    (the last one stays); an answer is a text, (exit status, text) or an exception."""

    def __init__(self) -> None:
        self.answers: dict = {
            "webadmin": WEBADMIN, "callbridge": CALLBRIDGE, "webbridge3": WEBBRIDGE3, "pki list": PKI_LIST,
        }
        self.files: dict[str, bytes] = {}
        self.commands: list[str] = []
        self.sftp: list[tuple[str, str]] = []
        self.remove_errors: dict[str, OSError] = {}
        self.logins: list[tuple] = []
        self.login_errors: list[Exception | None] = []  # of the next connections
        self.open_errors: list[Exception | None] = []  # of their channels
        self.transports: list[FakeTransport] = []
        self.write = lambda data: data  # what is kept of a written file
        self.sftp_error: Exception | None = None  # of the next file opened
        self.sftp_closed = False  # is its channel closed by then?
        self.hang = False

    def connect(self, host, port, username, password, host_key, timeout):
        self.logins.append((host, port, username, password, host_key, timeout))
        if self.login_errors and (error := self.login_errors.pop(0)):
            raise error
        self.transports.append(FakeTransport(self))
        return self.transports[-1]

    def answer(self, command: str):
        self.commands.append(command)
        answer = self.answers.get(command, OK)
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, tuple) else (0, answer)

    def changes(self) -> list[str]:
        """The commands sent, without those that only read."""
        return [c for c in self.commands if c not in ("webadmin", "callbridge", "webbridge3", "pki list")]


class FakeTransport:
    def __init__(self, mmp: Mmp) -> None:
        self.mmp = mmp
        self.closed = False
        self.channels = 0

    def open_session(self, timeout):
        assert timeout, "without one, paramiko waits an hour"
        if self.mmp.open_errors and (error := self.mmp.open_errors.pop(0)):
            raise error
        self.channels += 1
        if self.channels > 1:
            raise paramiko.ChannelException(1, "open failed")
        return FakeChannel(self)

    def close(self):
        self.closed = True


class FakeChannel:
    def __init__(self, transport: FakeTransport) -> None:
        self.transport = transport
        self.mmp = transport.mmp
        self.closed = False
        self.timeout = None
        self.combined = False
        self.subsystem = None
        self.status_event = threading.Event()
        self._status = -1
        self._data = b""

    def settimeout(self, timeout):
        self.timeout = timeout

    def set_combine_stderr(self, combine):
        self.combined = combine

    def exec_command(self, command):
        assert not self.transport.closed or self.mmp.hang
        if self.mmp.hang:  # no answer to the request: only the end of the connection ends the wait
            assert self.transport.closed, "this would wait for ever"
            raise paramiko.SSHException("Channel closed.")
        self._status, text = self.mmp.answer(command)
        self._data = text.encode()
        self.status_event.set()

    def invoke_subsystem(self, name):
        self.subsystem = name

    def shutdown_write(self):
        pass

    def recv(self, size):
        assert self.combined and self.timeout
        size = min(size, 7)  # an answer comes in pieces
        data, self._data = self._data[:size], self._data[size:]
        return data

    def recv_exit_status(self):
        return self._status


class FakeSftp:
    def __init__(self, channel: FakeChannel) -> None:
        assert channel.subsystem == "sftp" and channel.timeout
        self.channel = channel
        self.mmp = channel.mmp

    def open(self, path, mode):
        self.mmp.sftp.append((mode, path))
        if self.mmp.sftp_error:
            self.channel.closed = self.mmp.sftp_closed
            raise self.mmp.sftp_error
        if mode == "wb":
            self.mmp.files[path] = b""
        elif path not in self.mmp.files:
            raise OSError(errno.ENOENT, "No such file")
        return FakeFile(self.mmp, path)

    def remove(self, path):
        self.mmp.sftp.append(("rm", path))
        if not path.startswith("/"):
            return  # ignored without a word, as the MMP does
        if path in self.mmp.remove_errors:
            raise self.mmp.remove_errors[path]
        if self.mmp.files.pop(path, None) is None:
            raise OSError(errno.ENOENT, "No such file")


class FakeFile:
    def __init__(self, mmp: Mmp, path: str) -> None:
        self.mmp, self.path = mmp, path

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def read(self):
        return self.mmp.files[self.path]

    def write(self, data):
        self.mmp.files[self.path] += self.mmp.write(data)


@pytest.fixture
def mmp():
    return Mmp()


@pytest.fixture
def waits(monkeypatch):
    waited = []
    monkeypatch.setattr(cms.time, "sleep", waited.append)
    return waited


@pytest.fixture
def client(mmp, waits, monkeypatch):
    monkeypatch.setattr(cms.paramiko, "SFTPClient", FakeSftp)
    with CmsClient(HOST, "admin", "pw", "SHA256:abc", timeout=30.0, connect=mmp.connect) as client:
        yield client
    assert all(t.closed for t in mmp.transports)  # none is left open, whatever happened


# Connections


def test_nothing_connects_before_the_first_operation(client, mmp):
    assert mmp.logins == []
    client.files()
    assert mmp.logins == [(HOST, 22, "admin", "pw", "SHA256:abc", 30.0)]


def test_the_default_connection_is_the_one_that_checks_the_host_key():
    client = CmsClient(HOST, "admin", "pw", "")
    with pytest.raises(DeviceUntrusted, match="no SSH host key is set"):
        client.files()
    assert client._connect is ssh.connect


def test_each_operation_has_its_own_connection(client, mmp):
    # The MMP closes the connection after a command and refuses a second channel on it.
    client.files()
    client.live_files("webadmin")
    client.put("clmb-fchain.pem", b"x")
    assert len(mmp.logins) == 3
    assert [t.channels for t in mmp.transports] == [1, 1, 1]


def test_a_connection_that_fails_is_tried_again(client, mmp, waits):
    mmp.login_errors = [DeviceUnreachable("no answer"), None]
    mmp.open_errors = [paramiko.ChannelException(1, "open failed")]
    assert "clma.key" in client.files()
    assert mmp.commands == ["pki list"]
    assert waits == pytest.approx([0.7, 1.4])


def test_sftp_connections_are_tried_again_too(client, mmp, waits):
    mmp.files["/root.crt"] = b"x"
    mmp.login_errors = [DeviceUnreachable("no answer")]
    assert client.get("root.crt") == b"x"


def test_a_server_that_never_answers_is_given_up(client, mmp, waits):
    mmp.login_errors = [DeviceUnreachable("cannot connect")] * 9
    with pytest.raises(DeviceUnreachable, match=r'cannot connect \("pki list", 4 attempts\)'):
        client.files()
    assert len(mmp.logins) == 4
    assert waits == pytest.approx([0.7, 1.4, 2.1])


@pytest.mark.parametrize("error", [DeviceAuthError("refused"), DeviceUntrusted("another key")])
def test_a_refused_password_or_host_key_is_never_tried_again(client, mmp, waits, error):
    mmp.login_errors = [error]
    with pytest.raises(type(error)):
        client.files()
    assert len(mmp.logins) == 1 and waits == []


@pytest.mark.parametrize("error", [TimeoutError(), paramiko.SSHException("x"), EOFError(), ConnectionResetError()])
def test_a_command_whose_answer_is_lost_is_not_sent_again(client, mmp, waits, error):
    mmp.answers["callbridge certs a.key a.pem"] = error
    with pytest.raises(DeviceUnreachable, match="may or may not be done"):
        client.apply("callbridge", "a.key", "a.pem")
    assert mmp.commands == ["callbridge certs a.key a.pem"]


def test_an_answer_without_an_exit_status_is_a_lost_command(client, mmp):
    mmp.answers["callbridge restart"] = (-1, "")
    with pytest.raises(DeviceUnreachable, match='"callbridge restart".*closed before the end'):
        client.apply("callbridge", "a.key", "a.pem")


def test_a_request_the_server_never_answers_does_not_wait_for_ever(client, mmp, monkeypatch):
    class Timer:
        def __init__(self, seconds, function):
            assert seconds == 30.0
            self.start, self.cancel = function, lambda: None

    monkeypatch.setattr(cms.threading, "Timer", Timer)
    mmp.hang = True
    with pytest.raises(DeviceUnreachable, match="was lost"):
        client.files()


# What the server says


def test_pki_list(client):
    assert client.files() == {"clma.key", "clma.csr", "clma-fchain.pem", "root.crt"}


def test_pki_list_of_a_server_without_files(client, mmp):
    mmp.answers["pki list"] = "User supplied certificates and keys:\n"
    assert client.files() == set()


def test_an_empty_answer_is_asked_again(client, mmp, waits):
    mmp.answers["pki list"] = ["", "\r\n", PKI_LIST]
    assert "clma.key" in client.files()
    assert mmp.commands == ["pki list"] * 3 and waits == [0.7, 0.7]


def test_a_server_that_keeps_answering_nothing_has_not_an_empty_list(client, mmp):
    # Taken as an empty list, both slots would look free: the way back would be erased.
    mmp.answers["pki list"] = ""
    with pytest.raises(DeviceError, match='cms1.example.net: "pki list": no answer'):
        client.files()
    assert mmp.commands == ["pki list"] * 3


def test_a_refused_pki_list_is_not_an_empty_list(client, mmp):
    mmp.answers["pki list"] = "Unknown command: pki\r\n"
    with pytest.raises(DeviceError, match='"pki list": Unknown command: pki$'):
        client.files()


def test_a_file_name_is_not_taken_for_an_error(client, mmp):
    mmp.answers["pki list"] = "User supplied certificates and keys:\nerror.crt\ninvalid.key\n"
    assert client.files() == {"error.crt", "invalid.key"}


@pytest.mark.parametrize("service, files", [
    ("webadmin", ("clma.key", "clma-fchain.pem")),
    ("callbridge", ("clma.key", "clma-fchain.pem")),
    ("webbridge3", ("wb3.key", "wb3-fchain.pem")),  # its HTTPS pair, not its C2W one
    (" WebAdmin ", ("clma.key", "clma-fchain.pem")),
])
def test_live_files(client, mmp, service, files):
    assert client.live_files(service) == files
    assert mmp.commands == [service.strip().lower()]


@pytest.mark.parametrize("line", ["Key file                : none", "Key file                :"])
def test_a_service_without_a_key(client, mmp, line):
    mmp.answers["webadmin"] = WEBADMIN.replace("Key file                : clma.key", line)
    with pytest.raises(DeviceError, match="webadmin has no key and certificate set"):
        client.live_files("webadmin")


def test_a_service_without_a_certificate(client, mmp):
    mmp.answers["callbridge"] = CALLBRIDGE.replace("Certificate file     : clma-fchain.pem", "Certificate file : None")
    with pytest.raises(DeviceError, match="certificate file: None"):
        client.live_files("callbridge")


def test_a_service_the_server_does_not_know(client, mmp):
    mmp.answers["webbridge3"] = "Unknown command: webbridge3\r\nType help for a list"
    with pytest.raises(DeviceError) as caught:
        client.live_files("webbridge3")
    assert str(caught.value) == f'{HOST}: "webbridge3": Unknown command: webbridge3 Type help for a list'


def test_a_command_that_exits_with_an_error(client, mmp):
    mmp.answers["webadmin"] = (3, WEBADMIN)
    with pytest.raises(DeviceError, match='"webadmin": Enabled'):
        client.live_files("webadmin")
    mmp.answers["webadmin"] = (3, "")
    with pytest.raises(DeviceError, match="exit status 3"):
        client.live_files("webadmin")


@pytest.mark.parametrize("text, clustered", [
    ("Status                  : Disabled\r\n", False), (CLUSTERED, True), ("Status : Initializing\n", True)])
def test_clustered(client, mmp, text, clustered):
    mmp.answers["database cluster status"] = text
    assert client.clustered() is clustered
    assert mmp.commands == ["database cluster status"]


@pytest.mark.parametrize("text", ["Unknown command: database", "FAILURE: busy", "Interface : a"])
def test_a_cluster_status_that_says_nothing_is_not_a_standalone_server(client, mmp, text):
    mmp.answers["database cluster status"] = text
    with pytest.raises(DeviceError, match=f'"database cluster status": {text}'):
        client.clustered()


def test_served_certificate_is_the_first_of_the_live_file(client, mmp):
    mmp.files["/wb3-fchain.pem"] = (LEAF + CA).encode()
    assert client.served_certificate("webbridge3").common_name == "cms1.example.net"
    assert mmp.commands == ["webbridge3"] and mmp.sftp == [("rb", "/wb3-fchain.pem")]


def test_served_certificate_does_not_depend_on_the_rest_of_the_chain(client, mmp):
    damaged = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"
    mmp.files["/clma-fchain.pem"] = (LEAF + damaged).encode()
    assert client.served_certificate("webadmin").common_name == "cms1.example.net"


@pytest.mark.parametrize("content, message", [
    ("", "holds no certificate"),
    (LEAF[:200], "holds no certificate|not readable"),
    ("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n", "not readable"),
    ("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n", "not readable"),
])
def test_an_unreadable_live_certificate_is_an_error(client, mmp, content, message):
    # Returned as a certificate without dates, it would look expired: the renewal would restart the server.
    mmp.files["/clma-fchain.pem"] = content.encode()
    with pytest.raises(DeviceError, match=message):
        client.served_certificate("webadmin")


def test_c2w_trust(client, mmp):
    mmp.files["/clma-c2w.pem"] = (CA + OTHER_CA).encode()
    assert [c.common_name for c in client.c2w_trust("callbridge")] == ["Example CA", "Old CA"]
    assert mmp.sftp == [("rb", "/clma-c2w.pem")]


def test_c2w_trust_of_webbridge3_has_another_label(client, mmp):
    assert client.c2w_trust("webbridge3") == []  # "none"
    mmp.answers["webbridge3"] = WEBBRIDGE3.replace("C2W Trust bundle                           : none",
                                                   "C2W Trust bundle                           : trust.pem")
    mmp.files["/trust.pem"] = CA.encode()
    assert [c.common_name for c in client.c2w_trust("webbridge3")] == ["Example CA"]


def test_webadmin_has_no_c2w_trust(client, mmp):
    assert client.c2w_trust("webadmin") == []
    assert mmp.commands == []


def test_a_missing_c2w_line_is_reported(client, mmp, caplog):
    mmp.answers["callbridge"] = CALLBRIDGE.replace("C2W trusted certs    : clma-c2w.pem\n", "")
    with caplog.at_level(logging.WARNING):
        assert client.c2w_trust("callbridge") == []
    assert "c2w trusted certs" in caplog.text


def test_a_c2w_bundle_that_cannot_be_read_is_an_error(client, mmp):
    with pytest.raises(DeviceError, match="reading clma-c2w.pem: No such file"):
        client.c2w_trust("callbridge")
    mmp.files["/clma-c2w.pem"] = b"nothing"
    with pytest.raises(DeviceError, match="clma-c2w.pem holds no certificate"):
        client.c2w_trust("callbridge")


@pytest.mark.parametrize("answer, expected", [
    ("Matching certificate and private key\r\n", True),
    ("Certificate and private key do not match", False),
    ("FAILURE: Key and certificate problem: certificate and private key do not match", False),
    ((1, "certificate does not match private key"), False),
    ("Not matching certificate and private key", False),
])
def test_pki_match(client, mmp, answer, expected):
    mmp.answers["pki match clmb.key clmb-fchain.pem"] = answer
    assert client.matches("clmb.key", "clmb-fchain.pem") is expected
    assert mmp.commands == ["pki match clmb.key clmb-fchain.pem"]


@pytest.mark.parametrize("answer", [
    "clmb.key: no such file", (2, "Matching certificate and private key"), "Usage: pki match <key> <cert>"])
def test_a_pki_match_that_did_not_compare_is_an_error(client, mmp, answer):
    mmp.answers["pki match clmb.key clmb-fchain.pem"] = answer
    with pytest.raises(DeviceError, match="pki match"):
        client.matches("clmb.key", "clmb-fchain.pem")


# Files


def test_put_writes_from_the_root_and_reads_back(client, mmp):
    client.put("clmb-fchain.pem", b"chain")
    assert mmp.files == {"/clmb-fchain.pem": b"chain"}
    assert mmp.sftp == [("wb", "/clmb-fchain.pem"), ("rb", "/clmb-fchain.pem")]


def test_a_file_not_written_whole_is_an_error(client, mmp):
    mmp.write = lambda data: data[:2]
    with pytest.raises(DeviceError, match="clmb-fchain.pem was not written whole \\(2 of 5 bytes\\)"):
        client.put("clmb-fchain.pem", b"chain")


def test_get(client, mmp):
    mmp.files["/clma.csr"] = b"\x00\xff"
    assert client.get("clma.csr") == b"\x00\xff"
    with pytest.raises(DeviceError, match="cms1.example.net: reading none.csr: No such file") as caught:
        client.get("none.csr")
    assert not isinstance(caught.value, DeviceUnreachable)  # the server answered


@pytest.mark.parametrize("error, closed, kind", [
    (OSError("Failure"), False, DeviceError), (PermissionError(errno.EACCES, "Permission denied"), False, DeviceError),
    (paramiko.SFTPError("Garbage packet received"), False, DeviceError),
    (OSError("Socket is closed"), True, DeviceUnreachable), (TimeoutError(), False, DeviceUnreachable),
    (paramiko.SSHException("Server connection dropped"), True, DeviceUnreachable)])
def test_a_lost_transfer_is_told_from_a_refused_one(client, mmp, error, closed, kind):
    mmp.sftp_error, mmp.sftp_closed = error, closed
    with pytest.raises(DeviceError) as caught:
        client.put("clmb-fchain.pem", b"chain")
    assert type(caught.value) is kind
    assert len(mmp.logins) == 1


def test_remove_ignores_what_does_not_exist(client, mmp):
    mmp.files = {"/a.key": b"", "/b.key": b""}
    client.remove("a.key", "none.csr", "b.key")
    assert mmp.files == {}
    assert len(mmp.logins) == 1  # one connection for all of them


def test_a_file_that_cannot_be_removed_is_an_error(client, mmp):
    mmp.files = {"/clma.key": b"", "/clma.csr": b""}
    mmp.remove_errors = {"/clma.key": OSError("Failure")}
    with pytest.raises(DeviceError, match="clma.key cannot be removed: Failure"):
        client.remove("clma.key", "clma.csr")
    assert mmp.files == {"/clma.key": b""}  # the others are removed


def test_a_removal_whose_answer_is_lost_is_an_error(client, mmp):
    mmp.remove_errors = {"/clmb.key": TimeoutError()}
    with pytest.raises(DeviceUnreachable, match="removing clmb.key"):
        client.remove("clmb.key")


def test_a_vague_failure_for_a_missing_file_is_harmless(client, mmp):
    mmp.remove_errors = {"/clmb.key": OSError("Failure")}  # not in "pki list"
    client.remove("clmb.key")
    assert mmp.commands == ["pki list"]


# Requests


CSR = "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"


@pytest.fixture
def signs(mmp):
    """`pki csr` makes the files of slot clmb, and refuses to overwrite them."""
    answer = mmp.answer

    def pki_csr(command):
        status, text = answer(command)
        if command.startswith("pki csr clmb ") and text == OK:
            if {"/clmb.key", "/clmb.csr"} & set(mmp.files):
                return 0, "clmb.key: file exists, cannot overwrite"
            mmp.files |= {"/clmb.key": b"key", "/clmb.csr": CSR.encode()}
        return status, text

    mmp.answer = pki_csr
    return mmp


def test_generate_csr(client, signs):
    request = client.generate_csr(
        "clmb", "cms1.example.net", ["join.example.net", "CMS1.example.net", "*.meet.example.net"], country="US",
        province="CA", locality="Springfield", organization="Example", organizational_unit="IT")
    assert request == CSR
    assert signs.commands == [
        "pki csr clmb CN:cms1.example.net OU:IT O:Example L:Springfield ST:CA C:US "
        "subjectAltName:cms1.example.net,join.example.net,*.meet.example.net"]


def test_generate_csr_without_subject_nor_other_names(client, signs):
    client.generate_csr("clmb", "cms1.example.net", [], country="", province="", locality="", organization="",
                        organizational_unit="")
    assert signs.commands == ["pki csr clmb CN:cms1.example.net subjectAltName:cms1.example.net"]


def test_generate_csr_empties_the_slot_first_and_no_other(client, signs):
    signs.files = {f"/{name}": b"old" for name in (
        "clmb.key", "clmb.csr", "clmb.crt", "clmb-fchain.pem", "clmb-c2w.pem", "clma.key")}
    client.generate_csr("clmb", "cms1.example.net", [])
    assert signs.sftp[:4] == [("rm", "/clmb.key"), ("rm", "/clmb.csr"), ("rm", "/clmb.crt"), ("rm", "/clmb-fchain.pem")]
    assert signs.files == {"/clmb.key": b"key", "/clmb.csr": CSR.encode(), "/clmb-c2w.pem": b"old", "/clma.key": b"old"}


def test_a_refused_request(client, mmp):
    command = "pki csr clmb CN:cms1.example.net subjectAltName:cms1.example.net"
    mmp.answers[command] = "FAILURE:\r\n  bad   request\x1b[0m\r\n"
    with pytest.raises(DeviceError) as caught:
        client.generate_csr("clmb", "cms1.example.net", [])
    assert str(caught.value) == f'{HOST}: "{command}": FAILURE: bad request [0m'


def test_a_request_that_was_not_made(client, mmp):
    mmp.answers["pki csr clmb CN:cms1.example.net subjectAltName:cms1.example.net"] = OK
    with pytest.raises(DeviceError, match="reading clmb.csr: No such file"):
        client.generate_csr("clmb", "cms1.example.net", [])


def test_a_request_file_without_a_request(client, signs, monkeypatch):
    monkeypatch.setitem(globals(), "CSR", "")
    with pytest.raises(DeviceError, match="clmb.csr holds no certificate request"):
        client.generate_csr("clmb", "cms1.example.net", [])


# Names that would change the command


BAD_NAMES = ["", "a b", "a;b", "a\nb", "a\n", 'a"b', "a'b", "a|b", "a&b", "a`b", "$a", "a\x00b", "a\x7fb", "../a", "/a",
             "a/b", "-a", "é"]


@pytest.mark.parametrize("name", BAD_NAMES)
def test_dangerous_file_names_are_refused(client, mmp, name):
    for call in (
        lambda: client.get(name), lambda: client.put(name, b""), lambda: client.remove("a.key", name),
        lambda: client.matches(name, "a.pem"), lambda: client.matches("a.key", name),
        lambda: client.apply("webadmin", name, "a.pem"), lambda: client.apply("callbridge", "a.key", name),
    ):
        with pytest.raises(DeviceError, match="is not a file name"):
            call()
    if name:  # an empty one means no trust bundle
        with pytest.raises(DeviceError, match="is not a file name"):
            client.apply("webbridge3", "a.key", "a.pem", name)
    assert mmp.logins == []  # refused before anything is sent: the service was not disabled


@pytest.mark.parametrize("name", [*BAD_NAMES, "a.b", "a-b", "a_b"])
def test_dangerous_slot_names_are_refused(client, mmp, name):
    with pytest.raises(DeviceError, match="letters and digits only"):
        client.generate_csr(name, "cms1.example.net", [])
    with pytest.raises(DeviceError, match="letters and digits only"):
        choose_slot(name, "clma.key", set())
    assert mmp.logins == []


@pytest.mark.parametrize("name", [*BAD_NAMES, "a,b", "a:b", "a..b", ".a", "a.", "a.*", "a" * 254])
def test_dangerous_host_names_are_refused(client, mmp, name):
    with pytest.raises(DeviceError, match="is not a host name"):
        client.generate_csr("clmb", name, [])
    with pytest.raises(DeviceError, match="is not a host name"):
        client.generate_csr("clmb", "cms1.example.net", ["join.example.net", name])
    assert mmp.logins == []


@pytest.mark.parametrize("field", ["country", "province", "locality", "organization", "organizational_unit"])
@pytest.mark.parametrize("value", [
    "My Office", "Example,Inc", 'a"b', "a'b", "a;b", "a\nb", "a\tb", "a\x00b", "a\\b", " "])
def test_dangerous_subject_fields_are_refused(client, mmp, field, value):
    with pytest.raises(DeviceError, match=f"the {field.replace('_', ' ')} .* cannot be put in") as caught:
        client.generate_csr("clmb", "cms1.example.net", [], **{field: value})
    assert "\n" not in str(caught.value)
    assert mmp.logins == []


@pytest.mark.parametrize("call", [
    lambda c: c.live_files("xmpp"), lambda c: c.served_certificate("webadmin; reboot"), lambda c: c.c2w_trust(""),
    lambda c: c.apply("turn", "a.key", "a.pem"), lambda c: ordered(["webadmin", "xmpp"]),
])
def test_unknown_services_are_refused(client, mmp, call):
    with pytest.raises(DeviceError, match="unknown Meeting Server service"):
        call(client)
    assert mmp.logins == []


# Applying


def test_apply_webadmin(client, mmp):
    client.apply("webadmin", "clmb.key", "clmb-fchain.pem", "clmb-c2w.pem")
    assert mmp.commands == ["webadmin disable", "webadmin certs clmb.key clmb-fchain.pem", "webadmin enable"]


def test_apply_callbridge(client, mmp):
    client.apply("callbridge", "clmb.key", "clmb-fchain.pem", "clmb-c2w.pem")
    assert mmp.commands == ["callbridge certs clmb.key clmb-fchain.pem", "callbridge trust c2w clmb-c2w.pem",
                            "callbridge restart"]


def test_apply_webbridge3(client, mmp):
    client.apply("webbridge3", "clmb.key", "clmb-fchain.pem", "clmb-c2w.pem")
    assert mmp.commands == [
        "webbridge3 disable", "webbridge3 https certs clmb.key clmb-fchain.pem",
        "webbridge3 c2w certs clmb.key clmb-fchain.pem", "webbridge3 c2w trust clmb-c2w.pem", "webbridge3 enable"]


def test_apply_without_a_trust_bundle(client, mmp):
    client.apply("callbridge", "clmb.key", "clmb-fchain.pem")
    client.apply("webbridge3", "clmb.key", "clmb-fchain.pem")
    assert not any("trust" in command for command in mmp.commands)


def test_a_failed_callbridge_is_not_restarted(client, mmp):
    mmp.answers["callbridge trust c2w c2w.pem"] = "FAILURE: file is not a bundle"
    with pytest.raises(DeviceError, match="file is not a bundle"):
        client.apply("callbridge", "a.key", "a.pem", "c2w.pem")
    assert "callbridge restart" not in mmp.commands


@pytest.mark.parametrize("failure, kind", [
    ("FAILURE: Key and certificate problem", DeviceError), ((1, "busy"), DeviceError),
    (EOFError(), DeviceUnreachable)])
def test_a_service_is_enabled_again_after_a_failed_step(client, mmp, failure, kind):
    mmp.answers["webbridge3 c2w certs a.key a.pem"] = failure
    with pytest.raises(kind, match="webbridge3 was not reconfigured, and is enabled again: ") as caught:
        client.apply("webbridge3", "a.key", "a.pem", "c2w.pem")
    assert type(caught.value) is kind
    assert mmp.commands == ["webbridge3 disable", "webbridge3 https certs a.key a.pem",
                            "webbridge3 c2w certs a.key a.pem", "webbridge3 enable"]


def test_a_service_that_cannot_be_enabled_again_is_said_to_be_down(client, mmp):
    mmp.answers |= {"webadmin certs a.key a.pem": "FAILURE: bad file", "webadmin enable": "FAILURE: no interface"}
    with pytest.raises(DeviceError, match="bad file.*no interface.*it is DOWN on cms1.example.net") as caught:
        client.apply("webadmin", "a.key", "a.pem")
    assert mmp.commands[-1] == "webadmin enable" and mmp.commands.count("webadmin enable") == 1
    assert "\n" not in str(caught.value)


def test_a_last_enable_that_fails_says_that_the_service_may_be_down(client, mmp):
    mmp.answers["webadmin enable"] = "FAILURE: no interface"
    with pytest.raises(DeviceError, match="no interface.*may be DOWN on cms1.example.net"):
        client.apply("webadmin", "a.key", "a.pem")


def test_a_refused_disable_changes_nothing(client, mmp):
    mmp.answers["webadmin disable"] = "FAILURE: busy"
    with pytest.raises(DeviceError, match='"webadmin disable": FAILURE: busy$'):
        client.apply("webadmin", "a.key", "a.pem")
    assert mmp.commands == ["webadmin disable"]


def test_a_disable_whose_answer_is_lost_is_undone(client, mmp):
    mmp.answers["webadmin disable"] = EOFError()
    with pytest.raises(DeviceUnreachable, match="is enabled again"):
        client.apply("webadmin", "a.key", "a.pem")
    assert mmp.commands == ["webadmin disable", "webadmin enable"]


def test_a_disable_never_sent_needs_no_enable(client, mmp):
    mmp.login_errors = [DeviceUnreachable("cannot connect")] * 4
    with pytest.raises(DeviceUnreachable, match="cannot connect"):
        client.apply("webadmin", "a.key", "a.pem")
    assert len(mmp.logins) == 4 and mmp.commands == []


def test_a_password_refused_midway_does_not_leave_the_service_down(client, mmp):
    mmp.login_errors = [None, DeviceAuthError("refused")]
    with pytest.raises(DeviceAuthError, match="is enabled again: refused"):
        client.apply("webadmin", "a.key", "a.pem")
    assert mmp.commands == ["webadmin disable", "webadmin enable"]


@pytest.mark.parametrize("answer", [
    "Webadmin must be disabled", "failed: x", "ERROR", "Unknown command", "file not found", "cannot do that",
    "Invalid file", "no such file", "Key and certificate do not match"])
def test_every_refusal_of_the_mmp_is_seen_despite_its_exit_status(client, mmp, answer):
    mmp.answers["callbridge restart"] = (0, answer)
    with pytest.raises(DeviceError, match=answer):
        client.apply("callbridge", "a.key", "a.pem")


def test_a_long_message_is_cut(client, mmp):
    mmp.answers["callbridge restart"] = "FAILURE " * 1000
    with pytest.raises(DeviceError) as caught:
        client.apply("callbridge", "a.key", "a.pem")
    assert len(str(caught.value)) < 600


# Slots and order


def test_slot_files():
    assert slot_files("clma") == SlotFiles("clma.key", "clma.csr", "clma.crt", "clma-fchain.pem")


def files_of(*slots):
    return {name for slot in slots for name in (f"{slot}.key", f"{slot}.csr", f"{slot}.crt", f"{slot}-fchain.pem")}


@pytest.mark.parametrize("live, files, expected", [
    ("clma.key", files_of("clma"), ("clmb", True)),
    ("clmb.key", files_of("clmb"), ("clma", True)),
    ("CLMA.KEY", {"CLMA.KEY"}, ("clmb", True)),  # the live one, whatever its case
    ("clma.key", files_of("clma", "clmb"), ("clmb", False)),
    ("clmb.key", files_of("clma", "clmb"), ("clma", False)),
    ("webadmin.key", {"webadmin.key"}, ("clma", True)),  # live elsewhere
    ("webadmin.key", files_of("clma"), ("clmb", True)),
    ("webadmin.key", files_of("clma", "clmb"), ("clma", False)),
    ("clma.key", set(), ("clmb", True)),  # live, even if the list does not show it
])
def test_choose_slot(live, files, expected):
    assert choose_slot("clm", live, files) == expected


@pytest.mark.parametrize("left", ["clmb.key", "clmb.csr", "clmb.crt", "clmb-fchain.pem"])
def test_one_file_left_is_enough_for_a_slot_not_to_be_free(left):
    assert choose_slot("clm", "clma.key", {"clma.key", left}) == ("clmb", False)


def test_a_file_of_another_kind_does_not_take_the_slot():
    assert choose_slot("clm", "clma.key", {"clma.key", "clmb-c2w.pem", "clmbx.key"}) == ("clmb", True)


def test_services_are_applied_webadmin_first_then_the_c2w_pair():
    assert SERVICES == ("webadmin", "callbridge", "webbridge3")
    assert ordered(["webbridge3", "callbridge", "webadmin"]) == ["webadmin", "callbridge", "webbridge3"]
    assert ordered([" WebBridge3", "webadmin", "webbridge3"]) == ["webadmin", "webbridge3"]
    assert ordered([]) == []
