"""Cisco Meeting Server: its certificates, through the MMP (SSH commands, and SFTP for the files).

A Meeting Server has no certificate API. Its administration is the MMP, a restricted shell reached over
SSH; the keys, requests and certificates are files of one flat folder, moved over SFTP with the same
account and password (the MMP's SFTP takes no public key).

Details that matter:
- the MMP closes the SSH connection after each command and refuses a second channel on it ("open
  failed"), as if each command were a login of its own: every operation here has its own connection;
- it now and then refuses a new connection when they come fast, and now and then answers nothing at all.
  A connection is tried again as long as nothing was asked on it; a command that was sent is sent again
  only if it changes nothing. A refused password or host key is never tried again;
- it exits with 0 even when it refuses: the text of its answer says whether a command worked;
- webadmin and webbridge3 must be disabled to change their certificate, and are enabled again even when
  a step fails: a failed renewal must not leave the page people join meetings with down;
- its SFTP silently ignores a relative path when it removes a file: every path starts with "/";
- "pki csr" makes the private key on the server, where it stays: an RSA key of 2048 bits, it takes no
  other type or length. It refuses to overwrite, so the slot's files are removed first.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable, Collection, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import astuple, dataclass
from typing import NoReturn

import paramiko

from ciscoclm.certinfo import CertInfo, from_pem
from ciscoclm.devices import ssh
from ciscoclm.devices.errors import DeviceError, DeviceUnreachable, LoginDropped

log = logging.getLogger(__name__)

# In the order they are applied: webadmin first (no effect on meetings), then callbridge and webbridge3
# one after the other, because they check each other's certificate (C2W).
SERVICES = ("webadmin", "callbridge", "webbridge3")

CONNECT_ATTEMPTS = 4
EMPTY_READS = 3  # reads of a command that answers nothing, before giving up
RETRY_SECONDS = 0.7  # times the attempt's number between two connections
MAX_MESSAGE = 500  # of a server's own message, in an error

# The lines of "webadmin", "callbridge" and "webbridge3" (casefolded) that name the files they use.
_KEY_LINE = {"webadmin": "key file", "callbridge": "key file", "webbridge3": "https key file"}
_CERTIFICATE_LINE = {"webadmin": "certificate file", "callbridge": "certificate file",
                     "webbridge3": "https full chain certificate file"}
_C2W_LINE = {"callbridge": "c2w trusted certs", "webbridge3": "c2w trust bundle"}
# What the answer to a command that failed contains (casefolded).
_REFUSALS = ("failed:", "failure", "error", "must be disabled", "do not match", "does not match", "unknown command",
             "not found", "cannot ", "invalid", "no such")

# A command is one line of words separated by spaces, and the names of a request are joined by commas.
_SLOT = re.compile(r"[A-Za-z0-9]+")  # "pki csr" refuses punctuation in it
_FILE = re.compile(r"\w[\w.+=@~%-]*", re.ASCII)
_HOST = re.compile(r"(\*\.)?[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*", re.IGNORECASE)
_NOT_IN_SUBJECT = frozenset(" ,\"'`$;&|<>()\\")


class _NeverSent(DeviceUnreachable):
    """No connection: what was to be done was not even asked."""


@dataclass(frozen=True)
class SlotFiles:
    """The files of one slot, as "pki list" names them."""

    key: str
    csr: str
    crt: str
    fullchain: str


def slot_files(slot: str) -> SlotFiles:
    return SlotFiles(f"{slot}.key", f"{slot}.csr", f"{slot}.crt", f"{slot}-fchain.pem")


def choose_slot(base: str, live_key: str, files: Collection[str]) -> tuple[str, bool]:
    """The slot (`base` then "a" or "b") for the next key, never the live one, and whether it is proven
    free. When it is not, it holds the certificate before the live one: a renewal may reuse it
    (generate_csr empties it), but a trial run must leave it alone, as it is the way back."""
    _slot(base)
    slots = [slot for slot in (f"{base}a", f"{base}b") if f"{slot}.key".casefold() != live_key.strip().casefold()]
    for slot in slots:
        if not any(name in files for name in astuple(slot_files(slot))):
            return slot, True
    return slots[0], False


def ordered(services: Iterable[str]) -> list[str]:
    """These services, in the order their certificate is applied."""
    wanted = {_service(service) for service in services}
    return [service for service in SERVICES if service in wanted]


class CmsClient:
    """One Meeting Server. Blocking, one operation at a time; nothing connects before the first one, and
    nothing stays open between two of them."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        host_key: str,
        *,
        port: int = 22,
        timeout: float = 90.0,
        connect: Callable[..., paramiko.Transport] = ssh.connect,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout  # of the connection, then of each silence of the server
        self._username = username
        self._password = password
        self._host_key = host_key
        self._connect = connect

    def close(self) -> None:
        """Nothing to do: each operation closes its own connection."""

    def __enter__(self) -> CmsClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # What the server says

    def clustered(self) -> bool:
        """Is it part of a database cluster? Cisco CLM must not renew such a server: a new CA has to be
        coordinated between its nodes."""
        command = "database cluster status"
        text = self._read(command)
        for line in text.splitlines():
            if line.strip().casefold().startswith("status"):
                return "disabled" not in line.casefold()
        raise self._refusal(command, 0, text)

    def live_files(self, service: str) -> tuple[str, str]:
        """(key file, certificate file) the service uses now."""
        service = _service(service)
        settings = self._settings(service)
        key = settings.get(_KEY_LINE[service], "")
        certificate = settings.get(_CERTIFICATE_LINE[service], "")
        if _none(key) or _none(certificate):
            raise DeviceError(f"{self.host}: {service} has no key and certificate set "
                              f"(key file: {key or 'none'}, certificate file: {certificate or 'none'})")
        return key, certificate

    def served_certificate(self, service: str) -> CertInfo:
        """The certificate the service uses: the first of its file, read on the server and never with a
        TLS connection. One that cannot be read is an error, so that nobody takes it for an expired one:
        a failed read must never restart a Meeting Server."""
        name = self.live_files(service)[1]
        text = self.get(name).decode("ascii", errors="replace")
        end = "-----END CERTIFICATE-----"
        leaf = self._certificates(name, text.partition(end)[0] + end)[0]
        if not leaf.readable:
            raise DeviceError(f"{self.host}: the certificate in {name} is not readable")
        return leaf

    def files(self) -> set[str]:
        """The names of the certificates, keys and requests on the server ("pki list")."""
        command = "pki list"
        text = self._read(command)
        found = set()
        for line in (line.strip() for line in text.splitlines()):
            if " " not in line and not line.endswith(":"):
                found.add(line)
            elif _refused(line):  # a heading ("User supplied certificates and keys:") or a sentence
                raise self._refusal(command, 0, text)
        return found - {""}

    def matches(self, key: str, certificate: str) -> bool:
        """Does this certificate (or full chain) belong to this private key? To ask before apply, which
        restarts the service: never on files that do not match."""
        command = f"pki match {_file(key)} {_file(certificate)}"
        status, text = self._ask(command)
        answer = _one_line(text).casefold()
        if "not match" in answer or "mismatch" in answer:
            return False
        if status == 0 and "matching certificate and private key" in answer:
            return True
        raise self._refusal(command, status, text)

    def c2w_trust(self, service: str) -> list[CertInfo]:
        """The certificates the service accepts from its C2W peer (callbridge and webbridge3 check each
        other's), empty when it has none set. A new bundle must hold them as well as the new CA: neither
        the old certificate nor the new one is then refused while the services restart one by one."""
        service = _service(service)
        if service not in _C2W_LINE:
            return []
        settings = self._settings(service)
        name = settings.get(_C2W_LINE[service])
        if name is None:
            log.warning('%s: "%s" has no line "%s": its C2W trust is taken as empty', self.host, service,
                        _C2W_LINE[service])
        if name is None or _none(name):
            return []
        return self._certificates(name, self.get(name).decode("ascii", errors="replace"))

    # The files

    def get(self, name: str) -> bytes:
        path = _path(name)
        with self._sftp(f"reading {name}") as sftp, sftp.open(path, "rb") as file:
            return file.read()

    def put(self, name: str, data: bytes) -> None:
        """Write a file, over the one of that name if there is one."""
        path = _path(name)
        with self._sftp(f"writing {name}") as sftp:
            with sftp.open(path, "wb") as file:
                file.write(data)
            # paramiko hides an error when the file is closed (a full disk may show only there).
            with sftp.open(path, "rb") as file:
                written = file.read()
        if written != data:
            raise DeviceError(f"{self.host}: {name} was not written whole ({len(written)} of {len(data)} bytes)")

    def remove(self, *names: str) -> None:
        """Delete files. One that does not exist is not an error."""
        paths = {name: _path(name) for name in names}
        failed: dict[str, str] = {}
        with self._sftp(f"removing {', '.join(names)}") as sftp:
            for name, path in paths.items():
                try:
                    sftp.remove(path)
                except FileNotFoundError:
                    pass  # as wanted
                except (TimeoutError, ConnectionError):
                    raise
                except OSError as exc:
                    failed[name] = _one_line(str(exc.strerror or exc))
        if failed:  # an SFTP server may answer only "Failure" for a missing file: the MMP's list decides
            left = self.files()
            for name, why in failed.items():
                if name in left:
                    raise DeviceError(f"{self.host}: {name} cannot be removed: {why}")

    # What changes the server

    def generate_csr(
        self,
        slot: str,
        common_name: str,
        sans: Iterable[str],
        *,
        country: str = "",
        province: str = "",
        locality: str = "",
        organization: str = "",
        organizational_unit: str = "",
    ) -> str:
        """Make a new private key and its request in this slot, whose files are removed first ("pki csr"
        overwrites nothing, and an interrupted run may have left some). The request (PEM); the key stays
        on the server. The common name is always among the names: browsers look only there."""
        files = slot_files(_slot(slot))
        names: dict[str, str] = {}
        for name in (common_name, *sans):
            names.setdefault(_host(name).casefold(), name)
        words = ["pki csr", slot, f"CN:{common_name}"]
        for attribute, label, value in (
            ("OU", "organizational unit", organizational_unit), ("O", "organization", organization),
            ("L", "locality", locality), ("ST", "province", province), ("C", "country", country),
        ):
            if value:
                words.append(f"{attribute}:{_subject(label, value)}")
        words.append(f"subjectAltName:{','.join(names.values())}")
        self.remove(*astuple(files))
        self._change(" ".join(words))
        request = self.get(files.csr).decode("ascii", errors="replace")
        if "CERTIFICATE REQUEST-----" not in request:
            raise DeviceError(f"{self.host}: {files.csr} holds no certificate request after \"pki csr\"")
        return request

    def apply(self, service: str, key: str, certificate: str, trust: str = "") -> None:
        """Make the service use this key and certificate (a full chain), and this C2W trust bundle if one
        is given (webadmin has none: ignored). The service RESTARTS: calls and meetings drop for a
        moment. Ask matches() first."""
        service = _service(service)
        pair = f"{_file(key)} {_file(certificate)}"
        bundle = _file(trust) if trust else ""
        if service == "webadmin":
            self._reconfigure(service, [f"webadmin certs {pair}"])
        elif service == "callbridge":
            # It takes its settings while it runs and restarts last: a failure leaves it running on the
            # old certificate.
            self._change(f"callbridge certs {pair}")
            if bundle:
                self._change(f"callbridge trust c2w {bundle}")
            self._change("callbridge restart")
        else:
            steps = [f"webbridge3 https certs {pair}", f"webbridge3 c2w certs {pair}"]
            if bundle:
                steps.append(f"webbridge3 c2w trust {bundle}")
            self._reconfigure(service, steps)

    def _reconfigure(self, service: str, steps: list[str]) -> None:
        """Disable the service, take the steps, enable it. Once it is disabled (or may be: the connection
        was lost before the answer), it is enabled again whatever fails, with the settings it then has."""
        try:
            self._change(f"{service} disable")
        except _NeverSent:
            raise
        except DeviceUnreachable as exc:
            self._enable_again(service, exc)
        for step in steps:
            try:
                self._change(step)
            except DeviceError as exc:
                self._enable_again(service, exc)
        try:
            self._change(f"{service} enable")
        except DeviceError as exc:
            raise type(exc)(f"{exc}. {service} may be DOWN on {self.host}: enable it by hand") from exc

    def _enable_again(self, service: str, failure: DeviceError) -> NoReturn:
        """Enable the service after this failure, and raise it. Tried even after a refused password: the
        account worked a moment ago, and one more refusal is less harm than a service left down."""
        try:
            self._change(f"{service} enable")
        except DeviceError as exc:
            raise type(failure)(f"{service} was not reconfigured ({failure}) and could not be enabled again ({exc}): "
                                f"it is DOWN on {self.host}, enable it by hand") from failure
        raise type(failure)(f"{service} was not reconfigured, and is enabled again: {failure}") from failure

    # Commands

    def _settings(self, service: str) -> dict[str, str]:
        """What the bare command of a service shows: its "Label : Value" lines, labels casefolded."""
        text = self._read(service)
        settings = {}
        for line in text.splitlines():
            label, colon, value = line.partition(":")  # the first one: a value may hold others ("a:443")
            if colon and label.strip():
                settings[" ".join(label.split()).casefold()] = value.strip()
        if _KEY_LINE[service] not in settings:  # "Unknown command: ..." is not a setting
            raise self._refusal(service, 0, text)
        return settings

    def _ask(self, command: str) -> tuple[int, str]:
        """(exit status, answer) of a command that changes nothing: asked again when the answer is empty,
        which happens now and then on a new connection."""
        for attempt in range(1, EMPTY_READS + 1):
            status, text = self._run(command)
            if status or text.strip():
                return status, text
            if attempt < EMPTY_READS:
                time.sleep(RETRY_SECONDS)
        raise self._refusal(command, 0, "")

    def _read(self, command: str) -> str:
        status, text = self._ask(command)
        if status:
            raise self._refusal(command, status, text)
        return text

    def _change(self, command: str) -> None:
        """A command that changes something: sent once, and its answer must not say that it failed."""
        status, text = self._run(command)
        if status or _refused(text):
            raise self._refusal(command, status, text)

    def _refusal(self, command: str, status: int, text: str) -> DeviceError:
        answer = _one_line(text) or (f"exit status {status}, without a message" if status else "no answer")
        return DeviceError(f'{self.host}: "{command}": {answer}')

    def _run(self, command: str) -> tuple[int, str]:
        with self._session(f'"{command}"') as (transport, channel):
            channel.set_combine_stderr(True)
            with self._limit(transport):
                channel.exec_command(command)
            channel.shutdown_write()  # nothing to type: a command that asks a question gets no answer
            answer = bytearray()
            while data := channel.recv(32768):
                answer += data
            if not channel.status_event.wait(self.timeout):
                raise TimeoutError
            status = channel.recv_exit_status()
            if status < 0:  # paramiko's word for a channel closed without an exit status
                raise EOFError("closed before the end of the command")
            return status, answer.decode("utf-8", errors="replace")

    # Connections

    @contextmanager
    def _sftp(self, doing: str) -> Iterator[paramiko.SFTPClient]:
        with self._session(doing) as (transport, channel):
            with self._limit(transport):
                channel.invoke_subsystem("sftp")
            yield paramiko.SFTPClient(channel)

    @contextmanager
    def _session(self, doing: str) -> Iterator[tuple[paramiko.Transport, paramiko.Channel]]:
        """A new connection and its only channel, closed at the end; `doing` is for the errors."""
        transport, channel = self._open(doing)
        try:
            yield transport, channel
        except TimeoutError:
            raise DeviceUnreachable(f"{self.host} did not answer in {self.timeout:g} s during {doing}, which may or "
                                    "may not be done") from None
        except (paramiko.SSHException, EOFError, ConnectionError) as exc:
            raise self._lost(doing, exc) from None
        except (paramiko.SFTPError, OSError) as exc:
            if channel.closed:
                raise self._lost(doing, exc) from None
            raise DeviceError(f"{self.host}: {doing}: {_reason(exc)}") from None  # SFTP's own answer
        finally:
            transport.close()

    def _open(self, doing: str) -> tuple[paramiko.Transport, paramiko.Channel]:
        """Tried several times: nothing is asked of the server yet. A refused password or host key
        (DeviceAuthError, DeviceUntrusted) is raised at once: trying again could lock the account."""
        dropped = False
        for attempt in range(1, CONNECT_ATTEMPTS + 1):
            try:
                transport = self._connect(self.host, self.port, self._username, self._password, self._host_key,
                                          timeout=self.timeout)
                try:
                    channel = transport.open_session(timeout=self.timeout)
                    channel.settimeout(self.timeout)
                    return transport, channel
                except BaseException:
                    transport.close()
                    raise
            except DeviceUnreachable as exc:
                why = str(exc)
                if isinstance(exc, LoginDropped):  # the password was sent: once more, no more than that
                    if dropped:
                        raise _NeverSent(f"{why}, twice ({doing})") from None
                    dropped = True
            except (paramiko.SSHException, OSError, EOFError) as exc:
                why = f"{self.host} refuses the SSH session: {_reason(exc)}"
            if attempt < CONNECT_ATTEMPTS:
                time.sleep(RETRY_SECONDS * attempt)
        raise _NeverSent(f"{why} ({doing}, {CONNECT_ATTEMPTS} attempts)")

    def _lost(self, doing: str, exc: Exception) -> DeviceUnreachable:
        return DeviceUnreachable(f"the connection to {self.host} was lost during {doing}, which may or may not be done "
                                 f"({_reason(exc)})")

    @contextmanager
    def _limit(self, transport: paramiko.Transport) -> Iterator[None]:
        """paramiko waits without a limit for the answer to a channel's request: this closes the
        connection after the timeout, which ends that wait."""
        timer = threading.Timer(self.timeout, transport.close)
        timer.daemon = True
        timer.start()
        try:
            yield
        finally:
            timer.cancel()

    def _certificates(self, name: str, text: str) -> list[CertInfo]:
        """Those of a PEM file of the server: at least one."""
        try:
            found = from_pem(text)
        except ValueError as exc:
            raise DeviceError(f"{self.host}: {name}: {exc}") from None
        if not found:
            raise DeviceError(f"{self.host}: {name} holds no certificate in PEM form")
        return found


def _refused(text: str) -> bool:
    text = text.casefold()
    return any(words in text for words in _REFUSALS)


def _none(value: str) -> bool:
    """Is no file set? The MMP writes nothing, or "none"."""
    return value.casefold() in ("", "none")


def _one_line(text: str) -> str:
    """A server's message, fit for one line of a page or of the log."""
    line = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return line if len(line) <= MAX_MESSAGE else f"{line[:MAX_MESSAGE]}..."


def _reason(exc: Exception) -> str:
    return _one_line(str(getattr(exc, "strerror", None) or exc)) or type(exc).__name__


# What goes into a command, checked: the MMP is a shell.


def _service(name: str) -> str:
    service = name.strip().lower()
    if service not in SERVICES:
        raise DeviceError(f"unknown Meeting Server service \"{_one_line(name)}\" (one of {', '.join(SERVICES)})")
    return service


def _slot(name: str) -> str:
    if not _SLOT.fullmatch(name):
        raise DeviceError(f"\"{_one_line(name)}\" cannot name a Meeting Server's key: letters and digits only")
    return name


def _file(name: str) -> str:
    if not _FILE.fullmatch(name):
        raise DeviceError(f"\"{_one_line(name)}\" is not a file name Cisco CLM uses on a Meeting Server")
    return name


def _path(name: str) -> str:
    return f"/{_file(name)}"


def _host(name: str) -> str:
    if len(name) > 253 or not _HOST.fullmatch(name):
        raise DeviceError(f"\"{_one_line(name)}\" is not a host name")
    return name


def _subject(label: str, value: str) -> str:
    if not value.isprintable() or _NOT_IN_SUBJECT.intersection(value):
        raise DeviceError(f"the {label} \"{_one_line(value)}\" cannot be put in a Meeting Server's request: no space, "
                          "comma, quote, semicolon or other sign of the command line")
    return value
