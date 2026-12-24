"""Restarting the services of a Cisco VOS server (CUCM, IM&P, Unity Connection), so that they use a new
certificate.

There are two kinds of services, each with its own way:

- network services (Cisco Tomcat, Cisco XCP Router...): `utils service restart` in the platform's
  command line, with the platform administrator's account (VosShell);
- feature services (Cisco CallManager, Cisco Trust Verification Service...): the command line answers
  "Invalid service name for restart" for them. They are restarted through the Serviceability "Control
  Center Services" SOAP interface, with the CUCM application administrator's account
  (restart_feature_service).

Only the server knows which kind a service is: try the command line first, then the other.
"""

from __future__ import annotations

import asyncio
import re
import ssl
import time
from collections.abc import Awaitable, Callable
from xml.sax.saxutils import escape

import httpx
import paramiko
from defusedxml import ElementTree as ET

from ciscoclm.cucm import soap
from ciscoclm.cucm.uds import basic_auth_header
from ciscoclm.devices import ssh
from ciscoclm.devices.errors import DeviceAuthError, DeviceError, DeviceUnreachable, DeviceUntrusted
from ciscoclm.devices.vos import one_line, transport_error

STARTED = "STARTED"
NOT_A_NETWORK_SERVICE = "Invalid service name for restart"

# A terminal tall enough for the longest list, so that nothing is shown page by page.
COLUMNS, ROWS = 80, 200
QUIET_SECONDS = 0.2  # the prompt ends an answer once nothing follows it for this long
PROMPT_SECONDS = 120.0  # the first one: "Command Line Interface is starting up, please wait ..."
COMMAND_SECONDS = 120.0
RESTART_SECONDS = 360.0  # `utils service restart` itself
STARTED_SECONDS = 660.0  # the restart, and the wait for STARTED after it
LIST_EVERY = 15.0

# The plain service, which restarts. The "Ex" one next to it activates services and answers
# "Operation not supported" for a restart.
CONTROL_CENTER = "/controlcenterservice2/services/ControlCenterServices"
SOAP_TYPES = "http://schemas.cisco.com/ast/soap"
SOAP_SECONDS = 45.0  # one request
STATUS_EVERY = 5.0

_PROMPT = re.compile(r"admin:$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_STATE = re.compile(r"^\s*(\S.*?)\s*\[\s*([^\]]+?)\s*\]")  # "Cisco Tomcat[STARTED]", "System SSH [STARTED]"
_SERVICE_NAME = re.compile(r"[A-Za-z0-9_./()-]+(?: +[A-Za-z0-9_./()-]+)*")


def service_name(name: str) -> str:
    """`name`, if it can only be the name of a service in a command or in XML; ValueError otherwise."""
    if not _SERVICE_NAME.fullmatch(name):
        raise ValueError(f"not the name of a service: {name!r}")
    return name


class VosShell:
    """The platform's command line over SSH. Everything here blocks: run it in a thread.

    The server runs no command given to SSH itself (an "exec" channel): its command line only works in
    a terminal. So one is opened, and what comes until the next "admin:" prompt is a command's answer."""

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        host_key: str,
        *,
        connect: Callable[..., paramiko.Transport] = ssh.connect,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.host = host
        self._open = lambda: connect(host, port, username, password, host_key)
        self._clock = clock
        self._sleep = sleep
        self._transport: paramiko.Transport | None = None
        self._channel: paramiko.Channel | None = None
        self._received = b""
        self._waiting = False  # for the prompt of a command that did not finish in time

    def __enter__(self) -> VosShell:
        self._transport = self._open()
        try:
            try:
                channel = self._transport.open_session(timeout=PROMPT_SECONDS)
                channel.set_combine_stderr(True)
                channel.get_pty("vt100", COLUMNS, ROWS)
                channel.invoke_shell()
            except (paramiko.SSHException, OSError, EOFError) as exc:
                raise DeviceUnreachable(
                    f"{self.host} opens no command line over SSH: {exc or type(exc).__name__}") from None
            channel.settimeout(QUIET_SECONDS)
            self._channel = channel
            self._until_prompt(PROMPT_SECONDS, "opening the command line")
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        channel, self._channel = self._channel, None
        transport, self._transport = self._transport, None
        if channel is not None:
            try:
                channel.sendall(b"quit\n")  # ends the session on the server, which allows only a few
                channel.close()
            except (paramiko.SSHException, OSError, EOFError):
                pass  # the server closed it first
        if transport is not None:
            transport.close()

    def run(self, command: str, timeout: float = COMMAND_SECONDS) -> str:
        """What a command answers, without its echo and the next prompt. DeviceUnreachable when the prompt
        does not come back within `timeout` seconds: the command may still be running."""
        if not command.isprintable():
            raise ValueError("a command is one line of text")
        if self._waiting:  # what the previous command still says is not this one's answer
            self._until_prompt(timeout, "waiting for the previous command")
        channel = self._live()
        while channel.recv_ready() and channel.recv(65536):
            pass
        self._received = b""
        self._waiting = True
        try:
            channel.sendall(f"{command}\n".encode())
        except (paramiko.SSHException, OSError, EOFError):
            raise self._lost(f'sending "{command}"') from None
        lines = self._until_prompt(timeout, f'running "{command}"').splitlines()
        if lines and lines[0].strip().removeprefix("admin:") == command:
            del lines[0]
        return "\n".join(lines).strip()

    def service_states(self) -> dict[str, str]:
        """{service: state} from `utils service list`: "STARTED", "STARTING", "STOPPED"..."""
        states = parse_states(self.run("utils service list"))
        if not states:
            raise DeviceError(f'{self.host}: "utils service list" shows no service')
        return states

    def restart_service(self, name: str, *, say: Callable[[str], None], deadline: float = STARTED_SECONDS) -> bool:
        """Restart a network service and wait until it is STARTED: True. False when the server does not
        know it as one, which is what it says of a feature service: nothing was done then.

        `deadline`: the seconds all of it may take; DeviceError after that. A heavy service, Cisco XCP
        Router first, may give the prompt back while it is still STARTING: that is not a failure, and the
        list of services tells when it is up. `say` gets each step, for the log of the run."""
        command = f"utils service restart {service_name(name)}"
        ends = self._clock() + deadline
        say(f"Restarting {name}")
        answer = self.run(command, min(RESTART_SECONDS, deadline))
        if NOT_A_NETWORK_SERVICE.lower() in answer.lower():
            return False
        if "command unsuccessful" in answer.lower():  # never restarted: the list would still say STARTED
            raise DeviceError(f"{self.host} did not restart {name}: {one_line(answer)}")
        state = parse_states(answer).get(name, "")
        if state == STARTED or (not state and f"[{STARTED}]" in answer):
            say(f"{name} is {STARTED}")
            return True
        say(f"{name} is not {STARTED} yet{f' ({state})' if state else ''}: waiting for it")
        while True:
            self._sleep(LIST_EVERY)
            try:
                now = self.service_states().get(name, "not in the list of services")
            except DeviceUnreachable:
                if self._channel is None:  # the session is gone, not only slow
                    raise
                now = "unknown, the list of services did not come in time"
            if now == STARTED:
                say(f"{name} is {STARTED}")
                return True
            if now != state:
                say(f"{name}: {now}")
                state = now
            if self._clock() >= ends:
                raise DeviceError(f"{name} is not {STARTED} on {self.host} after {deadline:g} s: {state}")

    def _live(self) -> paramiko.Channel:
        if self._channel is None:
            raise DeviceUnreachable(f"the command line of {self.host} is closed")
        return self._channel

    def _lost(self, what: str) -> DeviceUnreachable:
        self.close()
        return DeviceUnreachable(f"{self.host} closed the command line while {what}")

    def _until_prompt(self, timeout: float, what: str) -> str:
        """What came, up to the prompt. The prompt counts only when nothing follows it: a terminal may
        write it again in front of the command it echoes."""
        channel = self._live()
        ends = self._clock() + timeout
        while True:
            try:
                data = channel.recv(65536)
            except TimeoutError:  # nothing for QUIET_SECONDS
                text = _ANSI.sub("", self._received.decode("utf-8", errors="replace")).rstrip()
                if _PROMPT.search(text):
                    self._waiting = False
                    return _PROMPT.sub("", text)
            except (paramiko.SSHException, OSError, EOFError):
                raise self._lost(what) from None
            else:
                if not data:
                    raise self._lost(what)
                self._received += data
            if self._clock() >= ends:
                said = one_line(_ANSI.sub("", self._received.decode("utf-8", errors="replace"))[-200:])
                raise DeviceUnreachable(f"{self.host} did not finish within {timeout:g} s while {what}; it said last: "
                                        f"{said or 'nothing'}")


def parse_states(output: str) -> dict[str, str]:
    """{service: state} from lines such as "Cisco Tomcat[STARTED]", whatever follows them ("Service Not
    Activated"). A restart shows several states of its service: the last one counts."""
    found = (_STATE.match(line) for line in output.splitlines())
    return {match[1]: match[2] for match in found if match}


async def restart_feature_service(
    host: str,
    username: str,
    password: str,
    tls: ssl.SSLContext,
    service: str,
    *,
    timeout: float = 360.0,
    transport: httpx.AsyncBaseTransport | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
) -> None:
    """Restart a feature service of a CUCM server and wait until it is Started, at most `timeout` seconds.

    `username`: an application administrator of CUCM, not the platform's account. `host`: also the name
    of the server in the request, so as CUCM's own list of servers has it.

    The restart is asked once. It answers while a slow service (Cisco CallManager takes a minute or two)
    is still "Starting": its status is then read again until it is "Started"."""
    name = escape(service_name(service))
    restart = (
        "<soap:soapDoControlServices><soap:ControlServiceRequest>"
        f"<soap:NodeName>{escape(host)}</soap:NodeName><soap:ControlType>Restart</soap:ControlType>"
        f"<soap:ServiceList><soap:item>{name}</soap:item></soap:ServiceList>"
        "</soap:ControlServiceRequest></soap:soapDoControlServices>"
    )
    read = f"<soap:soapGetServiceStatus><soap:ServiceStatus>{name}</soap:ServiceStatus></soap:soapGetServiceStatus>"
    ends = clock() + timeout
    async with httpx.AsyncClient(
        verify=tls,
        timeout=SOAP_SECONDS,
        transport=transport,
        trust_env=False,  # straight to the server, never through a proxy of the environment
        headers={
            "Authorization": basic_auth_header(username, password),
            "Content-Type": "text/xml; charset=utf-8",
            "SOAPAction": '""',
        },
    ) as client:
        control = _ControlCenter(client, host, username, password, service)
        status = await control.ask(f"restarting {service}", restart)
        while status.casefold() != "started":
            if clock() >= ends:
                raise DeviceError(f"{service} is not Started on {host} after {timeout:g} s: {status or 'no status'}")
            await sleep(STATUS_EVERY)
            try:
                status = await control.ask(f"reading the status of {service}", read)
            except (DeviceAuthError, DeviceUntrusted):
                raise
            except DeviceError as exc:  # the restart is under way: one reading that fails does not end it
                status = str(exc)


class _ControlCenter:
    """The Control Center Services of one server, asked about one service."""

    def __init__(self, client: httpx.AsyncClient, host: str, username: str, password: str, service: str) -> None:
        self._client = client
        self._url = f"https://{soap.url_host(host)}:8443{CONTROL_CENTER}"
        self._host = host
        self._username = username
        self._password = password
        self._service = service

    async def ask(self, what: str, body: str) -> str:
        """Send one request, once. Returns the status of the service in its answer, "Started" for example."""
        envelope = (
            f'<soapenv:Envelope xmlns:soapenv="{soap.SOAP_ENV}" xmlns:soap="{SOAP_TYPES}">'
            f"<soapenv:Body>{body}</soapenv:Body></soapenv:Envelope>"
        )
        try:
            response = await self._client.post(self._url, content=envelope.encode())
        except httpx.HTTPError as exc:
            raise transport_error(self._host, what, exc) from None
        status = response.status_code
        if status == 401:
            raise DeviceAuthError(f"{self._host} refuses the application administrator {self._username} or its "
                                  "password (HTTP 401, Serviceability)", status=status)
        if status == 403:
            raise DeviceAuthError(f"{self._host} does not let the application administrator {self._username} control "
                                  "services (HTTP 403, Serviceability)", status=status)
        failed = f"{self._host}: {what} failed"
        try:
            root = ET.fromstring(response.content)
        except (ET.ParseError, ValueError, LookupError):  # also XML that defusedxml or expat refuses
            raise DeviceError(f"{failed}: the answer is not XML (HTTP {status})", status=status) from None
        fault = soap.find(root, "Fault")
        if fault is not None:
            text = self._clean(soap.child_text(fault, "faultstring")) or "no explanation"
            raise DeviceError(f"{failed}: {text} (HTTP {status})", status=status)
        if not response.is_success:
            raise DeviceError(f"{failed} (HTTP {status})", status=status)
        for item in root.iter():
            if soap.local(item.tag) == "item" and self._is_it(soap.child_text(item, "ServiceName")):
                return soap.child_text(item, "ServiceStatus") or ""
        reason = soap.find(root, "ReasonString")
        text = self._clean(reason.text) if reason is not None else ""
        raise DeviceError(f"{failed}: the answer has no status for it{f' ({text})' if text else ''}")

    def _is_it(self, name: str | None) -> bool:
        return (name or "").casefold() == self._service.casefold()

    def _clean(self, text: str | None) -> str:
        return one_line((text or "").replace(self._password, "***") if self._password else text or "")
