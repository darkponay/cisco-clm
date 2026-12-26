"""SSH with a server whose host key is known (paramiko).

The host key set for the server is compared before the account is: a server with another key gets
neither the user name nor the password. Everything here blocks: the renewals run it in a thread.
"""

from __future__ import annotations

import base64
import hashlib
import socket

import paramiko

from voiceclm.devices.errors import DeviceAuthError, DeviceError, DeviceUnreachable, DeviceUntrusted, LoginDropped

CONNECT_SECONDS = 20.0


def fingerprint(key: paramiko.PKey) -> str:
    """As OpenSSH writes it: "SHA256:" and the base64 of the digest, without padding."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _transport(host: str, port: int, timeout: float) -> paramiko.Transport:
    """A negotiated connection, before any login."""
    try:
        sock = socket.create_connection((host, port), timeout)
    except OSError as exc:
        raise DeviceUnreachable(f"cannot connect to {host}:{port} (SSH): {exc.strerror or exc}") from None
    transport = None
    try:
        transport = paramiko.Transport(sock)
        transport.banner_timeout = transport.auth_timeout = timeout
        transport.start_client(timeout=timeout)
    except (paramiko.SSHException, OSError, EOFError) as exc:
        if transport is not None:
            transport.close()
        sock.close()
        raise DeviceUnreachable(f"SSH failed with {host}:{port}: {exc or type(exc).__name__}") from None
    return transport


def presented_host_key(host: str, port: int = 22, timeout: float = CONNECT_SECONDS) -> tuple[str, str]:
    """(key type, fingerprint) of the host key the server presents, read without trusting it: an admin
    compares it with the server's own. No login is tried."""
    transport = _transport(host, port, timeout)
    try:
        key = transport.get_remote_server_key()
        return key.get_name(), fingerprint(key)
    finally:
        transport.close()


def connect(host: str, port: int, username: str, password: str, host_key: str,
            timeout: float = CONNECT_SECONDS) -> paramiko.Transport:
    """A logged-in connection to the server whose host key has the fingerprint `host_key`."""
    if not host_key:
        raise DeviceUntrusted(f"no SSH host key is set for {host}: set it on the server's page")
    transport = _transport(host, port, timeout)
    try:
        found = fingerprint(transport.get_remote_server_key())
        if found != host_key.strip():
            raise DeviceUntrusted(f"{host} presents another SSH host key ({found}) than the one set for it: nothing was "
                                  "sent. If the server was reinstalled, set its new key on the server's page")
        _log_in(transport, host, username, password)
    except BaseException:
        transport.close()
        raise
    transport.set_keepalive(30)
    return transport


def _log_in(transport: paramiko.Transport, host: str, username: str, password: str) -> None:
    """One attempt, by the method the server offers: "password", or "keyboard-interactive" (some
    appliances offer only that one). A refused password is never sent a second time."""
    refused = f"{host} refuses the account {username} or its password (SSH)"
    try:
        try:
            transport.auth_password(username, password, fallback=False)
        except paramiko.BadAuthenticationType as exc:
            if "keyboard-interactive" not in exc.allowed_types:
                raise DeviceError(f"{host} takes no password over SSH (it offers {', '.join(exc.allowed_types)})") from None
            transport.auth_interactive(username, lambda title, text, prompts: [password for _ in prompts])
    except paramiko.AuthenticationException as exc:
        # paramiko has one exception for the server's refusal and for a connection lost before its answer.
        if any(sign in str(exc) for sign in ("transport shut down", "saw EOF", "timeout")):
            raise LoginDropped(f"{host} closed the connection during the login (SSH)") from None
        raise DeviceAuthError(refused) from None
    except (paramiko.SSHException, OSError, EOFError) as exc:
        raise DeviceUnreachable(f"SSH login to {host} failed: {exc or type(exc).__name__}") from None
    if not transport.is_authenticated():
        raise DeviceAuthError(refused)
