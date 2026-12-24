"""What can go wrong with a server, as the renewals and the pages tell it apart."""

from __future__ import annotations

from ciscoclm.secrets import SecretRefused


class DeviceError(Exception):
    """A server answered an error, or something Cisco CLM does not understand. The message is one
    English sentence, without a password, a cookie or a token, fit for the pages and the log."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status  # the HTTP status, when the server gave one


class DeviceUnreachable(DeviceError):
    """No answer: the connection failed or timed out. What was being done may or may not be done."""


class LoginDropped(DeviceUnreachable):
    """The server closed the SSH connection during the login, without an answer to the password: it may not
    have looked at it (a Meeting Server does so when connections follow each other quickly)."""


class DeviceUntrusted(DeviceError):
    """The server's TLS certificate or SSH host key is not the one set for it. Nothing was sent to it."""


class DeviceAuthError(DeviceError, SecretRefused):
    """The server refused the account or its password. Never tried again in the same run: each refusal
    counts toward the account's lockout."""
