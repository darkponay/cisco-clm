"""The error of a server that cannot serve now (a job of server.State that meets a server
which answers it is busy or down). Nothing is wrong with a password, so it is not a
secrets.SecretRefused: nothing counts toward an account's lockout, and the job that meets
it waits `retry_in` seconds, then tries again (server.State._every). One condition for the
whole server, never one failure per account or per message.
"""

from __future__ import annotations


class Unavailable(Exception):
    """A server cannot serve now. `retry_in`: seconds before a request is sent to it again;
    `reason`: why, as the job's status and the log say it (e.g. "CUCM does not
    answer")."""

    def __init__(self, retry_in: float, reason: str) -> None:
        super().__init__(reason)
        self.retry_in = retry_in
        self.reason = reason
