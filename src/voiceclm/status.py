"""How a certificate is doing, in one place for the pages, the command line and the monitoring."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from voiceclm.certinfo import CertInfo
from voiceclm.inventory import Certificate, CertificateState
from voiceclm.trust import is_staging

OK, INFO, WARNING, ERROR = "ok", "info", "warning", "error"


@dataclass(frozen=True)
class Status:
    level: str  # OK, INFO (nothing known, or not managed now), WARNING, ERROR
    text: str
    cert: CertInfo | None = None  # the certificate installed, as last read

    @property
    def attention(self) -> bool:
        return self.level in (WARNING, ERROR)


def status_of(cert: Certificate, state: CertificateState | None, days_before: int) -> Status:
    """From what was last read on the server; `days_before`: the general setting."""
    installed = state.installed if state else None
    if not cert.enabled:
        return Status(INFO, "Not renewed (disabled)", installed)
    if state is None:
        return Status(INFO, "Not read yet", None)
    if installed is None:
        return Status(ERROR, f"Not readable: {state.problem}" if state.problem else "No certificate installed", None)
    days = installed.days_left
    if installed.expired:
        return Status(ERROR, "Expired", installed)
    if state.problem:
        return Status(WARNING, f"Last check failed: {state.problem}", installed)
    if is_staging(installed):
        return Status(ERROR, "Signed by a test authority", installed)
    if state.served is not None and state.served.sha256 != installed.sha256:
        return Status(WARNING, "Installed, not in service: a restart is needed", installed)
    if days is None:
        return Status(WARNING, "Not readable", installed)
    # The daily run renews it `before` days ahead; a few days later, something is wrong.
    before = cert.days_before or days_before
    if installed.expires_within(timedelta(days=max(before - 3, 1))):
        return Status(WARNING, f"Expires in {days} days: its renewal is late", installed)
    if installed.expires_within(timedelta(days=before)):
        return Status(INFO, f"Valid, {days} days left: renewed at the next run", installed)
    return Status(OK, f"Valid, {days} days left", installed)
