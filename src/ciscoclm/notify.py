"""The email after a run (System > Email Notifications)."""

from __future__ import annotations

import smtplib
import ssl
from collections.abc import Iterable
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from ciscoclm.config import ALWAYS, CHANGE, FAILURE, NEVER, STARTTLS, TLS, NotifyConfig
from ciscoclm.history import ACTIONS, CHANGES, KINDS, OUTCOMES, SUCCESS, Event, Run

SMTP_SECONDS = 30.0
SMTP_PASSWORD = "smtp_password"  # the secret's name


class NotifyError(Exception):
    """The mail server did not take the message."""


def wanted(cfg: NotifyConfig, run: Run) -> bool:
    """Is this run worth an email, as the settings say?"""
    if cfg.when == NEVER:
        return False
    if cfg.when == ALWAYS or run.outcome != SUCCESS:
        return True
    return cfg.when == CHANGE and any(action in CHANGES for _subject, action, _detail in run.results)


def compose(cfg: NotifyConfig, run: Run, events: Iterable[Event], url: str) -> EmailMessage:
    lines = [f"{KINDS[run.kind]}{f' of {run.scope}' if run.scope else ''}: {OUTCOMES[run.outcome].lower()}.", ""]
    for subject, action, detail in run.results:
        lines.append(f"- {subject}: {ACTIONS.get(action, action).lower()}{f' ({detail})' if detail else ''}")
    notable = [e for e in events if e.level in ("warning", "error")]
    if notable:
        lines += ["", "Warnings and errors:"]
        lines += [f"- {e.subject}: {e.text}" if e.subject else f"- {e.text}" for e in notable[:40]]
    if url:
        lines += ["", f"The whole run: {url}/runs/{run.id}"]
    return _message(cfg, f"Cisco CLM: {KINDS[run.kind].lower()} {OUTCOMES[run.outcome].lower()}", "\n".join(lines))


def test_message(cfg: NotifyConfig) -> EmailMessage:
    return _message(cfg, "Cisco CLM: test message", "Cisco CLM can send its notifications to this address.")


def _message(cfg: NotifyConfig, subject: str, text: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = cfg.sender
    message["To"] = ", ".join(cfg.recipients)
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=cfg.sender.rsplit("@", 1)[-1])
    message.set_content(text + "\n")
    return message


def send(cfg: NotifyConfig, password: str, message: EmailMessage) -> None:
    """Blocks: run it in a thread. The mail server's certificate is always checked."""
    context = ssl.create_default_context()
    try:
        if cfg.security == TLS:
            server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=SMTP_SECONDS, context=context)
        else:
            server = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=SMTP_SECONDS)
        with server:
            if cfg.security == STARTTLS:
                server.starttls(context=context)
            if cfg.username:
                server.login(cfg.username, password)
            refused = server.send_message(message)
    except smtplib.SMTPAuthenticationError:
        raise NotifyError(f"{cfg.smtp_host} refuses the account {cfg.username} or its password") from None
    except (smtplib.SMTPException, OSError) as exc:
        raise NotifyError(f"{cfg.smtp_host} did not take the message ({type(exc).__name__}: {str(exc)[:200]})") from None
    if refused:
        raise NotifyError(f"{cfg.smtp_host} refuses {', '.join(refused)}")


__all__ = ["ALWAYS", "CHANGE", "FAILURE", "NEVER", "SMTP_PASSWORD", "NotifyError", "compose", "send", "test_message",
           "wanted"]
