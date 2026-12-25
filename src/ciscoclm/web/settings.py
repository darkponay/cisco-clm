"""The settings pages (System menu): every setting of config.PAGE_SETTINGS, set from the page.

    GET  /ui/settings/renewal, POST .../save   “Renewal Schedule”
    GET  /ui/settings/acme, POST .../save      “Let's Encrypt Settings”; POST .../account opens the account and
                                               checks the domains' CAA records
    GET  /ui/settings/notify, POST .../save    “Email Notifications” (and the mail account's password,
                                               write-only); POST .../test sends a test message

CUCM's settings, the administrators and the time zone are the same for every application of the host: they are set on
Cisco Apps Administration, not here.

Each field shows its value and where it comes from: “database” (set on these pages, kept in the
database) or “default” (these settings are never read from config.toml). “Save” writes only the
settings changed on the page (“Revert to the Default Value” unsets one), after checking
them as Cisco CLM checks its configuration at start. A page saved over settings another admin
changed since it was shown is refused (409) with the current values. They apply to the next run.

A page's password (Page.password) is never shown, logged or put in a page: the page says when and by
whom it was set, and it is never sent to another server or for another account than the ones it was
typed for.
"""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import Response

from ciscoclm import config as config_mod
from ciscoclm import notify
from ciscoclm.acme import AcmeError
from ciscoclm.config import Config, ConfigError
from ciscoclm.dns.lookup import DnsError, caa_problems, check_public
from ciscoclm.engine import open_account, seen_outside
from ciscoclm.inventory import Inventory
from ciscoclm.store import StoreError
from ciscoclm.web import fields
from ciscoclm.web.entry import sentence
from ciscoclm.web.fields import FIELDS
from ciscoclm.web.status import UPDATE, succeeded

if TYPE_CHECKING:
    from ciscoapps_client import Session

    from ciscoclm.server import State

log = logging.getLogger(__name__)

SETTINGS_BODY = 32 * 1024


@dataclass(frozen=True)
class Page:
    name: str
    path: str
    title: str
    legend: str
    keys: tuple[str, ...]
    password: str = ""  # the secret's name (notify.SMTP_PASSWORD); "" = no password field
    password_label: str = ""  # e.g. "Mail Account Password"
    account_key: str = ""  # the setting naming the password's account: the password field comes right under it
    connection_keys: tuple[str, ...] = ()  # where the password goes


PAGES = {p.name: p for p in (
    Page("renewal", "/settings/renewal", "Renewal Schedule", "Renewal Schedule",
         ("renewal.enabled", "renewal.time", "renewal.days_before")),
    Page("acme", "/settings/acme", "Let's Encrypt Settings", "Let's Encrypt",
         ("acme.directory", "acme.terms_agreed", "acme.contact", "acme.dns_servers", "acme.propagation_seconds",
          "acme.preferred_chain")),
    Page("notify", "/settings/notify", "Email Notifications", "Email Notifications",
         ("notify.when", "notify.recipients", "notify.sender", "notify.smtp_host", "notify.smtp_port", "notify.security",
          "notify.username"),
         password=notify.SMTP_PASSWORD, password_label="Mail Account Password", account_key="notify.username",
         connection_keys=("notify.smtp_host", "notify.username")),
)}
assert sorted(k for p in PAGES.values() for k in p.keys) == sorted(config_mod.PAGE_SETTINGS), "one page per setting"
PASSWORDS = tuple(p.password for p in PAGES.values() if p.password)  # the pages' secrets

# What the pages say.
NOTHING_CHANGED = "Nothing changed."  # after CUCM's "Update successful" (web/status.py)
NOT_SAVED = "Nothing was saved."
CHANGED_MEANWHILE = ("These settings were changed meanwhile by {by}: nothing was saved. The page shows their "
                     "current values: make your changes again, then “Save”.")
SAVED = "Settings saved ({count}): they apply to the next run."
PASSWORD_SAVED = "New {label} saved (it will never be shown)."
MAIL_PASSWORD_AGAIN = ("For another mail server or another account, type the password again: Cisco CLM never sends a saved "
                       "password to another server or for another account.")
MAIL_PASSWORD_NEEDED = "No password is set for this mail account: type it."
ACCOUNT_OPEN = "Let's Encrypt knows this account: {url}"
CAA_FINE = "The CAA records of the domains let this account issue their certificates."
CHECK_SLOW = "The check goes on: its result will show on the next page you open here."
MAIL_SENT = "{host} took the test message for {to}."
MAIL_UNSET = "Set and save the recipients, the sender and the mail server first."
PASSWORD_NOT_KEPT = "The password typed was not kept (it is never shown again): type it again."


@dataclass
class Saved:
    """The settings as saved now: what the next run applies."""

    cfg: Config  # the bootstrap file, with the database's settings
    settings: dict[str, Any]  # store.settings()
    info: dict[str, tuple[str, str | None]]  # store.setting_info()
    default_cfg: Config | None  # without the database's settings: the defaults (“Revert to the Default Value”)
    # When and by whom each page's password (PASSWORDS) was set in the database; None: not set.
    passwords: dict[str, tuple[str, str | None] | None]
    problem: str | None = None  # why the saved settings could not be read (the running ones are shown)

    def password_info(self, name: str) -> tuple[str, str | None] | None:
        """When and by whom the secret `name` (Page.password) was set in the database."""
        return self.passwords.get(name)


def load_saved(state: State) -> Saved:
    """The saved settings (in a worker thread: it reads the database and the file)."""
    store = state.store
    problem = None
    try:
        settings = store.settings()
    except StoreError as exc:
        settings, problem = {}, "The database's settings are not readable ({reason}).".format(reason=exc)
    info = store.setting_info()
    try:
        cfg = fields.whole(state.cfg.path, settings)
    except ConfigError as exc:
        cfg = state.cfg
        key, text = fields.whole_problem(exc)
        if key is not None:  # a rule the pages word themselves (fields.WHOLE_PROBLEMS)
            problem = ("The saved settings do not give a valid configuration: {problem} The page shows the ones in "
                       "service.").format(problem=text)
        else:
            problem = ("The saved settings do not give a valid configuration ({reason}): the page shows the ones in "
                       "service.").format(reason=exc)
    try:
        default_cfg = config_mod.load(state.cfg.path)
    except ConfigError:
        default_cfg = None
    passwords = {name: store.secret_info(name) for name in PASSWORDS}
    return Saved(cfg, settings, info, default_cfg, passwords, problem)


def _log_value(key: str, value: Any) -> str:
    if value is None:
        return f"{key} back to its default"
    return f"{key} = {value!r}"


def _changed_by(page: Page, saved: Saved) -> str:
    """Who last set one of the page's settings (or its password): who changed them meanwhile."""
    changed = [saved.info[k] for k in page.keys if k in saved.info]
    if page.password and saved.password_info(page.password) is not None:
        changed.append(saved.password_info(page.password))
    by = max(changed)[1] if changed else None  # (set_at, set_by): the latest
    return by or "another admin"


class SettingsPages:
    """The System menu's settings (a mixin of AdminViews)."""

    def _page_of(self, request: Request) -> Page:
        return PAGES[request.url.path.split("/")[3]]

    def _digest(self, page: Page, saved: Saved) -> str:
        return fields.digest(saved.settings, page.keys, saved.password_info(page.password) if page.password else None)

    def _rows(self, page: Page, saved: Saved, values: dict[str, Any] | None, reverts: set[str]) -> list[dict]:
        rows = []
        for key in page.keys:
            spec = FIELDS[key]
            value = fields.shown(saved.cfg, key) if values is None or key not in values else values[key]
            default_cfg = saved.default_cfg
            rows.append({
                "field": fields.filled(spec),
                "text": fields.as_text(spec, value),
                "origin": saved.cfg.origins.get(key, "default"),
                "info": saved.info.get(key),
                "default_text": fields.as_text(spec, fields.shown(default_cfg, key)) if default_cfg is not None
                else None,
                "revert": key in reverts,
            })
        return rows

    def _settings_page(
        self, session: Session, page: Page, saved: Saved, status: int = 200, *, values: dict[str, Any] | None = None,
        errors: dict[str, str] | None = None, error: str | None = None, typed: bool = False,
        reverts: set[str] | None = None, digest: str | None = None,
    ) -> Response:
        if saved.problem:
            session.flash.append(("warning", saved.problem))
        return self._render(
            "settings.html",
            session,
            status,
            title=page.title,
            page=page,
            pages=PAGES,
            rows=self._rows(page, saved, values, reverts or set()),
            errors=errors or {},
            error=error,
            typed=typed,
            typed_note=PASSWORD_NOT_KEPT,
            password_info=saved.password_info(page.password) if page.password else None,
            digest=digest or self._digest(page, saved),
            account=Inventory(self.state.store).acme_accounts().get(saved.cfg.acme.directory) if page.name == "acme" else None,
        )

    async def settings_view(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        page = self._page_of(request)
        saved = await asyncio.to_thread(load_saved, self.state)
        return self._settings_page(session, page, saved)

    async def settings_save(self, request: Request) -> Response:
        """“Save” of a settings page."""
        session, refused = await self._guard(request, post=True)
        if refused is not None:
            return refused
        page = self._page_of(request)
        form, refused = await self._form(request, session, max_files=0, max_fields=60, back=page.path)
        if refused is not None:
            return refused
        saved = await asyncio.to_thread(load_saved, self.state)
        typed = str(form.get("password") or "") if page.password else ""
        reverts = {k for k in form.getlist("revert") if k in page.keys and saved.cfg.origins.get(k) == "database"}
        if str(form.get("digest") or "") != self._digest(page, saved):
            log.warning("%s saved “%s” over settings changed meanwhile: refused", session.userid, page.title)
            return self._settings_page(session, page, saved, 409, error=CHANGED_MEANWHILE.format(
                by=_changed_by(page, saved)), typed=bool(typed))

        # What was typed, as it would be stored; the fields the form does not have keep their value.
        values: dict[str, Any] = {}
        errors: dict[str, str] = {}
        for key in page.keys:
            spec = FIELDS[key]
            raw = form.get(spec.name)
            if raw is None or key in reverts:
                values[key] = fields.shown(saved.cfg, key)
                continue
            try:
                values[key] = fields.parse(spec, str(raw))
            except fields.FieldProblem as problem:
                errors[key] = problem.message
                values[key] = fields.parse_lenient(spec, str(raw))

        def again(status: int, **context) -> Response:
            context.setdefault("values", values)
            context.setdefault("errors", errors)
            context.setdefault("typed", bool(typed))
            context.setdefault("reverts", reverts)
            return self._settings_page(session, page, saved, status, digest=str(form.get("digest") or ""), **context)

        changes = {k: v for k, v in values.items() if k not in reverts and k not in errors
                   and v != fields.shown(saved.cfg, k)}
        changes.update({k: None for k in reverts})
        errors.update(fields.problems({k: v for k, v in changes.items() if v is not None}, self.state.cfg.path))
        if errors:
            return again(400, error=fields.refused(len(errors)) + " " + NOT_SAVED)
        if not changes and not typed:
            succeeded(session.flash, UPDATE, NOTHING_CHANGED, kind="info")
            return self._redirect(page.path)
        merged = {k: v for k, v in {**saved.settings, **changes}.items() if v is not None}
        try:
            candidate = fields.whole(self.state.cfg.path, merged)
        except ConfigError as exc:
            key, text = fields.whole_problem(exc)
            return again(400, errors={key: text} if key in page.keys else {}, error=text + " " + NOT_SAVED)
        if page.name == "notify" and candidate.notify.username and not typed:
            moved = any(fields.shown(candidate, k) != fields.shown(saved.cfg, k) for k in page.connection_keys)
            if moved or not saved.password_info(page.password):
                text = MAIL_PASSWORD_AGAIN if saved.password_info(page.password) else MAIL_PASSWORD_NEEDED
                return again(400, errors={"password": text}, error=text + " " + NOT_SAVED)
        secrets = {page.password: typed} if typed else None
        written = await asyncio.to_thread(self._write_settings, page, str(form.get("digest") or ""), changes, secrets,
                                          session.userid)
        if written is None:
            return again(500, error="The settings could not be saved (database)." + " " + NOT_SAVED)
        if not written:
            fresh = await asyncio.to_thread(load_saved, self.state)
            return self._settings_page(session, page, fresh, 409, typed=bool(typed),
                                       error=CHANGED_MEANWHILE.format(by=_changed_by(page, fresh)))
        log.info("%s saved “%s”: %s", session.userid, page.title,
                 "; ".join([*(_log_value(k, v) for k, v in changes.items()),
                            *([f"a new {page.password_label}"] if typed else [])]))
        if changes:
            succeeded(session.flash, UPDATE, SAVED.format(count=len(changes)))
        if typed:
            succeeded(session.flash, UPDATE, PASSWORD_SAVED.format(label=page.password_label))
        return self._redirect(page.path)

    def _write_settings(self, page: Page, shown_digest: str, changes: dict[str, Any], secrets: dict | None,
                        by: str) -> bool | None:
        """Write, unless the page's settings changed since the check (False), in one worker
        thread right after reading them again. None: the database refused."""
        store = self.state.store
        try:
            current = fields.digest(store.settings(), page.keys,
                                    store.secret_info(page.password) if page.password else None)
            if current != shown_digest:
                return False
            store.set_settings(changes, by, secrets)
        except (StoreError, sqlite3.Error) as exc:
            log.error("%s: saving “%s” failed: %s", by, page.title, exc)
            return None
        return True

    async def acme_account(self, request: Request) -> Response:
        """“Open the Account and Check the CAA Records”, with the settings saved: the account is opened at Let's
        Encrypt if there is none yet, then every domain's CAA records are read as Let's Encrypt will read them."""
        session, refused = await self._guard(request, post=True)
        if refused is not None:
            return refused
        _form, refused = await self._form(request, session, max_files=0, max_fields=4, back="/settings/acme")
        if refused is not None:
            return refused
        inventory, by = Inventory(self.state.store), session.userid

        async def work() -> bool:  # session.flash as it is then: each page shown takes the list away
            cfg = self.state.current()
            clients = self.state.engine.clients(inventory)
            lookup = clients.lookup(cfg.acme.dns_servers)
            try:
                client = await open_account(inventory, clients, cfg, by)
                url = client.account
                await client.aclose()
                session.flash.append(("ok", ACCOUNT_OPEN.format(url=url)))
                names = sorted({n for c in inventory.certificates() if c.enabled and c.authority_id is None
                                for n in c.all_names})
                await check_public(lookup, seen_outside(names, inventory.dns_accounts()))
                problems = await caa_problems(lookup, names, url)
                session.flash.extend(("error", sentence(text)) for text in problems)
                if names and not problems:
                    session.flash.append(("ok", CAA_FINE))
            except (AcmeError, DnsError) as exc:
                session.flash.append(("error", sentence(exc)))
            return True

        await self._bounded(session, work(), busy=CHECK_SLOW)
        return self._redirect("/settings/acme")

    async def notify_test(self, request: Request) -> Response:
        """“Send a Test Message”, with the settings and the password saved."""
        session, refused = await self._guard(request, post=True)
        if refused is not None:
            return refused
        _form, refused = await self._form(request, session, max_files=0, max_fields=4, back="/settings/notify")
        if refused is not None:
            return refused
        cfg = self.state.current().notify
        if not (cfg.recipients and cfg.sender and cfg.smtp_host):
            session.flash.append(("error", MAIL_UNSET))
            return self._redirect("/settings/notify")

        async def work() -> bool:
            try:
                await asyncio.to_thread(self.state.engine.send, cfg, self.state.store.secret(notify.SMTP_PASSWORD) or "",
                                        notify.test_message(cfg))
                session.flash.append(("ok", MAIL_SENT.format(host=cfg.smtp_host, to=", ".join(cfg.recipients))))
            except notify.NotifyError as exc:
                session.flash.append(("error", sentence(exc)))
            return True

        await self._bounded(session, work(), busy=CHECK_SLOW)
        return self._redirect("/settings/notify")
