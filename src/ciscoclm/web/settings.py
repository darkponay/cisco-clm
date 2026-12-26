"""System > Renewal Schedule, Let's Encrypt Settings, Email Notifications: every setting of config.PAGE_SETTINGS.

    GET  /ui/settings/<page>
    POST /ui/settings/<page>/save      its buttons Save and Set to Default
    POST /ui/settings/acme/account     Check Account and CAA Records
    POST /ui/settings/notify/test      Send a Test Message

The database keeps only the values that are not the default. They apply to the next run. A page saved over settings that
somebody changed since it was shown is refused, with the current values.

The mail account's password is never shown, logged or put in a page: the page says when and by whom it was set. It is never sent
to another server, or for another account, than the ones it was typed for.
"""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ciscoapps_client import Session, forms, texts
from ciscoapps_client.forms import Fact, Field, Group, Row
from ciscoapps_client.pages import SAVE, SET_TO_DEFAULT, Button
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm import config as config_mod
from ciscoclm import notify
from ciscoclm.acme import AcmeError
from ciscoclm.config import Config, ConfigError
from ciscoclm.dns.lookup import DnsError, caa_problems, check_public
from ciscoclm.engine import open_account, seen_outside
from ciscoclm.inventory import Inventory
from ciscoclm.store import StoreError
from ciscoclm.web.common import Shared, password_row, sentence

log = logging.getLogger(__name__)

AGREEMENT = "https://letsencrypt.org/repository/"

# What the pages say, besides CUCM's own sentences (ciscoapps_client.texts).
PASSWORD_AGAIN = "For another mail server or another account, type the password again: a saved password is never sent elsewhere."
ACCOUNT_OPEN = "Let's Encrypt knows this account: {url}"
CAA_FINE = "The CAA records of the domains let this account issue their certificates."
CHECK_SLOW = "The check goes on: its result will show on the next page you open here."
MAIL_SENT = "{host} took the test message for {to}."
MAIL_UNSET = "Set and save the recipients, the sender and the mail server first."


def value_of(cfg: Config, key: str) -> Any:
    """The value of "section.name", as the database keeps it: a list, never a tuple."""
    section, name = key.split(".", 1)
    value = getattr(getattr(cfg, section), name)
    return list(value) if isinstance(value, tuple) else value


# These settings are never read from config.toml: their defaults are the program's.
_DEFAULT = config_mod.parse({}, Path("config.toml"))
DEFAULTS = {key: value_of(_DEFAULT, key) for key in config_mod.PAGE_SETTINGS}

PASSWORD = Field("password", "Mail Account Password", "password", size=30, longest=200,
                 help="It is kept in the database and never shown again: leave both fields empty to keep it. For another mail "
                      "server or another account, type it again.")


@dataclass(frozen=True)
class Page:
    name: str
    title: str
    topic: str
    groups: tuple[tuple[str, tuple[Field, ...], bool], ...]  # (its name, its fields, drawn as parameters?)
    notes: tuple[str, ...] = ()  # what must be known before Save
    test: Button | None = None

    @property
    def path(self) -> str:
        return f"/settings/{self.name}"

    @property
    def fields(self) -> tuple[Field, ...]:
        return tuple(f for _legend, fields, _parameters in self.groups for f in fields)

    @property
    def keys(self) -> tuple[str, ...]:
        """Its settings: every field but the password, which is a secret of the database."""
        return tuple(f.key for f in self.fields if f is not PASSWORD)


# Set to Default leaves the settings without a default here as they are: an address, an account, the agreement; and the DNS
# servers: a site whose own DNS answers for its domains cannot renew without the ones it set.
PAGES = {p.name: p for p in (
    Page("renewal", "Renewal Schedule", "renewal-schedule", (
        ("Daily Renewal Information", (
            Field("renewal.enabled", "Daily Renewal", "switch", default=DEFAULTS["renewal.enabled"],
                  help="Enabled: every day, Cisco CLM reads every certificate that has Renew Automatically, renews the ones that "
                       "are due and puts them in service. Disabled: only the runs that you start."),
            Field("renewal.time", "Time of Day", required=True, size=6, default=DEFAULTS["renewal.time"],
                  after="(HH:MM)", error="A time of day like 03:30.",
                  help="When the daily run starts, in the time zone set for every application of this server on Cisco Apps "
                       "Administration. Services restart when a certificate is renewed: choose a quiet hour. A run missed "
                       "because this server was off is not made up for later in the day."),
        ), True),
        ("Certificate Expiration Information", (
            Field("renewal.days_before", "Renew Before the End", "int", required=True, size=6, low=1,
                  high=config_mod.MAX_DAYS_BEFORE, default=DEFAULTS["renewal.days_before"], unit="days",
                  help="A certificate is due when it has fewer days left than this. Let's Encrypt's certificates last 90 days: "
                       "30 leaves a month to repair what prevents a renewal. A certificate may have a number of its own."),
        ), True),
    ), notes=("The daily run restarts the services of the certificates that it renews, which may cut calls or logins: choose a "
              "time when they may restart.",)),
    Page("acme", "Let's Encrypt Settings", "lets-encrypt-settings", (
        ("Let's Encrypt Service Information", (
            Field("acme.directory", "Let's Encrypt Service", "choice",
                  ((config_mod.PRODUCTION, "Production"), (config_mod.STAGING, "Test (nothing is installed)")),
                  default=DEFAULTS["acme.directory"],
                  help="With the test service, Cisco CLM goes through every step but installs nothing, because nobody trusts what "
                       "it signs. Choose Production again after the tests: until then, no certificate of Let's Encrypt is "
                       "renewed. A certificate's Test Renewal uses the service chosen here; with Production, it stops before the "
                       "signature."),
            Field("acme.preferred_chain", "Preferred Root", size=40, default=DEFAULTS["acme.preferred_chain"],
                  suggested="The one that Let's Encrypt proposes", error="Type a certificate's common name, or nothing.",
                  help="The common name of the root certificate to prefer, like ISRG Root X1, when Let's Encrypt offers several "
                       "chains."),
        ), True),
        ("Let's Encrypt Account Information", (
            Field("acme.terms_agreed", "Subscriber Agreement Accepted", "bool",
                  help="Read Let's Encrypt's agreement first: Read the Agreement opens it. Cisco CLM asks nothing of Let's "
                       "Encrypt before you accept it."),
            Field("acme.contact", "Contact Address", size=40,
                  error="Type an email address like certificates@example.net, or nothing.",
                  help="An email address for the account, or nothing. It is sent to Let's Encrypt."),
        ), False),
        ("DNS Validation Information", (
            Field("acme.dns_servers", "DNS Servers", "words", size=40, after="(one per line)", error="One IP address per line.",
                  help="The servers that tell Cisco CLM what the Internet sees of your domains (the CAA and _acme-challenge "
                       "records), one IP address per line. Empty: this server's own. Set public ones when your internal DNS "
                       "answers for the same domains: Cisco CLM stops a renewal, before it asks Let's Encrypt anything, when "
                       "their name servers all have internal addresses."),
            Field("acme.propagation_seconds", "DNS Propagation", "int", required=True, size=6, low=config_mod.MIN_PROPAGATION,
                  high=config_mod.MAX_PROPAGATION, default=DEFAULTS["acme.propagation_seconds"], unit="seconds",
                  help="How long a new record may take to reach every name server of its domain. Cisco CLM asks each of them, and "
                       "goes on as soon as they all have it."),
        ), True),
    ), notes=("Check Account and CAA Records uses the settings saved. It opens the account at Let's Encrypt if there is none "
              "yet.",),
       test=Button("Check Account and CAA Records", "test", post="/settings/acme/account")),
    Page("notify", "Email Notifications", "email-notifications", (
        ("Email Notification Information", (
            Field("notify.when", "Send an Email", "choice",
                  ((config_mod.NEVER, "Never"), (config_mod.FAILURE, "On warnings and failures"),
                   (config_mod.CHANGE, "On changes, warnings and failures"), (config_mod.ALWAYS, "After every run")),
                  default=DEFAULTS["notify.when"],
                  help="After a run, as it ended. A change is a certificate renewed or a trust store changed. After every run also "
                       "tells you that the schedule works."),
            Field("notify.recipients", "To", "words", size=40, after="(one per line)", error="One email address per line.",
                  help="The addresses of the recipients, one per line."),
            Field("notify.sender", "From", size=40, error="Type an email address like cisco-clm@example.net.",
                  help="The address that these messages come from."),
        ), True),
        ("Mail Server Information", (
            Field("notify.smtp_host", "Mail Server", size=40, error="Type the mail server's name, without port or path.",
                  help="Its full name (FQDN), as written in its certificate, which is always checked."),
            Field("notify.smtp_port", "Port", "int", required=True, size=6, low=1, high=65535,
                  default=DEFAULTS["notify.smtp_port"],
                  help="587 with STARTTLS, 465 with TLS, 25 without encryption."),
            Field("notify.security", "Encryption", "choice",
                  ((config_mod.STARTTLS, "STARTTLS"), (config_mod.TLS, "TLS"), (config_mod.PLAIN, "None")),
                  default=DEFAULTS["notify.security"], help="A password is never sent without encryption."),
        ), True),
        ("Mail Account Information", (
            Field("notify.username", "Mail Account", size=40, error="Type the account's name, or nothing.",
                  help="The account that Cisco CLM logs in with, or nothing if the mail server takes messages from this server "
                       "without a login."),
            PASSWORD,
        ), False),
    ), notes=("Send a Test Message uses the settings and the password saved.",),
       test=Button("Send a Test Message", "test", post="/settings/notify/test")),
)}
PASSWORD_GOES_TO = ("notify.smtp_host", "notify.username")

# The rules between several settings: (what config.py says, the field that it concerns, what the page says).
RULES = (
    ("notify.when needs", "notify.when", "To send emails, set the recipients, the sender and the mail server."),
    ("notify.username needs", "notify.security",
     "A password is never sent without encryption: choose STARTTLS or TLS, or leave the mail account empty."),
)


def broken_rule(exc: ConfigError) -> dict[str, str]:
    """{the field, or "" for the whole configuration: what the page says}"""
    for fragment, key, why in RULES:
        if fragment in str(exc):
            return {key: why}
    return {"": f"The configuration is refused ({exc})."}


@dataclass
class Saved:
    """The settings as they are saved now: what the next run applies."""

    cfg: Config
    stored: dict[str, Any]  # what the database holds
    password: tuple[str, str | None] | None  # when and by whom the mail account's was set; None: it is not
    problem: str = ""  # why the database's cannot be used: somebody changed it by hand
    wrong: Mapping[str, str] = field(default_factory=dict)  # {the page whose settings cannot be used: why}

    def notice(self, page: Page) -> str:
        """What the page says when the settings saved cannot be used."""
        if page.name in self.wrong:
            return f"The settings saved in the database cannot be used: the page shows those in service. {self.wrong[page.name]}"
        if self.wrong:
            titles = ", ".join(f"“{PAGES[name].title}”" for name in self.wrong)
            return f"The settings saved in the database for {titles} cannot be used: correct them there."
        return self.problem and f"The settings saved in the database cannot be used. {self.problem}"

    def digest(self, page: Page) -> str:
        return forms.digest({key: self.stored.get(key) for key in page.keys}, self.password if PASSWORD in page.fields else None)


def log_value(key: str, value: Any) -> str:
    return f"{key} back to its default" if value is None else f"{key} = {value!r}"


class SettingsPages(Shared):
    """(a part of AdminViews)"""

    def settings_routes(self) -> list[Route]:
        return [
            *(route for page in PAGES.values() for route in (
                Route(f"/ui{page.path}", self.settings),
                Route(f"/ui{page.path}/save", self.save_settings, methods=["POST"]))),
            Route("/ui/settings/acme/account", self.acme_account, methods=["POST"]),
            Route("/ui/settings/notify/test", self.notify_test, methods=["POST"]),
        ]

    @staticmethod
    def _page_of(request: Request) -> Page:
        return PAGES[request.url.path.split("/")[3]]

    async def settings(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        return self._settings_page(session, self._page_of(request), await asyncio.to_thread(self._saved))

    def _settings_page(self, session: Session, page: Page, saved: Saved, status: int = 200, *,
                       shown: Mapping[str, Any] | None = None, errors: Mapping[str, str] | None = None,
                       messages: Iterable[tuple[str, str]] = (), typed: bool = False) -> Response:
        """`shown`: what the fields hold instead of the saved values; `errors`: what is wrong with it; `typed`: a password was, and
        is lost."""
        shown, errors = shown or {}, errors or {}

        def row(f: Field) -> Row:
            if f is PASSWORD:
                return password_row(f, errors.get(f.key, ""), self._change(*saved.password) if saved.password else "", typed)
            return Row(f, shown.get(f.key, forms.as_text(f, value_of(saved.cfg, f.key))), errors.get(f.key, ""))

        groups = []
        for legend, fields, parameters in page.groups:
            rows: list[Row | Fact] = [row(f) for f in fields]
            if legend == "Let's Encrypt Account Information":
                rows[:0] = [Fact("Subscriber Agreement", "letsencrypt.org",
                                 button=Button("Read the Agreement", to=AGREEMENT, window="_blank"))]
                rows += self._account_facts(saved)
            groups.append(Group(legend, rows, parameters=parameters))
        if page.name in saved.wrong:
            groups += forms.unusable([f for f in page.fields if f.key in DEFAULTS], saved.stored,
                                     {key: value_of(saved.cfg, key) for key in page.keys})
        return self.page(
            "ciscoapps/form.html", session, status, title=page.title, topic=page.topic,
            related=[*((f"settings_{p.name}", p.title) for p in PAGES.values() if p is not page), ("certificates", "Certificates")],
            buttons=[SAVE, SET_TO_DEFAULT, *([page.test] if page.test else [])], notes=page.notes, groups=groups,
            messages=[("error", forms.refused(errors, page.fields))] if errors else messages,
            notices=[("warning", saved.notice(page))] if saved.problem else [], save=f"{page.path}/save", digest=saved.digest(page))

    def _account_facts(self, saved: Saved) -> list[Fact]:
        account = Inventory(self.state.store).acme_accounts().get(saved.cfg.acme.directory)
        if account is None:
            return [Fact("Account", "None yet")]
        if not account[0]:
            return [Fact("Account", "Its key is here; its address will be read from Let's Encrypt")]
        return [Fact("Account", account[0]),
                Fact("CAA Record", f'CAA 0 issue "letsencrypt.org; accounturi={account[0]}"', fixed=True)]

    async def save_settings(self, request: Request) -> Response:
        page = self._page_of(request)
        session, form, refused = await self._posted(request, back=page.path)
        if refused is not None:
            return refused
        saved = await asyncio.to_thread(self._saved)
        if form.get("digest") != saved.digest(page):
            return self._settings_changed(session, page, saved, form)
        typed = forms.read(page.fields, form, check=self._why_not)
        again = {"shown": typed.texts, "typed": bool(form.get(PASSWORD.name))}
        if form.get("action") == SET_TO_DEFAULT.action:  # nothing is saved
            again["shown"] = {**typed.texts, **{f.key: forms.as_text(f, f.default) for f in page.fields if f.has_default}}
            return self._settings_page(session, page, saved, messages=[("warning", texts.SUGGESTED)], **again)
        if typed.errors:
            return self._settings_page(session, page, saved, 400, errors=typed.errors, **again)
        password = typed.values.pop(PASSWORD.key, "")
        changes = forms.to_write(typed.values, saved.stored, DEFAULTS)
        if not changes and not password:
            session.flash.append(("info", texts.NO_CHANGE))
            return self._redirect(page.path)
        try:
            # The page's settings alone: another page's may be wrong, and each one must be able to repair its own.
            wanted = self._parse({**saved.stored, **changes}, page)
            if not saved.problem:
                self._parse({**saved.stored, **changes})
        except ConfigError as exc:
            return self._settings_page(session, page, saved, 400, errors=broken_rule(exc), **again)
        if PASSWORD in page.fields and wanted.notify.username and not password:
            why = texts.required(PASSWORD.label) if not saved.password else PASSWORD_AGAIN if any(
                value_of(wanted, key) != saved.stored.get(key, DEFAULTS[key]) for key in PASSWORD_GOES_TO) else ""
            if why:
                return self._settings_page(session, page, saved, 400, errors={PASSWORD.key: why}, **again)
        try:
            written = await asyncio.to_thread(self._write_settings, page, saved, changes, password, session.userid)
        except (StoreError, sqlite3.Error) as exc:
            log.error("%s: saving “%s” failed: %s", session.userid, page.title, exc)
            return self._settings_page(session, page, saved, 500, errors={"": "The database could not be written."}, **again)
        if not written:
            return self._settings_changed(session, page, await asyncio.to_thread(self._saved), form)
        log.info("%s saved “%s”: %s", session.userid, page.title, "; ".join(
            [*(log_value(key, value) for key, value in changes.items()), *([f"a new {PASSWORD.label}"] if password else [])]))
        session.flash.append(("info", texts.UPDATED))
        return self._redirect(page.path)

    def _settings_changed(self, session: Session, page: Page, saved: Saved, form: Any) -> Response:
        """Somebody else saved the page while it was open: the page again, with their values."""
        log.warning("%s saved “%s” over settings changed meanwhile: refused", session.userid, page.title)
        # Nobody is named: a value that is put back to its default leaves no trace of who did it.
        return self._settings_page(session, page, saved, 409, typed=bool(form.get(PASSWORD.name)),
                                   messages=[("error", texts.changed_meanwhile("This configuration"))])

    def _why_not(self, f: Field, value: Any) -> str | None:
        """What config.py refuses in one value; the rules between several settings come after."""
        if f is not PASSWORD:
            try:
                config_mod.parse({}, self.state.cfg.path, {f.key: value})
            except ConfigError as exc:
                if "" in broken_rule(exc):
                    return f.error
        return None

    def _parse(self, stored: Mapping[str, Any], page: Page | None = None) -> Config:
        """The configuration that these values give (those of `page` alone), checked as when the service starts. Raises
        ConfigError."""
        return config_mod.load(self.state.cfg.path, {k: v for k, v in stored.items()
                                                     if v is not None and (page is None or k in page.keys)})

    # ----- the database: in a thread, the other pages do not wait for it --------------------------

    def _saved(self) -> Saved:
        store = self.state.store
        stored, password = store.settings(), store.secret_info(notify.SMTP_PASSWORD)
        try:
            return Saved(self._parse(stored), stored, password)
        except ConfigError as exc:
            problem, wrong = next(iter(broken_rule(exc).values())), {}
        for page in PAGES.values():
            try:
                self._parse(stored, page)
            except ConfigError as exc:
                wrong[page.name] = next(iter(broken_rule(exc).values()))
        return Saved(self.state.current(), stored, password, problem, wrong)

    def _write_settings(self, page: Page, shown: Saved, changes: Mapping[str, Any], password: str, by: str) -> bool:
        """Nothing is written (False) when somebody saved the page since `shown` was read."""
        store = self.state.store
        now = Saved(shown.cfg, store.settings(), store.secret_info(notify.SMTP_PASSWORD))
        if now.digest(page) != shown.digest(page):
            return False
        store.set_settings(changes, by, {notify.SMTP_PASSWORD: password} if password else None)
        return True

    # ----- the two tests, with the settings saved -------------------------------------------------

    async def acme_account(self, request: Request) -> Response:
        """The account is opened at Let's Encrypt if there is none yet, then every domain's CAA records are read as Let's Encrypt
        will read them."""
        back = PAGES["acme"].path
        session, _form, refused = await self._posted(request, back=back)
        if refused is not None:
            return refused
        inventory, by = Inventory(self.state.store), session.userid

        async def work() -> None:  # it may outlive the page: what it says goes to the session as it is then
            cfg = self.state.current()
            clients = self.state.engine.clients(inventory)
            lookup = clients.lookup(cfg.acme.dns_servers)
            try:
                client = await open_account(inventory, clients, cfg, by)
                url = client.account
                await client.aclose()
                session.flash.append(("info", ACCOUNT_OPEN.format(url=url)))
                names = sorted({n for c in inventory.certificates() if c.enabled and c.authority_id is None
                                for n in c.all_names})
                await check_public(lookup, seen_outside(names, inventory.dns_accounts()))
                problems = await caa_problems(lookup, names, url)
                session.flash.extend(("error", sentence(text)) for text in problems)
                if names and not problems:
                    session.flash.append(("info", CAA_FINE))
            except (AcmeError, DnsError) as exc:
                session.flash.append(("error", sentence(exc)))

        await self.bounded(session, work(), CHECK_SLOW)
        return self._redirect(back)

    async def notify_test(self, request: Request) -> Response:
        back = PAGES["notify"].path
        session, _form, refused = await self._posted(request, back=back)
        if refused is not None:
            return refused
        try:
            cfg, password = self.state.mail()
        except notify.NotifyError as exc:
            session.flash.append(("error", sentence(exc)))
            return self._redirect(back)
        if not (cfg.recipients and cfg.sender and cfg.smtp_host):
            session.flash.append(("error", MAIL_UNSET))
            return self._redirect(back)

        async def work() -> None:
            try:
                await asyncio.to_thread(self.state.engine.send, cfg, password, notify.test_message(cfg))
                session.flash.append(("info", MAIL_SENT.format(host=cfg.smtp_host, to=", ".join(cfg.recipients))))
            except notify.NotifyError as exc:
                session.flash.append(("error", sentence(exc)))

        await self.bounded(session, work(), CHECK_SLOW)
        return self._redirect(back)
