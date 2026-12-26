"""Certificates > DNS Account: the accounts that write the _acme-challenge records that Let's Encrypt reads.

    GET  /ui/dns                    Find and List DNS Accounts
    POST /ui/dns/delete             its button Delete Selected: the question, then the deletion
    GET  /ui/dns/new                Add New: the choice of the provider; then, with ?provider=<code>, a new account
    POST /ui/dns/new                its button Save
    GET  /ui/dns/<id>               one account
    POST /ui/dns/<id>/save, .../test
    GET, POST /ui/dns/<id>/delete   the question, then the deletion

Each account names the domains that it writes for: a certificate may hold names of several domains, each at its own provider.
The keys and tokens are never shown again. Test asks the provider for the zone of each domain; the records themselves are
tested by a certificate's "Test Renewal".
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from typing import Any

from ciscoapps_client import Session, forms, lists, texts
from ciscoapps_client.forms import Cell, Fact, Field, Group, Row, Typed
from ciscoapps_client.lists import Column, ListRow
from ciscoapps_client.pages import SAVE, Button, add_new, delete, list_buttons
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm.dns.providers import PROVIDERS, ProviderError, check_settings
from ciscoclm.dns.solver import closest
from ciscoclm.inventory import NAME_RULE, DnsAccount, InventoryError, is_domain, is_name
from ciscoclm.web.common import DELETE, INCOMPLETE, RUN_BUSY, Shared, add_problems, password_row

log = logging.getLogger(__name__)

PATH = "/dns"
LIST_TITLE, TITLE, TOPIC = "Find and List DNS Accounts", "DNS Account Configuration", "dns-accounts"
BACK = [("dns", "Back To Find/List")]

# What the pages say, besides CUCM's own sentences (ciscoapps_client.texts).
LOST = [("warning", "Its keys are deleted too. The certificates of its domains can no longer be renewed by Let's Encrypt.")]
ALL_LOST = [("warning", "Their keys are deleted too. The certificates of their domains can no longer be renewed by Let's "
                        "Encrypt.")]
ORPHANS = ("No account writes for {names}: Let's Encrypt cannot validate them, unless a CNAME of their _acme-challenge record "
           "leads to one of the domains below.")
ANOTHER_PROVIDER = ("Another provider: delegate each domain's _acme-challenge record to a domain held by one of these, with a "
                    "CNAME record.")
TEST_BUSY = "The provider is not answering yet: the test goes on. Its result will show on the next page you open."

NAME = Field("name", "Name", required=True, size=32, longest=64,
             help="The name that Cisco CLM gives to this account on its pages.")
DOMAINS = Field("domains", "Domains", "words", required=True, size=40, after="(one per line)",
                error="One domain per line, like example.net.",
                help="The domains that this account writes for, one per line, each with everything under it. A name goes to the "
                     "account that has the closest domain. For a domain whose _acme-challenge record is a CNAME: the domain "
                     "that the CNAME leads to.")
INFORMATION = (NAME, DOMAINS)
PROVIDER = Field("provider", "Provider", "choice", tuple((code, p.title) for code, p in PROVIDERS.items()), required=True)
COLUMNS = (Column("name", "Name"), Column("provider", "Provider"), Column("domains", "Domains"),
           Column("state", "State", sort=False))


def provider_fields(code: str) -> tuple[Field, ...]:
    """The provider's own fields, their names set apart from the page's. The rights that a token needs are said on the page
    too: it is made at the provider's while the page is filled in."""
    return tuple(
        Field(f"p.{f.key}", f.label, "password" if f.secret else "choice" if f.choices else "text", f.choices, f.required,
              longest=512, confirm=False, help=f.note, note=f.note if f.key in ("token", "application_key") else "")
        for f in PROVIDERS[code].fields)


def key_of(account: DnsAccount) -> str:
    """The account that a question names, and no other: the id of a deleted one may be given to a new one."""
    return lists.key_of(account.id, account.name, account.provider, account.domains)


class DnsPages(Shared):
    """(a part of AdminViews)"""

    def dns_routes(self) -> list[Route]:
        return [
            Route(f"/ui{PATH}", self.dns_list),
            Route(f"/ui{PATH}/new", self.add_dns_account),
            Route(f"/ui{PATH}/new", self.save_new_dns_account, methods=["POST"]),
            Route(f"/ui{PATH}/delete", self.delete_dns_accounts, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}", self.dns_account),
            Route(f"/ui{PATH}/{{id:int}}/save", self.save_dns_account, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/test", self.test_dns_account, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.ask_delete_dns_account),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.delete_dns_account, methods=["POST"]),
        ]

    def _dns_needs(self, account: DnsAccount) -> str:
        """What the account lacks to be used, "" if nothing is known."""
        missing = [f.label for f in PROVIDERS[account.provider].fields if f.required and not (
            self.inventory.dns_secret_info(account.id, f.key) if f.secret else account.settings.get(f.key) or f.default)]
        return f"To set: {', '.join(missing)}" if missing else ""

    # ----- Find and List --------------------------------------------------------------------------

    async def dns_list(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        accounts = self.inventory.dns_accounts()
        listing = lists.listing(request.query_params, session.lists, "dns", path=PATH, columns=COLUMNS,
                                search=("name", "provider", "domains"))
        rows = []
        for a in listing.show(accounts, {"name": lambda a: a.name, "provider": lambda a: PROVIDERS[a.provider].title,
                                         "domains": lambda a: a.domains},
                              {"domains": lambda a: ", ".join(a.domains).casefold()}):
            needs = self._dns_needs(a)
            rows.append(ListRow([Cell(a.name, to=f"{PATH}/{a.id}"), PROVIDERS[a.provider].title, ", ".join(a.domains),
                                 Cell(needs or "Set", icon="warning" if needs else "")], key=key_of(a)))
        orphans = self._names_without_account(accounts)
        return self.page("ciscoapps/findlist.html", session, title=LIST_TITLE, topic=TOPIC, listing=listing, name="DNS Accounts",
                         object="DNS Account", empty="No DNS account yet. Certificates of an internal authority need none.",
                         rows=rows, selected=f"{PATH}/delete", messages=listing.result,
                         buttons=list_buttons(listing, add=f"{PATH}/new", select=True),
                         notices=[("warning", ORPHANS.format(names=", ".join(orphans)))] if orphans else [])

    def _names_without_account(self, accounts: Iterable[DnsAccount]) -> list[str]:
        """The names that Let's Encrypt must validate and that no account can write for (as far as this server knows: a CNAME of
        their _acme-challenge record may lead elsewhere)."""
        domains = {d: a.id for a in accounts for d in a.domains}
        names = {n.removeprefix("*.").lower() for c in self.inventory.certificates()
                 if c.enabled and c.authority_id is None for n in c.all_names}
        return sorted(n for n in names if closest(n, domains) is None)

    async def delete_dns_accounts(self, request: Request) -> Response:
        return await self._delete_selected(
            request, path=PATH, title=LIST_TITLE, topic=TOPIC, names="DNS Accounts", related=BACK,
            records=lambda: {key_of(a): a for a in self.inventory.dns_accounts()}, columns=("Name", "Provider", "Domains"),
            row=lambda a: (a.name, PROVIDERS[a.provider].title, ", ".join(a.domains)), lost=ALL_LOST,
            delete=self._delete_dns_account)

    # ----- one account ----------------------------------------------------------------------------

    def _dns_page(self, session: Session, account: DnsAccount, status: int = 200, *, typed: Typed | None = None,
                  errors: Mapping[str, str] | None = None, messages: Iterable[tuple[str, str]] = (),
                  lost: Iterable[str] = ()) -> Response:
        """The page of an account, or of a new one (its id is 0). `typed`: a form that is shown again; `errors`: why it is
        refused; `lost`: the keys that were typed in it."""
        provider, own = PROVIDERS[account.provider], provider_fields(account.provider)
        shown, errors, lost = typed.texts if typed is not None else {}, errors or {}, set(lost)
        if errors and not messages:
            messages = [("error", forms.refused(errors, (*INFORMATION, *own), new=not account.id))]

        def row(f: Field) -> Row:
            return Row(f, shown.get(f.key, forms.as_text(f, getattr(account, f.key))), errors.get(f.key, ""))

        rows = []
        for f, setting in zip(own, provider.fields, strict=True):
            if setting.secret:
                info = self.inventory.dns_secret_info(account.id, setting.key) if account.id else None
                rows.append(password_row(f, errors.get(f.key, ""), self._change(*info) if info else "", f.key in lost))
            else:
                saved = account.settings.get(setting.key) or setting.default
                rows.append(Row(f, shown.get(f.key, saved), errors.get(f.key, "")))
        groups = [Group("DNS Account Information", [Fact("Provider", provider.title), *map(row, INFORMATION)]),
                  Group(f"{provider.title} Information", rows)]
        common = {"title": TITLE, "topic": TOPIC, "related": BACK, "messages": messages}
        if not account.id:
            return self.page("ciscoapps/form.html", session, status, new=True, buttons=[SAVE], save=f"{PATH}/new",
                             hidden={"provider": account.provider}, groups=groups, **common)
        path, needs = f"{PATH}/{account.id}", self._dns_needs(account)
        now = Group("DNS Account Status", [
            Fact("State", needs or "Everything it needs is set", "warning" if needs else ""),
            Fact("Modified", self._change(account.set_at, account.set_by))])
        return self.page("ciscoapps/form.html", session, status, save=f"{path}/save", groups=[now, *groups],
                         buttons=[SAVE, delete(f"{path}/delete"), Button("Test", "test", post=f"{path}/test"),
                                  add_new(f"{PATH}/new")],
                         digest=self._dns_digest(account), **common)

    def _dns_digest(self, account: DnsAccount) -> str:
        return forms.digest(account, *(self.inventory.dns_secret_info(account.id, f.key)
                                       for f in PROVIDERS[account.provider].fields if f.secret))

    def _no_dns_account(self, session: Session, id: object) -> Response:
        return self.missing(session, title=TITLE, key=id, topic=TOPIC, related=BACK)

    async def dns_account(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        id = request.path_params["id"]
        account = self.inventory.dns_account(id)
        return self._dns_page(session, account) if account else self._no_dns_account(session, id)

    async def add_dns_account(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        typed = forms.read([PROVIDER], request.query_params)
        if typed.values:
            return self._dns_page(session, DnsAccount("", typed.values["provider"]))
        return self._first_page(session, typed, PROVIDER, title="Add a New DNS Account", path=f"{PATH}/new", topic=TOPIC,
                                related=BACK, legend="Select the provider of the new DNS account", text=[ANOTHER_PROVIDER])

    async def save_new_dns_account(self, request: Request) -> Response:
        session, form, refused = await self._posted(request, back=PATH)
        if refused is not None:
            return refused
        typed = forms.read([PROVIDER], form)  # a hidden field of the page
        if not typed.values:
            return self._redirect(f"{PATH}/new")
        return self._save_dns_account(request, session, form, DnsAccount("", typed.values["provider"]))

    async def save_dns_account(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._posted(request, back=f"{PATH}/{id}")
        if refused is not None:
            return refused
        account = self.inventory.dns_account(id)
        return self._save_dns_account(request, session, form, account) if account else self._no_dns_account(session, id)

    def _save_dns_account(self, request: Request, session: Session, form: Any, saved: DnsAccount) -> Response:
        """The button Save. `saved`: the account as it is."""
        if saved.id and form.get("digest") != self._dns_digest(saved):
            return self._dns_page(session, saved, 409, messages=[
                ("error", texts.changed_meanwhile("This DNS account", saved.set_by or ""))])
        own = provider_fields(saved.provider)
        secret = {f.key for f in own if f.kind == "password"}
        there = {key for key in secret if saved.id and self.inventory.dns_secret_info(saved.id, key[2:])}
        typed = forms.read((*INFORMATION, *own), form, kept=there)
        if typed.absent:
            return self.refusal(request, 400, INCOMPLETE)
        values = {f.key: str(typed.values.get(f.key) or "").strip() for f in own}
        problems = {f"p.{key}": why for key, why in check_settings(
            saved.provider, {key[2:]: value for key, value in values.items()}).items()}
        if not is_name(typed.values.get("name", "")):
            problems["name"] = NAME_RULE
        domains = tuple(dict.fromkeys(d.lower().rstrip(".").removeprefix("*.") for d in typed.values.get("domains", ())))
        wrong = next((d for d in domains if not is_domain(d)), "")
        if wrong:
            problems["domains"] = f"“{wrong[:80]}” is not a domain."
        add_problems(typed, (*INFORMATION, *own), problems)
        again = {"typed": typed, "lost": [f.key for f in own if f.key in secret and form.get(f.name)]}
        if typed.errors:
            return self._dns_page(session, saved, 400, errors=typed.errors, **again)
        account = DnsAccount(typed.values["name"], saved.provider,
                             {key[2:]: value for key, value in values.items() if key not in secret and value}, domains, saved.id)
        secrets = {key[2:]: value for key, value in values.items() if key in secret}
        if saved.id and not any(secrets.values()) and (account.name, account.settings, account.domains) == (
                saved.name, saved.settings, saved.domains):
            session.flash.append(("info", texts.NO_CHANGE))
            return self._redirect(f"{PATH}/{saved.id}")
        try:
            id = self.inventory.save_dns_account(account, session.userid, secrets)
        except InventoryError as exc:
            return self._dns_page(session, saved, 409, errors={"": str(exc)}, **again)
        log.info("%s %s the DNS account %s (%s)", session.userid, "changed" if saved.id else "added", account.name,
                 saved.provider)
        session.flash.append(("info", texts.UPDATED if saved.id else texts.ADDED))
        return self._redirect(f"{PATH}/{id}")

    async def test_dns_account(self, request: Request) -> Response:
        """Test, as saved: does the account hold a zone for each domain? Nothing is written."""
        id = request.path_params["id"]
        session, _form, refused = await self._posted(request, back=f"{PATH}/{id}")
        if refused is not None:
            return refused
        account = self.inventory.dns_account(id)
        if account is None:
            return self._no_dns_account(session, id)

        async def work() -> bool:
            provider = self.state.engine.clients(self.inventory).provider(account)
            try:
                for domain in account.domains:
                    try:
                        line = ("info", f"{domain}: held by this account, in the zone {await provider.zone(domain)}.")
                    except ProviderError as exc:
                        line = ("error", f"{domain}: {exc}.")
                    session.flash.append(line)
            finally:
                await provider.aclose()
            return True

        await self.bounded(session, work(), busy=TEST_BUSY)
        return self._redirect(f"{PATH}/{id}")

    async def ask_delete_dns_account(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        id = request.path_params["id"]
        account = self.inventory.dns_account(id)
        if account is None:
            return self._no_dns_account(session, id)
        path = f"{PATH}/{id}"
        return self.question(session, title=TITLE, question=texts.delete_one("DNS Account"), button=DELETE,
                             path=f"{path}/delete", back=path, topic=TOPIC, related=BACK, messages=LOST,
                             hidden={"key": key_of(account)}, legend="DNS Account to Delete",
                             facts=[Fact("Name", account.name), Fact("Provider", PROVIDERS[account.provider].title),
                                    Fact("Domains", ", ".join(account.domains))])

    async def delete_dns_account(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._posted(request, back=PATH)
        if refused is not None:
            return refused
        account = self.inventory.dns_account(id)
        if account is None or form.get("key") != key_of(account):
            return self._no_dns_account(session, id)
        if self.state.engine.busy:
            session.flash.append(("error", RUN_BUSY))
            return self._redirect(f"{PATH}/{id}")
        self._delete_dns_account(session, account)
        session.flash.append(("info", texts.DELETED))
        return self._redirect(PATH)

    def _delete_dns_account(self, session: Session, account: DnsAccount) -> None:
        self.inventory.delete_dns_account(account.id)
        log.info("%s deleted the DNS account %s", session.userid, account.name)
