"""Certificates > DNS Account: the accounts that write the _acme-challenge records Let's Encrypt reads.

    GET  /ui/dns                 “Find and List DNS Accounts”
    GET  /ui/dns/new, POST       “Add New”: the provider, then its account
    GET  /ui/dns/<id>            one; POST .../save, .../test, .../delete

Each account names the domains it writes for: a certificate may hold names of several domains, each at its
own provider. The keys and tokens are write-only. “Test” asks the provider for the zone of each domain; the
records themselves are tested by a certificate's “Test Renewal”.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm.dns.providers import PROVIDERS, ProviderError, check_settings
from ciscoclm.dns.solver import closest
from ciscoclm.inventory import NAME_RULE, DnsAccount, InventoryError, is_domain, is_name
from ciscoclm.web import findlist
from ciscoclm.web.entry import (
    CHANGED_MEANWHILE,
    ENTRY_BODY,
    RUN_BUSY,
    Action,
    EntryPages,
    Row,
    Section,
    read,
    revision,
    set_when,
)
from ciscoclm.web.fields import Field
from ciscoclm.web.findlist import SEARCH_OPS, matches, text_key
from ciscoclm.web.status import ADD, DELETE, UPDATE, succeeded

if TYPE_CHECKING:
    from ciscoclm.web.sessions import Session

log = logging.getLogger(__name__)

PATH = "/dns"
TITLE = "DNS Account Configuration"
SMALL = 16 * 1024
NOT_FOUND = "This DNS account is not in the database (or no longer is)."
SEARCH = {"name": "Name", "provider": "Provider", "domains": "Domain"}
SORTS = {
    "name": lambda r: text_key(r["account"].name),
    "provider": lambda r: text_key(r["provider"]),
    "domains": lambda r: text_key(", ".join(r["account"].domains)),
}
NAME = Field("name", "Name", "text", "How Cisco CLM calls this account.", "Type a name.", required=True, size=32)
DOMAINS = Field("domains", "Domains", "words", "The domains this account writes for, one per line: each one with everything "
                                               "under it. Domains delegated by a CNAME of their _acme-challenge record: the "
                                               "domain the CNAME leads to.", "One domain per line, like example.net.",
                required=True, size=40, placeholder="example.net")


def provider_fields(code: str) -> list[Field]:
    """The provider's own fields, their names set apart from the page's."""
    return [Field(f"p.{f.key}", f.label, "password" if f.secret else "choice" if f.choices else "text", f.note,
                  f"Type the {f.label}." if f.required else "", f.choices, f.required and not f.secret, 50)
            for f in PROVIDERS[code].fields]


class DnsPages(EntryPages):
    """(a mixin of AdminViews)"""

    def dns_routes(self) -> list[Route]:
        return [
            Route(f"/ui{PATH}", self.dns_accounts),
            Route(f"/ui{PATH}/new", self.dns_new, methods=["GET", "POST"], max_body_size=ENTRY_BODY),
            Route(f"/ui{PATH}/{{id:int}}", self.dns_page),
            Route(f"/ui{PATH}/{{id:int}}/save", self.dns_save, methods=["POST"], max_body_size=ENTRY_BODY),
            Route(f"/ui{PATH}/{{id:int}}/test", self.dns_test, methods=["POST"], max_body_size=SMALL),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.dns_delete, methods=["POST"], max_body_size=SMALL),
        ]

    async def dns_accounts(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        accounts = self.inventory.dns_accounts()
        rows = [{"account": a, "provider": PROVIDERS[a.provider].title, "missing": self._dns_missing(a)} for a in accounts]
        found = findlist.listing(request.query_params, session.lists, "dns", path=PATH, fields=SEARCH, default_field="name",
                                 sorts=SORTS, default_sort="name")

        def values(row: Mapping[str, Any]) -> list[str]:
            return [row["provider"]] if found.field == "provider" else list(row["account"].domains) \
                if found.field == "domains" else [row["account"].name]

        return self._render("dns.html", session, title="Find and List DNS Accounts", listing=found, fields=SEARCH,
                            ops=SEARCH_OPS, rows=found.show(rows, lambda r: matches(values(r), found.op, found.query), SORTS),
                            orphans=self._names_without_account(accounts))

    def _dns_missing(self, account: DnsAccount) -> str:
        missing = [f.label for f in PROVIDERS[account.provider].fields if f.required and not (
            self.inventory.dns_secret_info(account.id, f.key) if f.secret else account.settings.get(f.key) or f.default)]
        return f"To set: {', '.join(missing)}" if missing else ""

    def _names_without_account(self, accounts: list[DnsAccount]) -> list[str]:
        """The names Let's Encrypt must validate that no account can write for (as far as this server knows: a
        CNAME of their _acme-challenge record may lead elsewhere)."""
        domains = {d: a.id for a in accounts for d in a.domains}
        names = {n.removeprefix("*.").lower() for c in self.inventory.certificates()
                 if c.enabled and c.authority_id is None for n in c.all_names}
        return sorted(n for n in names if closest(n, domains) is None)

    def _dns_view(self, session: Session, account: DnsAccount, status: int = 200, *, texts: Mapping[str, Any] | None = None,
                  errors: Mapping[str, str] | None = None, error: str = "") -> Response:
        new, kind = not account.id, PROVIDERS[account.provider]
        defaults = {f"p.{f.key}": account.settings.get(f.key) or f.default for f in kind.fields if not f.secret}
        shown = {"name": account.name, "domains": "\n".join(account.domains), **defaults, **(texts or {})}
        rows = [Row(f, "" if f.kind == "password" else shown.get(f.key, ""), (errors or {}).get(f.key, ""),
                    set_when(self.inventory.dns_secret_info(account.id, f.key[2:]), self._when)
                    if f.kind == "password" and not new else "") for f in (NAME, *provider_fields(account.provider), DOMAINS)]
        facts = [("Provider", kind.title, "")]
        if not new:
            missing = self._dns_missing(account)
            facts += [("State", missing or "Everything it needs is set", "warning" if missing else ""),
                      ("Modified", self._when(account.set_at) + (f" by {account.set_by}" if account.set_by else ""), "")]
        path = f"{PATH}/new" if new else f"{PATH}/{account.id}"
        return self._entry(session, 400 if errors else status, title=TITLE, path=path, back="dns", new=new,
                           sections=[Section("DNS Account Information", rows)], facts=facts, facts_legend="DNS Account",
                           errors=errors, error=error, digest="" if new else self._dns_digest(account),
                           hidden={"provider": account.provider} if new else {},
                           actions=[] if new else [Action("Test", path=f"{path}/test")])

    def _dns_digest(self, account: DnsAccount) -> str:
        secrets = [self.inventory.dns_secret_info(account.id, f.key) for f in PROVIDERS[account.provider].fields if f.secret]
        return revision(account, *secrets)

    async def dns_new(self, request: Request) -> Response:
        post = request.method == "POST"
        if post:
            session, form, refused = await self._entry_form(request, PATH)
        else:
            session, refused = await self._guard(request, post=False)
            form = request.query_params
        if refused is not None:
            return refused
        code = str(form.get("provider") or "")
        if code in PROVIDERS:
            account = DnsAccount("", code)
            return await self._dns_post(session, form, account) if post else self._dns_view(session, account)
        return self._choose(session, title="Add a New DNS Account", path=f"{PATH}/new", back="dns", legend="DNS Account",
                            label="Select the provider", name="provider",
                            groups=[("", [(code, p.title) for code, p in PROVIDERS.items()])],
                            note="Another provider: delegate each domain's _acme-challenge record to a domain held by one of "
                                 "these, with a CNAME record.")

    async def _dns_of(self, request: Request, *, post: bool):
        id = request.path_params["id"]
        form = None
        if post:
            session, form, refused = await self._entry_form(request, f"{PATH}/{id}")
        else:
            session, refused = await self._guard(request, post=False)
        if refused is not None:
            return None, None, None, refused
        account = self.inventory.dns_account(id)
        if account is None:
            return None, None, None, await self._missing(session, TITLE, "dns", NOT_FOUND)
        return session, form, account, None

    async def dns_page(self, request: Request) -> Response:
        session, _form, account, refused = await self._dns_of(request, post=False)
        return refused if refused is not None else self._dns_view(session, account)

    async def dns_save(self, request: Request) -> Response:
        session, form, account, refused = await self._dns_of(request, post=True)
        if refused is not None:
            return refused
        if form.get("digest") != self._dns_digest(account):
            return self._dns_view(session, account, 409, error=CHANGED_MEANWHILE.format(by=account.set_by or "another admin"))
        return await self._dns_post(session, form, account)

    async def _dns_post(self, session: Session, form, saved: DnsAccount) -> Response:
        kind = PROVIDERS[saved.provider]
        values, texts, errors = read((NAME, *provider_fields(saved.provider), DOMAINS), form)
        typed = {f.key: str(values.get(f"p.{f.key}") or "").strip() for f in kind.fields}
        for key, text in check_settings(saved.provider, typed).items():
            errors.setdefault(f"p.{key}", text)
        for f in kind.fields:
            if f.secret and f.required and not typed[f.key] and not (
                    saved.id and self.inventory.dns_secret_info(saved.id, f.key)):
                errors.setdefault(f"p.{f.key}", f"Type the {f.label}.")
        if "name" not in errors and not is_name(values["name"]):
            errors["name"] = NAME_RULE
        domains = tuple(dict.fromkeys(d.lower().rstrip(".").removeprefix("*.") for d in values["domains"] or ()))
        bad = [d for d in domains if not is_domain(d)]
        if bad:
            errors["domains"] = f"“{bad[0][:80]}” is not a domain."
        if errors:
            return self._dns_view(session, saved, texts=texts, errors=errors)
        secret = {f.key for f in kind.fields if f.secret}
        account = DnsAccount(values["name"], saved.provider, {k: v for k, v in typed.items() if k not in secret and v},
                             domains, saved.id)
        try:
            id = self.inventory.save_dns_account(account, session.userid, {k: v for k, v in typed.items() if k in secret})
        except InventoryError as exc:
            return self._dns_view(session, saved, 409, texts=texts, error=str(exc))
        log.info("%s %s the DNS account %s (%s)", session.userid, "changed" if saved.id else "added", account.name,
                 saved.provider)
        succeeded(session.flash, UPDATE if saved.id else ADD)
        return self._redirect(f"{PATH}/{id}")

    async def dns_test(self, request: Request) -> Response:
        """“Test”, as saved: does the account hold a zone for each domain? Nothing is written."""
        session, _form, account, refused = await self._dns_of(request, post=True)
        if refused is not None:
            return refused

        async def work() -> bool:
            provider = self.state.engine.clients(self.inventory).provider(account)
            try:
                for domain in account.domains:
                    try:
                        session.flash.append(("ok", f"{domain}: held by this account, in the zone {await provider.zone(domain)}."))
                    except ProviderError as exc:
                        session.flash.append(("error", f"{domain}: {exc}."))
            finally:
                await provider.aclose()
            return True

        await self._bounded(session, work(), busy="The provider is not answering yet: the test goes on. Its result will show "
                                                  "on the next page you open.")
        return self._redirect(f"{PATH}/{account.id}")

    async def dns_delete(self, request: Request) -> Response:
        session, form, account, refused = await self._dns_of(request, post=True)
        if refused is not None:
            return refused
        path = f"{PATH}/{account.id}"
        if form.get("confirm") != "1":
            return self._confirm(session, title=TITLE, path=f"{path}/delete", button="Delete", cancel=path,
                                 legend="DNS Account to Delete", hidden={"confirm": "1"},
                                 question="You are about to permanently delete this DNS account and its keys from Cisco CLM. "
                                          "The certificates of its domains can no longer be renewed by Let's Encrypt.",
                                 facts=[("Name", account.name, ""), ("Domains", ", ".join(account.domains), "")])
        if self.state.engine.busy:
            session.flash.append(("error", RUN_BUSY))
            return self._redirect(path)
        self.inventory.delete_dns_account(account.id)
        log.info("%s deleted the DNS account %s", session.userid, account.name)
        succeeded(session.flash, DELETE)
        return self._redirect(PATH)
