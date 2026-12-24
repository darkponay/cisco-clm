"""Servers > Server: the servers whose certificates Cisco CLM manages.

    GET  /ui/servers                  “Find and List Servers”
    GET  /ui/servers/new, POST        “Add New”: the product, then the server
    GET  /ui/servers/<id>             the server; POST .../save, .../test, .../delete

Cisco CLM sends a server's password only to that server: over HTTPS, one whose certificate is the one set
here, one Cisco CLM installed, or one a public authority signed; over SSH, one with the host key set here.
“Use the Certificate Presented” and “Use the Host Key Presented” read them WITHOUT trusting them: the admin
compares the fingerprint first. A saved password never follows a change of address or account.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm.devices import ssh
from ciscoclm.devices.errors import DeviceError
from ciscoclm.inventory import APP_PASSWORD, KINDS, PASSWORD, VOS, InventoryError, Server, check_server
from ciscoclm.plural import plural
from ciscoclm.web import certs, findlist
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
    sentence,
    set_when,
    shown,
)
from ciscoclm.web.fields import Field
from ciscoclm.web.findlist import SEARCH_OPS, matches, text_key
from ciscoclm.web.status import ADD, DELETE, UPDATE, succeeded

if TYPE_CHECKING:
    from ciscoclm.web.sessions import Session

log = logging.getLogger(__name__)

PATH = "/servers"
TITLE = "Server Configuration"
HTTPS_PORT = 443
SMALL = 16 * 1024

SERVER_FIELDS = {"name": "Name", "host": "Address", "kind": "Product", "description": "Description"}
SORTS = {
    "name": lambda r: text_key(r["server"].name),
    "kind": lambda r: text_key(r["server"].kind_name),
    "host": lambda r: text_key(r["server"].host),
    "description": lambda r: text_key(r["server"].description),
    "certificates": lambda r: r["certificates"],
    "state": lambda r: text_key(r["missing"]),
}

NAME = Field("name", "Name", "text", "How Cisco CLM calls this server on its pages and in its emails.",
             "Type a name.", required=True, size=32)
HOST = Field("host", "Address", "text", "Its full name (FQDN), as written in its certificate, or its IP address.",
             "Type the server's full name (FQDN) or its IP address.", required=True, size=40,
             placeholder="cucm-pub.example.net")
DESCRIPTION = Field("description", "Description", "text", "", "", size=50)
ACCOUNTS = {
    "vos": ("Platform Administrator", "The account of Cisco Unified OS Administration and of the command line (not the "
                                      "application administrator)."),
    "expressway": ("Administrator Account", "An administrator of this Expressway with the access level Read-write, and both "
                                            "Web access and API access."),
    "cms": ("MMP Account", "An administrator of the Mainboard Management Processor (MMP), the account of SSH and SFTP."),
}
APP_USER = Field("app_username", "Application Administrator", "text",
                 "Only for the certificates whose services Cisco Unified OS's command line cannot restart (CallManager, "
                 "TVS, CAPF...): an account with the role Standard CCM Super Users. Empty otherwise.", "", size=30)
APP_PASS = Field(APP_PASSWORD, "Application Password", "password", "", "", size=30)
SSH_PORT = Field("ssh_port", "SSH Port", "int", "", "A port number from 1 to 65535.", required=True, size=6)
HOST_KEY = Field("ssh_host_key", "SSH Host Key", "text",
                 "The SHA-256 fingerprint of the server's host key. Without it, Cisco CLM opens no SSH session: it could not "
                 "tell the server from another machine.", "", size=60, placeholder="SHA256:...")
TLS_PEM = Field("tls_pem", "Server Certificate", "pem",
                "The certificate the server presents now, or its authority's, in PEM format. Empty: it must be signed by a "
                "public authority. Cisco CLM recognizes by itself the certificates it installs later.", "")

NOT_FOUND = "This server is not in the database (or no longer is)."
AGAIN = "For another address or another account, type the password again: Cisco CLM never sends a saved one elsewhere."
CERT_NOTE = ("Compare the SHA-256 fingerprint of the first line below with the server's own (Cisco Unified OS Administration > "
             "Security > Certificate Management, “tomcat”; Expressway: Maintenance > Security > Server certificate) before "
             "saving. It is now in “Server Certificate” (not saved yet).")
KEY_NOTE = ("{host} presents the {kind} host key {key}: compare it with the server's own, from its console or from a "
            "computer that knows it already, before saving. It is now in “SSH Host Key” (not saved yet).")
TEST_WAIT_SECONDS = 2.0  # a quicker test shows its result at once; a longer one, its progress
TEST_LIVE_SECONDS = 3


@dataclass
class ConnectionTest:
    """A “Test Connection” in progress: one at a time per server, as a CUCM server opens only a few command lines."""

    by: str
    steps: list[str]
    done: dict[str, str] = field(default_factory=dict)  # step: what it said
    started: float = field(default_factory=time.monotonic)

    def states(self) -> list[tuple[str, str]]:
        current = next((s for s in self.steps if s not in self.done), "")
        return [(s, self.done.get(s) or ("In progress..." if s == current else "Waiting")) for s in self.steps]


def account_kind(server_kind: str) -> str:
    return "vos" if server_kind in VOS else "cms" if server_kind == "cms" else "expressway"


def fields_of(kind: str) -> dict[str, list[Field]]:
    """{section: its fields} for a server of this product."""
    group = account_kind(kind)
    label, note = ACCOUNTS[group]
    user = Field("username", label, "text", note, "Type the account's name.", required=True, size=30)
    password = Field(PASSWORD, "Password", "password", "", "Type the account's password.", size=30)
    out = {"Server Information": [NAME, HOST, DESCRIPTION],
           "Account": [user, password, *([APP_USER, APP_PASS] if group == "vos" else [])]}
    out["Server Identity"] = [*([TLS_PEM] if group != "cms" else []), *([SSH_PORT, HOST_KEY] if group != "expressway" else [])]
    return out


class ServerPages(EntryPages):
    """(a mixin of AdminViews)"""

    def server_routes(self) -> list[Route]:
        return [
            Route(f"/ui{PATH}", self.servers),
            Route(f"/ui{PATH}/new", self.server_new, methods=["GET", "POST"], max_body_size=ENTRY_BODY),
            Route(f"/ui{PATH}/{{id:int}}", self.server_page),
            Route(f"/ui{PATH}/{{id:int}}/save", self.server_save, methods=["POST"], max_body_size=ENTRY_BODY),
            Route(f"/ui{PATH}/{{id:int}}/test", self.server_test, methods=["POST"], max_body_size=SMALL),
            Route(f"/ui{PATH}/{{id:int}}/test", self.server_test_page),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.server_delete, methods=["POST"], max_body_size=SMALL),
        ]

    def _server_needs(self, server: Server) -> str:
        """What keeps Cisco CLM from connecting to it, "" if nothing is known."""
        missing = [] if self.inventory.server_secret_info(server.id, PASSWORD) else ["password"]
        if server.uses_ssh and not server.ssh_host_key:
            missing.append("SSH host key")
        return f"To set: {', '.join(missing)}" if missing else ""

    async def servers(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        count: dict[int, int] = {}
        for c in self.inventory.certificates():
            count[c.server_id] = count.get(c.server_id, 0) + 1
        rows = [{"server": s, "certificates": count.get(s.id, 0), "missing": self._server_needs(s)}
                for s in self.inventory.servers()]
        found = findlist.listing(request.query_params, session.lists, "servers", path=PATH, fields=SERVER_FIELDS,
                                 default_field="name", sorts=SORTS, default_sort="name")

        def values(row: Mapping[str, Any]) -> list[str]:
            server = row["server"]
            return [server.kind_name if found.field == "kind" else getattr(server, found.field)]

        return self._render("servers.html", session, title="Find and List Servers", listing=found, fields=SERVER_FIELDS,
                            ops=SEARCH_OPS, rows=found.show(rows, lambda r: matches(values(r), found.op, found.query), SORTS))

    # ----- one server ------------------------------------------------------------------------

    def _server_view(self, session: Session, server: Server, status: int = 200, *, texts: Mapping[str, Any] | None = None,
                     errors: Mapping[str, str] | None = None, error: str = "", **more: Any) -> Response:
        new = not server.id
        sections = []
        for legend, wanted in fields_of(server.kind).items():
            rows = []
            for f in wanted:
                info = ""
                if f.kind == "password" and not new:
                    info = set_when(self.inventory.server_secret_info(server.id, f.key), self._when)
                text = texts[f.key] if texts is not None and f.key in texts else shown(f, getattr(server, f.key, ""))
                rows.append(Row(f, text, (errors or {}).get(f.key, ""), info))
            sections.append(Section(legend, rows))
        uses = [c for c in self.inventory.certificates() if c.server_id == server.id] if not new else []
        facts = [("Product", server.kind_name, "")]
        if not new:
            missing = self._server_needs(server)
            facts += [("State", missing or "Everything it needs is set", "warning" if missing else ""),
                      ("Modified", self._when(server.set_at) + (f" by {server.set_by}" if server.set_by else ""), "")]
        actions = [Action("Use the Certificate Presented", value="certificate")] if server.uses_tls else []
        actions += [Action("Use the Host Key Presented", value="key")] if server.uses_ssh else []
        if not new:
            actions.append(Action("Test Connection", path=f"{PATH}/{server.id}/test"))
        return self._entry(
            session, status, title=TITLE, path=f"{PATH}/new" if new else f"{PATH}/{server.id}", back="servers", new=new,
            sections=sections, facts=facts, facts_legend="Server", errors=errors, error=error, actions=actions,
            hidden={"kind": server.kind} if new else {}, digest="" if new else self._server_digest(server),
            links=[(f"/certificates/{c.id}", c.name, f"{c.service}") for c in uses], links_legend="Certificates", **more)

    def _server_digest(self, server: Server) -> str:
        return revision(server, *(self.inventory.server_secret_info(server.id, k) for k in (PASSWORD, APP_PASSWORD)))

    async def server_new(self, request: Request) -> Response:
        """“Add New”: the product first, then its server."""
        if request.method == "POST":
            session, form, refused = await self._entry_form(request, PATH)
            if refused is not None:
                return refused
            kind = str(form.get("kind") or "")
            if kind not in KINDS:
                return self._redirect(f"{PATH}/new")
            return await self._server_post(session, form, Server("", kind, "", ""))
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        kind = request.query_params.get("kind")
        if kind in KINDS:
            return self._server_view(session, Server("", kind, "", ""))
        return self._choose(session, title="Add a New Server", path=f"{PATH}/new", back="servers", legend="Server",
                            label="Select the product", name="kind", groups=[("", list(KINDS.items()))],
                            note="Each server is added by its own address: the publisher and each subscriber, each Expressway "
                                 "peer.")

    async def server_page(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        server = self.inventory.server(request.path_params["id"])
        if server is None:
            return await self._missing(session, TITLE, "servers", NOT_FOUND)
        return self._server_view(session, server)

    async def server_save(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._entry_form(request, f"{PATH}/{id}")
        if refused is not None:
            return refused
        server = self.inventory.server(id)
        if server is None:
            return await self._missing(session, TITLE, "servers", NOT_FOUND)
        return await self._server_post(session, form, server)

    async def _server_post(self, session: Session, form, saved: Server) -> Response:
        """“Save”, “Use the Certificate Presented” and “Use the Host Key Presented”."""
        action = str(form.get("action") or "save")
        if saved.id and action == "save" and form.get("digest") != self._server_digest(saved):
            return self._server_view(session, saved, 409, error=CHANGED_MEANWHILE.format(by=saved.set_by or "another admin"))
        wanted = [f for group in fields_of(saved.kind).values() for f in group]
        values, texts, errors = read(wanted, form)
        secrets = {k: values.pop(k) for k in (PASSWORD, APP_PASSWORD) if k in values}
        plain = {k: v for k, v in values.items() if v is not None}
        server = Server(**{**vars(saved), **plain, "tls_pem": plain.get("tls_pem", saved.tls_pem)})
        problems = check_server(server)
        for key, text in problems.items():
            errors.setdefault(key, text)

        if action in ("certificate", "key"):
            if "host" in errors or (action == "key" and "ssh_port" in errors):
                return self._server_view(session, saved, 400, texts=texts, errors={
                    k: v for k, v in errors.items() if k in ("host", "ssh_port")})
            return await self._server_identity(session, saved, server, texts, action)

        for key, account in ((PASSWORD, "username"), (APP_PASSWORD, "app_username")):
            if key not in secrets or secrets[key]:
                continue
            there = bool(saved.id and self.inventory.server_secret_info(saved.id, key))
            user = getattr(server, account)
            moved = (server.host.casefold(), user) != (saved.host.casefold(), getattr(saved, account))
            if user and there and moved:
                errors.setdefault(key, AGAIN)
            elif user and not there and key == PASSWORD:
                errors.setdefault(key, "Type the account's password.")
            elif user and not there:
                errors.setdefault(key, "Type the password of the application administrator, or remove the account.")
        if errors:
            return self._server_view(session, saved, 400, texts=texts, errors=errors)
        try:
            id = self.inventory.save_server(server, session.userid, secrets)
        except InventoryError as exc:
            return self._server_view(session, saved, 409, texts=texts, error=str(exc))
        log.info("%s %s the server %s (%s)%s", session.userid, "changed" if saved.id else "added", server.name, server.host,
                 ", with a new password" if any(secrets.values()) else "")
        succeeded(session.flash, UPDATE if saved.id else ADD)
        missing = self._server_needs(self.inventory.server(id))
        if missing:
            session.flash.append(("warning", f"{missing}. Cisco CLM cannot connect to this server before."))
        return self._redirect(f"{PATH}/{id}")

    async def _server_identity(self, session: Session, saved: Server, server: Server, texts: dict[str, Any],
                               action: str) -> Response:
        """What the server presents, put in its field for the admin to compare: nothing is saved."""
        async def fetch():
            try:
                if action == "key":
                    return await asyncio.to_thread(ssh.presented_host_key, server.host, server.ssh_port, 15.0)
                return await certs.presented_chain(server.host, HTTPS_PORT)
            except (certs.CertError, DeviceError) as exc:
                return exc

        found = await self._bounded(session, fetch(), busy=None)
        if found is None or isinstance(found, Exception):
            text = sentence(found) if found is not None else f"{server.host} is not answering yet. Try again in a moment."
            return self._server_view(session, saved, 502, texts=texts, error=text)
        if action == "key":
            kind, key = found
            session.flash.append(("warning", KEY_NOTE.format(host=server.host, kind=kind, key=key)))
            return self._server_view(session, saved, texts={**texts, "ssh_host_key": key})
        session.flash.append(("warning", CERT_NOTE))
        return self._server_view(session, saved, texts={**texts, "tls_pem": certs.chain_pem(found).strip()}, chain=found,
                                 cert_host=server.host)

    async def server_test(self, request: Request) -> Response:
        """“Test Connection”, as saved: what a renewal needs, read only."""
        id = request.path_params["id"]
        session, _form, refused = await self._entry_form(request, f"{PATH}/{id}")
        if refused is not None:
            return refused
        server = self.inventory.server(id)
        if server is None:
            return await self._missing(session, TITLE, "servers", NOT_FOUND)

        if id in self._server_tests:  # a second click, or another admin
            return self._redirect(f"{PATH}/{id}/test")
        checks = self._server_checks(server)
        test = self._server_tests[id] = ConnectionTest(session.userid, [what for what, _step in checks])

        async def work() -> bool:
            results = []
            try:
                for what, step in checks:
                    try:
                        said, kind = f"{await step()}.", "ok"
                    except DeviceError as exc:
                        log.warning("test of %s by %s: %s", server.name, session.userid, exc)
                        said, kind = f"{exc}.", "error"
                    test.done[what] = said
                    results.append((kind, f"{server.name}, {what}: {said}"))
                    if kind == "error":
                        break  # a refused password must not be sent a second time by the next check
            except Exception:
                log.exception("test of %s by %s", server.name, session.userid)
                results.append(("error", f"{server.name}: the test met an unexpected error: see Cisco CLM's log "
                                         "(journalctl -u cisco-clm)."))
            finally:
                del self._server_tests[id]
                session.flash.extend(results)
            return True

        if await self._bounded(session, work(), busy=None, wait=TEST_WAIT_SECONDS):
            return self._redirect(f"{PATH}/{id}")
        return self._redirect(f"{PATH}/{id}/test")

    async def server_test_page(self, request: Request) -> Response:
        """A test in progress; the server's page, with the results, once it is over."""
        id, live = request.path_params["id"], request.query_params.get("live") == "1"
        session, refused = await self._guard(request, post=False, refresh=not live)
        if refused is not None:
            return refused
        server, test = self.inventory.server(id), self._server_tests.get(id)
        if server is None:
            return await self._missing(session, TITLE, "servers", NOT_FOUND)
        if test is None:
            return self._redirect(f"{PATH}/{id}")
        return self._render("servertest.html", session, title=TITLE, server=server, by=test.by, steps=test.states(),
                            seconds=int(time.monotonic() - test.started), live_seconds=TEST_LIVE_SECONDS)

    def _server_checks(self, server: Server):
        clients = self.state.engine.clients(self.inventory)

        async def certificate_api() -> str:
            async with clients.vos(server) as client:
                cert = await client.identity("tomcat")
            return f"connected, tomcat certificate valid until {self._when(cert.not_after)}" if cert else "connected"

        async def command_line() -> str:
            def states():
                with clients.shell(server) as shell:
                    return shell.service_states()

            n = len(await asyncio.to_thread(states))
            return plural("connected, {n} service listed", "connected, {n} services listed", n).format(n=n)

        async def expressway() -> str:
            async with clients.expressway(server) as client:
                cert = await client.server_certificate()
            return f"connected, server certificate valid until {self._when(cert.not_after)}" if cert else "connected"

        async def mmp() -> str:
            n = len(await asyncio.to_thread(clients.cms(server).files))
            return plural("connected, {n} certificate file", "connected, {n} certificate files", n).format(n=n)

        if server.vos:
            return [("Certificate management (HTTPS)", certificate_api), ("Command line (SSH)", command_line)]
        return [("MMP (SSH)", mmp)] if server.cms else [("Provisioning API (HTTPS)", expressway)]

    async def server_delete(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._entry_form(request, f"{PATH}/{id}")
        if refused is not None:
            return refused
        server = self.inventory.server(id)
        if server is None:
            return await self._missing(session, TITLE, "servers", NOT_FOUND)
        if form.get("confirm") != "1":
            return self._confirm(session, title=TITLE, path=f"{PATH}/{id}/delete", button="Delete", cancel=f"{PATH}/{id}",
                                 legend="Server to Delete", hidden={"confirm": "1"},
                                 question="You are about to permanently delete this server and its passwords from Cisco CLM. "
                                          "Nothing changes on the server itself.",
                                 facts=[("Name", server.name, ""), ("Product", server.kind_name, ""),
                                        ("Address", server.host, "")])
        if self.state.engine.busy:
            session.flash.append(("error", RUN_BUSY))
            return self._redirect(f"{PATH}/{id}")
        try:
            self.inventory.delete_server(id)
        except InventoryError as exc:
            session.flash.append(("error", str(exc)))
            return self._redirect(f"{PATH}/{id}")
        log.info("%s deleted the server %s", session.userid, server.name)
        succeeded(session.flash, DELETE)
        return self._redirect(PATH)
