"""Servers > Server: the servers whose certificates Cisco CLM manages.

    GET  /ui/servers                    Find and List Servers
    POST /ui/servers/delete             its button Delete Selected: the question, then the deletion
    GET  /ui/servers/new                Add New: the choice of the product; then, with ?kind=<code>, a new server
    POST /ui/servers/new                its button Save
    GET  /ui/servers/<id>               one server
    POST /ui/servers/<id>/save
    POST /ui/servers/<id>/test          Test Connection; GET: the test in progress
    GET, POST /ui/servers/<id>/delete   the question, then the deletion

Cisco CLM sends a server's password only to that server: over HTTPS, one whose certificate is the one set here, one that Cisco
CLM installed, or one that a public authority signed; over SSH, one with the host key set here. "Use the Certificate Presented"
and "Use the Host Key Presented" read them WITHOUT trusting them: the administrator compares the fingerprint first. A saved
password never follows a change of address or account.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from ciscoapps_client import Session, forms, lists, texts
from ciscoapps_client.forms import Cell, Fact, Field, Grid, Group, Row, Typed
from ciscoapps_client.lists import Column, ListRow
from ciscoapps_client.pages import SAVE, Button, add_new, delete, list_buttons
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm.certinfo import CertInfo
from ciscoclm.devices import ssh
from ciscoclm.devices.errors import DeviceError
from ciscoclm.inventory import APP_PASSWORD, KINDS, PASSWORD, VOS, InventoryError, Server, check_server
from ciscoclm.plural import plural
from ciscoclm.web import certs
from ciscoclm.web.certificates import service_name
from ciscoclm.web.common import (
    BIG,
    DELETE,
    INCOMPLETE,
    RUN_BUSY,
    Shared,
    add_problems,
    in_use,
    password_row,
    sentence,
)

log = logging.getLogger(__name__)

PATH = "/servers"
LIST_TITLE, TITLE, TOPIC = "Find and List Servers", "Server Configuration", "servers"
BACK = [("servers", "Back To Find/List")]
HTTPS_PORT = 443
TEST_WAIT_SECONDS = 2.0  # a quicker test shows its result at once; a longer one, its progress
TEST_LIVE_SECONDS = 3

# What the pages say, besides CUCM's own sentences (ciscoapps_client.texts).
LOST = [("warning", "Its passwords are deleted too. Nothing changes on the server itself.")]
ALL_LOST = [("warning", "Their passwords are deleted too. Nothing changes on the servers themselves.")]
PASSWORD_AGAIN = "For another address or another account, type the password again: a saved password is never sent elsewhere."
APP_PASSWORD_NEEDED = "Type the password of the application administrator, or remove the account."
CERT_NOTE = ("Compare the SHA-256 fingerprint of the first line below with the server's own (Cisco Unified OS Administration > "
             "Security > Certificate Management, “tomcat”; Expressway: Maintenance > Security > Server certificate) before "
             "saving. It is now in “Server Certificate” (not saved yet).")
KEY_NOTE = ("{host} presents the {kind} host key {key}: compare it with the server's own, from its console or from a "
            "computer that knows it already, before saving. It is now in “SSH Host Key” (not saved yet).")
TESTING = "The test is in progress: the page follows it. Do not start it again."

# The fields of a server, in groups that depend on its product. What a value must be is check_server()'s (inventory.py).
INFORMATION = ("Server Information", (
    Field("name", "Name", required=True, size=32, longest=64,
          help="The name that Cisco CLM gives to this server on its pages and in its emails: letters, digits, spaces and "
               ". _ - ( ), 64 characters at most, the first one a letter or a digit."),
    Field("host", "Address", required=True, size=40, after="(FQDN or IP address)",
          help="The server's full name (FQDN), as written in its certificate, or its IP address. Each server is added by its own "
               "address: the publisher and each subscriber, each Expressway peer."),
    Field("description", "Description", size=50, longest=128, help="A few words of your own."),
))


def _account(label: str, help: str) -> tuple[Field, ...]:
    return (Field("username", label, required=True, size=30, longest=64, help=help),
            Field(PASSWORD, "Password", "password", required=True, size=30, longest=512,
                  help="It is kept in the database and never shown again: leave both fields empty to keep it. For another "
                       "address or another account, type it again."))


ACCOUNTS = {
    "vos": (
        ("Platform Administrator Information", _account(
            "Platform Administrator", "The account of Cisco Unified OS Administration and of the command line. It is not the "
                                      "application administrator.")),
        ("Application Administrator Information", (
            Field("app_username", "Application Administrator", size=30, longest=64,
                  help="Only for the certificates whose services the command line of Cisco Unified OS cannot restart "
                       "(CallManager, TVS, CAPF...): an account with the role Standard CCM Super Users. Empty otherwise."),
            Field(APP_PASSWORD, "Application Password", "password", size=30, longest=512,
                  help="The password of the application administrator, kept and typed again as the other one."),
        )),
    ),
    "expressway": (("Administrator Account Information", _account(
        "Administrator Account", "An administrator of this Expressway with the access level Read-write, and both Web access and "
                                 "API access.")),),
    "cms": (("MMP Account Information", _account(
        "MMP Account", "An administrator of the Mainboard Management Processor (MMP): the account of SSH and SFTP.")),),
}
TLS_PEM = Field("tls_pem", "Server Certificate", "pem",
                help="The certificate that the server presents now, or its authority's, in PEM format. Empty: it must be signed "
                     "by a public authority. Cisco CLM recognizes by itself the certificates that it installs later. Use the "
                     "Certificate Presented reads it from the server: compare its fingerprint before saving.")
SSH_PORT = Field("ssh_port", "SSH Port", "int", required=True, size=6, low=1, high=65535,
                 help="The port of the server's command line: 22, unless you changed it.")
HOST_KEY = Field("ssh_host_key", "SSH Host Key", size=60,
                 help="The SHA-256 fingerprint of the server's host key (SHA256:...). Without it, Cisco CLM opens no SSH "
                      "session: it could not tell the server from another machine. Use the Host Key Presented reads it from the "
                      "server: compare it before saving.")
IDENTITY = "Server Identity Information"
KIND = Field("kind", "Product", "choice", tuple(KINDS.items()), required=True)

COLUMNS = (Column("name", "Name"), Column("kind", "Product"), Column("host", "Address"), Column("description", "Description"),
           Column("certificates", "Certificates"), Column("state", "State"))


@dataclass
class ConnectionTest:
    """A "Test Connection" in progress: one at a time per server, as a CUCM server opens only a few command lines."""

    by: str
    steps: list[str]
    done: dict[str, str] = field(default_factory=dict)  # {step: what it said}
    started: float = field(default_factory=time.monotonic)

    def states(self) -> list[tuple[str, str]]:
        current = next((s for s in self.steps if s not in self.done), "")
        return [(s, self.done.get(s) or ("In progress..." if s == current else "Waiting")) for s in self.steps]


def groups_of(kind: str) -> tuple[tuple[str, tuple[Field, ...]], ...]:
    """The groups of a server of this product: (the group's name, its fields)."""
    family = "vos" if kind in VOS else "cms" if kind == "cms" else "expressway"
    identity = {"vos": (TLS_PEM, SSH_PORT, HOST_KEY), "cms": (SSH_PORT, HOST_KEY), "expressway": (TLS_PEM,)}[family]
    return (INFORMATION, *ACCOUNTS[family], (IDENTITY, identity))


def key_of(server: Server) -> str:
    """The server that a question names, and no other: the id of a deleted one may be given to a new one."""
    return lists.key_of(server.id, server.name, server.kind, server.host)


def presented(host: str, chain: Sequence[CertInfo], when) -> Group:
    """The certificates that a server sends, read without trusting them (certs.py). In the server's order, never sorted: only the
    FIRST one is compared, and only it goes in the field."""
    rows = [(
        "To compare: the server's own certificate, the only one trusted" if i == 0 else "For information, not trusted",
        Cell(c.subject + (" (certificate authority)" if c.ca else ""), more=f"Names: {', '.join(c.names)}" if c.names else ""),
        "Itself (self-signed)" if c.self_signed else c.issuer,
        Cell(f"{when(c.not_before)} to {when(c.not_after)}", more="Expired" if c.expired else ""),
        Cell(c.sha256, fixed=True),
    ) for i, c in enumerate(chain)]
    return Group(f"Certificates Presented by {host} (Not Yet Trusted)",
                 grid=Grid(("Use", "Subject", "Issuer", "Valid", "SHA-256 Fingerprint"), rows))


class ServerPages(Shared):
    """(a part of AdminViews)"""

    _server_tests: dict[int, ConnectionTest]  # in progress, by server

    def server_routes(self) -> list[Route]:
        return [
            Route(f"/ui{PATH}", self.server_list),
            Route(f"/ui{PATH}/new", self.add_server),
            Route(f"/ui{PATH}/new", self.save_new_server, methods=["POST"]),
            Route(f"/ui{PATH}/delete", self.delete_servers, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}", self.server),
            Route(f"/ui{PATH}/{{id:int}}/save", self.save_server, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/test", self.test_server, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/test", self.server_test),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.ask_delete_server),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.delete_server, methods=["POST"]),
        ]

    def _server_needs(self, server: Server) -> str:
        """What keeps Cisco CLM from connecting to it, "" if nothing is known."""
        missing = [] if self.inventory.server_secret_info(server.id, PASSWORD) else ["password"]
        if server.uses_ssh and not server.ssh_host_key:
            missing.append("SSH host key")
        return f"To set: {', '.join(missing)}" if missing else ""

    # ----- Find and List --------------------------------------------------------------------------

    async def server_list(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        count: dict[int, int] = {}
        for c in self.inventory.certificates():
            count[c.server_id] = count.get(c.server_id, 0) + 1
        needs = {s.id: self._server_needs(s) for s in self.inventory.servers()}
        listing = lists.listing(request.query_params, session.lists, "servers", path=PATH, columns=COLUMNS,
                                search=("name", "host", "kind", "description"))
        servers = listing.show(self.inventory.servers(), {
            "name": lambda s: s.name,
            "kind": lambda s: s.kind_name,
            "host": lambda s: s.host,
            "description": lambda s: s.description,
            "state": lambda s: needs[s.id],
        }, {"certificates": lambda s: count.get(s.id, 0)})
        rows = [ListRow([Cell(s.name, to=f"{PATH}/{s.id}"), s.kind_name, s.host, s.description, count.get(s.id, 0),
                         Cell(needs[s.id] or "Set", icon="warning" if needs[s.id] else "")], key=key_of(s)) for s in servers]
        return self.page("ciscoapps/findlist.html", session, title=LIST_TITLE, topic=TOPIC, listing=listing, name="Servers",
                         object="Server", empty="No server yet.", rows=rows, selected=f"{PATH}/delete",
                         buttons=list_buttons(listing, add=f"{PATH}/new", select=True), messages=listing.result)

    async def delete_servers(self, request: Request) -> Response:
        return await self._delete_selected(
            request, path=PATH, title=LIST_TITLE, topic=TOPIC, names="Servers", related=BACK,
            records=lambda: {key_of(s): s for s in self.inventory.servers()}, columns=("Name", "Product", "Address"),
            row=lambda s: (s.name, s.kind_name, s.host), lost=ALL_LOST, delete=self._delete_server)

    # ----- one server -----------------------------------------------------------------------------

    def _server_page(self, session: Session, server: Server, status: int = 200, *, typed: Typed | None = None,
                     errors: Mapping[str, str] | None = None, messages: Iterable[tuple[str, str]] = (), lost: Iterable[str] = (),
                     digest: str = "", chain: Sequence[CertInfo] = ()) -> Response:
        """The page of a server, or of a new one (its id is 0). `typed`: a form that is shown again; `errors`: why it is refused;
        `lost`: the passwords that were typed in it; `chain`: what the server presents."""
        shown, errors, lost = typed.texts if typed is not None else {}, errors or {}, set(lost)
        fields = [f for _legend, fields in groups_of(server.kind) for f in fields]
        if errors and not messages:
            messages = [("error", forms.refused(errors, fields, new=not server.id))]
        buttons = {"tls_pem": Button("Use the Certificate Presented", action="certificate"),
                   "ssh_host_key": Button("Use the Host Key Presented", action="key")}

        def row(f: Field) -> Row:
            if f.kind == "password":
                info = self.inventory.server_secret_info(server.id, f.key) if server.id else None
                return password_row(f, errors.get(f.key, ""), self._change(*info) if info else "", f.key in lost)
            return Row(f, shown.get(f.key, forms.as_text(f, getattr(server, f.key))), errors.get(f.key, ""),
                       button=buttons.get(f.key))

        groups = [Group(legend, [row(f) for f in fields]) for legend, fields in groups_of(server.kind)]
        groups[0] = dataclasses.replace(groups[0], rows=[Fact("Product", server.kind_name), *groups[0].rows])
        groups += [presented(shown.get("host", server.host), chain, self.when)] if chain else []
        common = {"title": TITLE, "topic": TOPIC, "related": BACK, "messages": messages}
        if not server.id:
            return self.page("ciscoapps/form.html", session, status, new=True, buttons=[SAVE], save=f"{PATH}/new",
                             hidden={"kind": server.kind}, groups=groups, **common)
        path, needs = f"{PATH}/{server.id}", self._server_needs(server)
        now = Group("Server Status", [
            Fact("State", needs or "Everything it needs is set", "warning" if needs else ""),
            Fact("Modified", self._change(server.set_at, server.set_by))])
        uses = Group("Certificates", grid=Grid(("Name", "Certificate"), [
            (Cell(c.name, to=f"/certificates/{c.id}"), service_name(c.service)) for c in self.inventory.certificates()
            if c.server_id == server.id], empty="No certificate of this server is managed yet."))
        return self.page("ciscoapps/form.html", session, status, save=f"{path}/save",
                         buttons=[SAVE, delete(f"{path}/delete"), Button("Test Connection", "test", post=f"{path}/test"),
                                  add_new(f"{PATH}/new")],
                         digest=digest or self._server_digest(server), groups=[now, *groups, uses], **common)

    def _server_digest(self, server: Server) -> str:
        return forms.digest(server, *(self.inventory.server_secret_info(server.id, key) for key in (PASSWORD, APP_PASSWORD)))

    def _no_server(self, session: Session, id: object) -> Response:
        return self.missing(session, title=TITLE, key=id, topic=TOPIC, related=BACK)

    async def server(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        id = request.path_params["id"]
        server = self.inventory.server(id)
        return self._server_page(session, server) if server else self._no_server(session, id)

    async def add_server(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        typed = forms.read([KIND], request.query_params)
        if typed.values:
            return self._server_page(session, Server("", typed.values["kind"], "", ""))
        return self._first_page(session, typed, KIND, title="Add a New Server", path=f"{PATH}/new", topic=TOPIC, related=BACK,
                                legend="Select the product of the new server")

    async def save_new_server(self, request: Request) -> Response:
        session, form, refused = await self._posted(request, back=PATH, **BIG)
        if refused is not None:
            return refused
        typed = forms.read([KIND], form)  # a hidden field of the page
        if not typed.values:
            return self._redirect(f"{PATH}/new")
        return await self._save_server(request, session, form, Server("", typed.values["kind"], "", ""))

    async def save_server(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._posted(request, back=f"{PATH}/{id}", **BIG)
        if refused is not None:
            return refused
        server = self.inventory.server(id)
        return await self._save_server(request, session, form, server) if server else self._no_server(session, id)

    async def _save_server(self, request: Request, session: Session, form: Any, saved: Server) -> Response:
        """The buttons of the form: Save, and the two that read what the server presents. `saved`: the server as it is."""
        action = form.get("action")
        presented_ = action in ("certificate", "key")  # nothing is written: the digest is checked by the next Save
        if saved.id and not presented_ and form.get("digest") != self._server_digest(saved):
            return self._server_page(session, saved, 409, messages=[
                ("error", texts.changed_meanwhile("This server", saved.set_by or ""))])
        fields = [f for _legend, fields in groups_of(saved.kind) for f in fields]
        there = {key for key in (PASSWORD, APP_PASSWORD) if saved.id and self.inventory.server_secret_info(saved.id, key)}
        typed = forms.read(fields, form, kept=there)
        if typed.absent:
            return self.refusal(request, 400, INCOMPLETE)
        secrets = {key: typed.values.pop(key, "") for key in (PASSWORD, APP_PASSWORD)}
        server = dataclasses.replace(saved, **typed.values)
        add_problems(typed, fields, check_server(server))
        again = {"typed": typed, "lost": [f.key for f in fields if f.kind == "password" and form.get(f.name)]}
        if presented_:
            again["digest"] = str(form.get("digest") or "")
            wrong = {key: typed.errors[key] for key in ("host", "ssh_port")[:2 if action == "key" else 1] if key in typed.errors}
            if wrong:
                return self._server_page(session, saved, 400, errors=wrong, messages=[("error", why) for why in wrong.values()],
                                         **again)
            return await self._show_presented(session, saved, server, again, action)
        for key, account in ((PASSWORD, "username"), (APP_PASSWORD, "app_username")):
            user = getattr(server, account)
            if not user or secrets[key]:
                continue
            if key in there and (server.host.casefold(), user) != (saved.host.casefold(), getattr(saved, account)):
                typed.errors.setdefault(key, PASSWORD_AGAIN)
            elif key not in there and key == APP_PASSWORD:
                typed.errors.setdefault(key, APP_PASSWORD_NEEDED)
        if typed.errors:
            return self._server_page(session, saved, 400, errors=typed.errors, **again)
        if server == saved and not any(secrets.values()):
            session.flash.append(("info", texts.NO_CHANGE))
            return self._redirect(f"{PATH}/{saved.id}")
        try:
            id = self.inventory.save_server(server, session.userid, secrets)
        except InventoryError as exc:
            return self._server_page(session, saved, 409, errors={"": str(exc)}, **again)
        log.info("%s %s the server %s (%s)%s", session.userid, "changed" if saved.id else "added", server.name, server.host,
                 ", with a new password" if any(secrets.values()) else "")
        session.flash.append(("info", texts.UPDATED if saved.id else texts.ADDED))
        needs = self._server_needs(self.inventory.server(id))
        if needs:
            session.flash.append(("warning", f"{needs}. Cisco CLM cannot connect to this server before."))
        return self._redirect(f"{PATH}/{id}")

    async def _show_presented(self, session: Session, saved: Server, server: Server, again: dict[str, Any],
                              action: str) -> Response:
        """What the server presents, put in its field for the administrator to compare: nothing is saved."""
        async def fetch() -> Any:
            try:
                if action == "key":
                    return await asyncio.to_thread(ssh.presented_host_key, server.host, server.ssh_port, 15.0)
                return await certs.presented_chain(server.host, HTTPS_PORT)
            except (certs.CertError, DeviceError) as exc:
                return exc

        found = await self.bounded(session, fetch())
        if found is None or isinstance(found, Exception):
            text = sentence(found) if found is not None else f"{server.host} is not answering yet. Try again in a moment."
            return self._server_page(session, saved, 502, messages=[("error", text)], **again)
        shown = again["typed"].texts
        if action == "key":
            kind, shown["ssh_host_key"] = found
            text = KEY_NOTE.format(host=server.host, kind=kind, key=shown["ssh_host_key"])
            return self._server_page(session, saved, messages=[("warning", text)], **again)
        shown["tls_pem"] = certs.chain_pem(found).strip()
        return self._server_page(session, saved, messages=[("warning", CERT_NOTE)], chain=found, **again)

    async def ask_delete_server(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        id = request.path_params["id"]
        server = self.inventory.server(id)
        if server is None:
            return self._no_server(session, id)
        path = f"{PATH}/{id}"
        return self.question(session, title=TITLE, question=texts.delete_one("Server"), button=DELETE, path=f"{path}/delete",
                             back=path, topic=TOPIC, related=BACK, messages=LOST, hidden={"key": key_of(server)},
                             legend="Server to Delete", facts=[Fact("Name", server.name), Fact("Product", server.kind_name),
                                                               Fact("Address", server.host)])

    async def delete_server(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._posted(request, back=PATH)
        if refused is not None:
            return refused
        server = self.inventory.server(id)
        if server is None or form.get("key") != key_of(server):
            return self._no_server(session, id)
        if self.state.engine.busy:
            session.flash.append(("error", RUN_BUSY))
            return self._redirect(f"{PATH}/{id}")
        try:
            self._delete_server(session, server)
        except InventoryError as exc:
            session.flash.append(("error", in_use(server.name, exc)))
            return self._redirect(f"{PATH}/{id}")
        session.flash.append(("info", texts.DELETED))
        return self._redirect(PATH)

    def _delete_server(self, session: Session, server: Server) -> None:
        self.inventory.delete_server(server.id)
        log.info("%s deleted the server %s", session.userid, server.name)

    # ----- Test Connection ------------------------------------------------------------------------

    async def test_server(self, request: Request) -> Response:
        """What a renewal needs, as saved: read only."""
        id = request.path_params["id"]
        session, _form, refused = await self._posted(request, back=f"{PATH}/{id}")
        if refused is not None:
            return refused
        server = self.inventory.server(id)
        if server is None:
            return self._no_server(session, id)
        if id in self._server_tests:  # a second click, or another administrator: the same test
            return self._redirect(f"{PATH}/{id}/test")
        checks = self._server_checks(server)
        test = self._server_tests[id] = ConnectionTest(session.userid, [what for what, _step in checks])

        async def work() -> bool:
            results = []
            try:
                for what, step in checks:
                    try:
                        said, kind = f"{await step()}.", "info"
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

        if await self.bounded(session, work(), seconds=TEST_WAIT_SECONDS):
            return self._redirect(f"{PATH}/{id}")
        return self._redirect(f"{PATH}/{id}/test")

    async def server_test(self, request: Request) -> Response:
        """A test in progress; the server's page, with the results, once it is over. "live=1": nobody asked, the page loads itself
        again, and the session goes on aging."""
        id, live = request.path_params["id"], request.query_params.get("live") == "1"
        session, refused = await self._guard(request, post=False, refresh=not live)
        if refused is not None:
            return refused
        server, test = self.inventory.server(id), self._server_tests.get(id)
        if server is None:
            return self._no_server(session, id)
        if test is None:
            return self._redirect(f"{PATH}/{id}")
        text = ["The command line of a CUCM server takes up to a minute or two to open and to list the services."]
        return self.page(
            "ciscoapps/form.html", session, title=TITLE, topic=TOPIC, related=BACK, messages=[("info", TESTING)],
            live=(TEST_LIVE_SECONDS, f"{PATH}/{id}/test?live=1"), groups=[Group("Connection Test", [
                Fact("Server", f"{server.name} ({server.host})"),
                Fact("Started", f"{int(time.monotonic() - test.started)} seconds ago, by {test.by}"),
                *(Fact(what, state) for what, state in test.states())], text=text if server.vos else ())])

    def _server_checks(self, server: Server):
        clients = self.state.engine.clients(self.inventory)

        async def certificate_api() -> str:
            async with clients.vos(server) as client:
                cert = await client.identity("tomcat")
            return f"connected, tomcat certificate valid until {self.when(cert.not_after)}" if cert else "connected"

        async def command_line() -> str:
            def states():
                with clients.shell(server) as shell:
                    return shell.service_states()

            n = len(await asyncio.to_thread(states))
            return plural("connected, {n} service listed", "connected, {n} services listed", n).format(n=n)

        async def expressway() -> str:
            async with clients.expressway(server) as client:
                cert = await client.server_certificate()
            return f"connected, server certificate valid until {self.when(cert.not_after)}" if cert else "connected"

        async def mmp() -> str:
            n = len(await asyncio.to_thread(clients.cms(server).files))
            return plural("connected, {n} certificate file", "connected, {n} certificate files", n).format(n=n)

        if server.vos:
            return [("Certificate management (HTTPS)", certificate_api), ("Command line (SSH)", command_line)]
        return [("MMP (SSH)", mmp)] if server.cms else [("Provisioning API (HTTPS)", expressway)]
