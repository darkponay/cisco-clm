"""Certificates > Certificate: the certificates Cisco CLM keeps valid, each one on one server.

    GET  /ui/certificates             “Find and List Certificates”: their state, as last read
    GET  /ui/certificates/new, POST   “Add New”: the server and its certificate, then the rest
    GET  /ui/certificates/<id>        the certificate; POST .../save, .../delete
    GET  /ui/certificates/<id>/issued/<n>.pem   one issued earlier, with its chain

What is shown comes from the last run or check (inventory.CertificateState): opening a page asks nothing of
a server. Runs are started by web/runs.py.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm import history
from ciscoclm.engine import STORES
from ciscoclm.inventory import (
    CMS_SERVICE,
    CMS_SERVICES,
    IN_SERVICE,
    INSTALLED,
    KEY_LENGTHS,
    MULTI_SERVER,
    MULTI_SERVER_SERVICES,
    RSA,
    SERVER_SERVICE,
    THIS_SERVER,
    Certificate,
    InventoryError,
    Server,
    check_certificate,
    is_domain,
    services_of,
)
from ciscoclm.status import INFO, OK, Status, status_of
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
    shown,
)
from ciscoclm.web.fields import YES_NO, Field
from ciscoclm.web.findlist import SEARCH_OPS, matches, text_key
from ciscoclm.web.status import ADD, DELETE, UPDATE, succeeded

if TYPE_CHECKING:
    from ciscoclm.web.sessions import Session

log = logging.getLogger(__name__)

PATH = "/certificates"
TITLE = "Certificate Configuration"
SMALL = 16 * 1024
NOT_FOUND = "This certificate is not in the database (or no longer is)."
LETS_ENCRYPT = "0"  # the form's value for “Let's Encrypt”
SERVICE_NAMES = {SERVER_SERVICE: "server certificate", CMS_SERVICE: "service certificate"}

SEARCH = {"name": "Name", "server": "Server", "service": "Certificate", "issuer": "Issuer", "status": "Status"}
SORTS = {
    "name": lambda r: text_key(r["cert"].name),
    "server": lambda r: text_key(r["server"].name),
    "service": lambda r: text_key(r["service"]),
    "issuer": lambda r: text_key(r["issuer"]),
    "end": lambda r: text_key(r["status"].cert.not_after if r["status"].cert else ""),
    "status": lambda r: (not r["status"].attention, r["status"].level == OK, text_key(r["status"].text)),
}

NAME = Field("name", "Name", "text", "How Cisco CLM calls it on its pages and in its emails.", "Type a name.", required=True,
             size=40)
ENABLED = Field("enabled", "Renew Automatically", "bool", "No: Cisco CLM leaves this certificate alone.", "", YES_NO)
COMMON_NAME = Field("common_name", "Common Name", "text", "", "Type a full DNS name, like cucm-pub.example.net.",
                    required=True, size=50)
NAMES = Field("names", "Subject Alternative Names", "lines", "One DNS name per line. The common name is always added.", "",
              size=60)
DAYS = Field("days_before", "Renew Before the End (days)", "optint",
             "Empty: the general setting (System > Renewal Schedule).", "A number of days, or nothing.", size=6)
KEY = Field("key", "Key", "choice", "The Expressway makes a new key for each renewal.", "",
            tuple((f"{kind}-{n}", f"{kind} {n}") for kind, lengths in KEY_LENGTHS.items() for n in lengths))
SUBJECT = (
    Field("country", "Country", "text", "Two letters, like FR.", "", size=4),
    Field("province", "State or Province", "text", "", "", size=40),
    Field("locality", "Locality", "text", "", "", size=40),
    Field("organization", "Organization", "text", "", "", size=40),
    Field("organizational_unit", "Organizational Unit", "text", "", "", size=40),
)


EXPRESSWAY_NEEDS = "Expressway requires it in a certificate request."


def service_name(service: str) -> str:
    return SERVICE_NAMES.get(service, service)


def new_certificate(server: Server, service: str) -> Certificate:
    """What “Add New” proposes for this certificate of this server."""
    host = server.host if is_domain(server.host) else ""
    ecdsa = service.endswith("-ECDSA")
    if ecdsa and host:  # Cisco Unified OS names the elliptic curve certificate so
        first, rest = host.split(".", 1)
        host = f"{first}-EC.{rest}"
    slot = "".join(c for c in server.name.lower() if c.isascii() and c.isalnum()).lstrip("0123456789")[:20]
    return Certificate(
        name=f"{server.name} {service if server.vos else service_name(service)}", server_id=server.id, service=service,
        common_name=host, key_length=2048 if server.cms else 4096,
        trust_services=(service.removesuffix("-ECDSA"),) if server.vos else (),
        restart_services=services_of(server.kind)[service], client_copy=server.expressway,
        cms_services=CMS_SERVICES if server.cms else (), slot=f"{slot or 'cms'}clm" if server.cms else "")


class CertificatePages(EntryPages):
    """(a mixin of AdminViews)"""

    def certificate_routes(self) -> list[Route]:
        return [
            Route(f"/ui{PATH}", self.certificates),
            Route(f"/ui{PATH}/new", self.certificate_new, methods=["GET", "POST"], max_body_size=ENTRY_BODY),
            Route(f"/ui{PATH}/{{id:int}}", self.certificate_page),
            Route(f"/ui{PATH}/{{id:int}}/save", self.certificate_save, methods=["POST"], max_body_size=ENTRY_BODY),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.certificate_delete, methods=["POST"], max_body_size=SMALL),
            Route(f"/ui{PATH}/{{id:int}}/issued/{{issued:int}}.pem", self.certificate_issued),
        ]

    def _certificate_rows(self) -> list[dict[str, Any]]:
        servers = {s.id: s for s in self.inventory.servers()}
        authorities = {a.id: a.name for a in self.inventory.authorities()}
        states, days = self.inventory.states(), self.state.current().renewal.days_before
        return [{"cert": c, "server": servers[c.server_id], "service": service_name(c.service),
                 "issuer": authorities.get(c.authority_id, "Let's Encrypt"), "status": status_of(c, states.get(c.id), days)}
                for c in self.inventory.certificates()]

    async def certificates(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        found = findlist.listing(request.query_params, session.lists, "certificates", path=PATH, fields=SEARCH,
                                 default_field="name", sorts=SORTS, default_sort="name")

        def values(row: Mapping[str, Any]) -> list[str]:
            if found.field in ("name", "server"):
                return [row["cert" if found.field == "name" else "server"].name]
            return [row["status"].text if found.field == "status" else row[found.field]]

        rows = self._certificate_rows()
        return self._render(
            "certificates.html", session, title="Find and List Certificates", listing=found, fields=SEARCH, ops=SEARCH_OPS,
            rows=found.show(rows, lambda r: matches(values(r), found.op, found.query), SORTS),
            attention=sum(r["status"].attention for r in rows), managed=len(rows), running=self.state.engine.running,
            schedule=self.state.current().renewal)

    # ----- one certificate -------------------------------------------------------------------

    def _certificate_fields(self, server: Server, service: str) -> dict[str, list[Field]]:
        """{section: its fields} for a certificate of this server."""
        others = [s for s in self.inventory.servers() if s.id != server.id]
        issuers = ((LETS_ENCRYPT, "Let's Encrypt"), *((str(a.id), a.name) for a in self.inventory.authorities()))
        out = {
            "Certificate Information": [
                NAME, ENABLED,
                Field("authority_id", "Issuer", "choice", "Who signs it. A new internal authority is made on Certificates > "
                                                          "Certificate Authority.", "", issuers), DAYS],
            "Names": [COMMON_NAME, NAMES],
        }
        peers = Field("trust_servers", "Also Trusted By", "checks",
                      "Servers that connect to this one and must know its authority before it changes. Expressways always "
                      "do.", "", tuple((str(s.id), s.name) for s in others if s.vos))
        if server.vos:
            if service in MULTI_SERVER_SERVICES:
                out["Names"].append(Field(
                    "distribution", "Distribution", "choice", "Multi-server: one certificate for the whole cluster; the "
                    "publisher sends it to every node, and its names must include each of them.", "",
                    ((THIS_SERVER, "This server only"), (MULTI_SERVER, "Multi-server (SAN)"))))
            stores = STORES[server.kind]
            out["After the Installation"] = [
                Field("restart", "Put in Service", "bool", "Yes: the services below restart at once, which may cut calls or "
                                                           "logins for a few minutes. No: the certificate is installed, "
                                                           "and waits for a restart you do yourself.", "", YES_NO),
                Field("restart_services", "Services to Restart", "lines", "Their names as Cisco Unified Serviceability "
                                                                          "writes them, one per line, in order.", "", size=60),
                Field("restart_servers", "Also Restart On", "checks", "For a multi-server certificate: the other nodes of the "
                                                                      "cluster that use it.", "",
                      tuple((str(s.id), s.name) for s in others if s.vos)),
                Field("trust_services", "Trust Stores", "checks", "Where the server keeps the authorities of this "
                                                                  "certificate.", "", tuple((s, f"{s}-trust") for s in stores)),
                *([peers] if peers.choices else [])]
            return out
        out["Certificate Request"] = [KEY, *(replace(f, required=f.key != "organizational_unit", error=EXPRESSWAY_NEEDS)
                                             for f in SUBJECT)] if server.expressway else list(SUBJECT)
        if server.expressway:
            out["After the Installation"] = [
                Field("restart", "Put in Service", "bool", "Yes: the Expressway restarts to use it, which cuts the calls and "
                                                           "registrations it carries. No: the certificate is installed, and "
                                                           "waits for a restart you do yourself.", "", YES_NO),
                Field("client_copy", "Also as Client Certificate", "bool", "From X15.5, an Expressway may keep another "
                                                                           "certificate for the connections it opens: "
                                                                           "Yes keeps it identical to this one.", "", YES_NO)]
        else:
            out["After the Installation"] = [
                Field("cms_services", "Services", "checks", "The services that use this certificate.", "",
                      tuple((s, s) for s in CMS_SERVICES)),
                Field("slot", "File Name", "text", "Its files on the server are named so, then “a” or “b” in turn: the ones "
                                                   "in use are never overwritten.",
                      "Small letters and digits, starting with a letter.", required=True, size=30),
                Field("restart", "Put in Service", "bool", "Yes: each service restarts to use it, which ends its meetings. "
                                                           "No: the files are made, and wait.", "", YES_NO)]
        if peers.choices:
            out["After the Installation"].append(peers)
        return out

    @staticmethod
    def _certificate_text(f: Field, cert: Certificate) -> Any:
        if f.key == "authority_id":
            return str(cert.authority_id or LETS_ENCRYPT)
        if f.key == "key":
            return f"{cert.key_type}-{cert.key_length}"
        return shown(f, getattr(cert, f.key))

    def _certificate_view(self, session: Session, cert: Certificate, server: Server, status: int = 200, *,
                          texts: Mapping[str, Any] | None = None, errors: Mapping[str, str] | None = None,
                          error: str = "") -> Response:
        new = not cert.id
        state = self.inventory.states().get(cert.id) if not new else None
        installed = state.installed if state else None
        facts = [("Server", f"{server.name} ({server.kind_name})", ""), ("Certificate", service_name(cert.service), "")]
        actions: list[Action] = []
        if not new:
            now = status_of(cert, state, self.state.current().renewal.days_before)
            facts.append(("Status", now.text, _icon(now)))
            if installed is not None:
                facts += [("Installed", f"{installed.subject}", ""), ("Issued By", installed.issuer, ""),
                          ("Valid", f"{self._when(installed.not_before)} to {self._when(installed.not_after)}", ""),
                          ("Names", ", ".join(installed.names) or "none", ""), ("SHA-256", installed.sha256, "")]
                expected = {n.lower() for n in cert.all_names}
                if expected - {n.lower() for n in installed.names}:
                    facts.append(("", "It lacks names set below: they come with the next renewal (“Renew Now” does it at "
                                      "once).", "warning"))
                actions.append(Action("Use the Names Installed", value="names"))
            if state is not None:
                facts.append(("Last Read", self._when(state.checked_at), ""))
            facts.append(("Modified", self._when(cert.set_at) + (f" by {cert.set_by}" if cert.set_by else ""), ""))
            one = {"certificate": str(cert.id), "back": f"{PATH}/{cert.id}"}
            actions += [
                Action("Check", "refresh", path="/runs/start", hidden={**one, "kind": history.CHECK}),
                Action("Test Renewal", "test", path="/runs/start",
                       hidden={**one, "kind": history.RENEWAL, "mode": history.TEST}),
                Action("Renew Now", "next", path="/runs/start",
                       hidden={**one, "kind": history.RENEWAL, "mode": history.FORCE})]
        sections = [Section(legend, [
            Row(f, texts[f.key] if texts is not None and f.key in texts else self._certificate_text(f, cert),
                (errors or {}).get(f.key, "")) for f in wanted])
            for legend, wanted in self._certificate_fields(server, cert.service).items()]
        return self._entry(
            session, status, title=TITLE, path=f"{PATH}/new" if new else f"{PATH}/{cert.id}", back="certificates", new=new,
            sections=sections, facts=facts, facts_legend="Certificate", errors=errors, error=error, actions=actions,
            hidden={"what": f"{server.id}:{cert.service}"} if new else {}, digest="" if new else revision(cert),
            issued=self.inventory.issued(cert.id, 20) if not new else [])

    async def certificate_new(self, request: Request) -> Response:
        """“Add New”: a server's certificate that is not managed yet, then its page."""
        post = request.method == "POST"
        if post:
            session, form, refused = await self._entry_form(request, PATH, max_fields=200)
        else:
            session, refused = await self._guard(request, post=False)
            form = request.query_params
        if refused is not None:
            return refused
        servers = {s.id: s for s in self.inventory.servers()}
        taken = {(c.server_id, c.service) for c in self.inventory.certificates()}
        id, _, service = str(form.get("what") or "").partition(":")
        server = servers.get(int(id)) if id.isascii() and id.isdigit() else None
        if server is not None and service in services_of(server.kind):
            cert = new_certificate(server, service)
            return await self._certificate_post(session, form, cert, server) if post else \
                self._certificate_view(session, cert, server)
        groups = [(s.name, [(f"{s.id}:{v}", f"{s.name}: {service_name(v)}") for v in services_of(s.kind)
                            if (s.id, v) not in taken]) for s in servers.values()]
        return self._choose(
            session, title="Add a New Certificate", path=f"{PATH}/new", back="certificates", legend="Certificate",
            label="Select the certificate", name="what", groups=[g for g in groups if g[1]],
            note="A multi-server certificate is added once, on the publisher.",
            nothing="Every certificate of the servers is managed already." if servers else
                    "Add the server first (Servers > Server).")

    async def _certificate_of(self, session: Session, id: int) -> tuple[Certificate | None, Server | None]:
        cert = self.inventory.certificate(id)
        return cert, self.inventory.server(cert.server_id) if cert else None

    async def certificate_page(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        cert, server = await self._certificate_of(session, request.path_params["id"])
        if cert is None:
            return await self._missing(session, TITLE, "certificates", NOT_FOUND)
        return self._certificate_view(session, cert, server)

    async def certificate_save(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._entry_form(request, f"{PATH}/{id}", max_fields=200)
        if refused is not None:
            return refused
        cert, server = await self._certificate_of(session, id)
        if cert is None:
            return await self._missing(session, TITLE, "certificates", NOT_FOUND)
        return await self._certificate_post(session, form, cert, server)

    async def _certificate_post(self, session: Session, form, saved: Certificate, server: Server) -> Response:
        """“Save”, and “Use the Names Installed”."""
        action = str(form.get("action") or "save")
        if saved.id and action == "save" and form.get("digest") != revision(saved):
            return self._certificate_view(session, saved, server, 409,
                                          error=CHANGED_MEANWHILE.format(by=saved.set_by or "another admin"))
        wanted = [f for group in self._certificate_fields(server, saved.service).values() for f in group]
        values, texts, errors = read(wanted, form)
        state = self.inventory.states().get(saved.id) if saved.id else None
        if action == "names" and state is not None and state.installed is not None:
            names = state.installed.names
            common = state.installed.common_name or (names[0] if names else "")
            texts.update(common_name=common, names="\n".join(n for n in names if n.lower() != common.lower()))
            session.flash.append(("warning", "The names of the certificate installed are in the fields below (not saved "
                                             "yet)."))
            return self._certificate_view(session, saved, server, texts=texts)
        key = values.pop("key", None)
        if key:
            kind, _, length = key.partition("-")
            values.update(key_type=kind, key_length=int(length))
        days = values.pop("days_before", None)
        plain = {k: v for k, v in values.items() if v is not None}
        for f in ("names", "restart_services"):
            if f in plain:
                plain[f] = tuple(plain[f])
        if "authority_id" in plain:
            plain["authority_id"] = int(plain["authority_id"]) or None
        for f in ("restart_servers", "trust_servers"):
            if f in plain:
                plain[f] = tuple(int(v) for v in plain[f])
        cert = Certificate(**{**vars(saved), **plain, "days_before": days})
        if server.cms:
            cert = Certificate(**{**vars(cert), "key_type": RSA, "key_length": 2048})
        problems = check_certificate(cert, {s.id: s for s in self.inventory.servers()},
                                     [a.id for a in self.inventory.authorities()])
        for name, text in problems.items():
            errors.setdefault({"key_length": "key"}.get(name, name), text)
        if errors:
            return self._certificate_view(session, saved, server, 400, texts=texts, errors=errors)
        try:
            id = self.inventory.save_certificate(cert, session.userid)
        except InventoryError as exc:
            return self._certificate_view(session, saved, server, 409, texts=texts, error=str(exc))
        log.info("%s %s the certificate %s (%s %s)", session.userid, "changed" if saved.id else "added", cert.name,
                 server.name, cert.service)
        succeeded(session.flash, UPDATE if saved.id else ADD)
        if not saved.id:
            session.flash.append(("info", "“Check” reads the certificate installed now; “Test Renewal” goes through a "
                                          "renewal without installing anything."))
        return self._redirect(f"{PATH}/{id}")

    async def certificate_delete(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._entry_form(request, f"{PATH}/{id}")
        if refused is not None:
            return refused
        cert, server = await self._certificate_of(session, id)
        if cert is None:
            return await self._missing(session, TITLE, "certificates", NOT_FOUND)
        if form.get("confirm") != "1":
            return self._confirm(session, title=TITLE, path=f"{PATH}/{id}/delete", button="Delete", cancel=f"{PATH}/{id}",
                                 legend="Certificate to Delete", hidden={"confirm": "1"},
                                 question="You are about to delete this certificate from Cisco CLM. The one installed on the "
                                          "server stays there until it expires: nobody will renew it.",
                                 facts=[("Name", cert.name, ""), ("Server", server.name, ""),
                                        ("Certificate", service_name(cert.service), "")])
        if self.state.engine.busy:
            session.flash.append(("error", RUN_BUSY))
            return self._redirect(f"{PATH}/{id}")
        self.inventory.delete_certificate(id)
        log.info("%s deleted the certificate %s", session.userid, cert.name)
        succeeded(session.flash, DELETE)
        return self._redirect(PATH)

    async def certificate_issued(self, request: Request) -> Response:
        """One issued through Cisco CLM, with its chain (public data: no private key ever leaves a server)."""
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        id, wanted = request.path_params["id"], request.path_params["issued"]
        found = next((i for i in self.inventory.issued(id) if i.id == wanted), None)
        if found is None:
            return await self._missing(session, TITLE, "certificates", NOT_FOUND)
        return self._download(f"certificate-{id}-{wanted}.pem", found.pem.strip() + "\n" + found.chain)

    def _download(self, name: str, text: str) -> Response:
        """A file to save. `name`: Cisco CLM's own words only, never typed text."""
        return Response(text, media_type="application/x-pem-file",
                        headers={**self._headers, "Content-Disposition": f'attachment; filename="{name}"'})

    def _certificates_summary(self) -> str:
        """The About page's line, where CUCM shows its last backup."""
        rows = self._certificate_rows()
        if not rows:
            return "none managed yet"
        attention = sum(r["status"].attention for r in rows)
        ends = [r["status"].cert.not_after for r in rows if r["status"].cert is not None]
        first = f", the first one expires on {self._when(min(ends))}" if ends else ""
        return f"{len(rows)} managed, {attention or 'none'} to look at{first}"


ISSUED_STATES = {"issued": "Signed, not installed", INSTALLED: "Installed", IN_SERVICE: "In service"}


def _icon(status: Status) -> str:
    return "" if status.level in (OK, INFO) else status.level


__all__ = ["ISSUED_STATES", "PATH", "CertificatePages", "new_certificate", "service_name"]
