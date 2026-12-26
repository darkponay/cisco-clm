"""Certificates > Certificate: the certificates that Cisco CLM keeps valid, each one on one server.

    GET  /ui/certificates                      Find and List Certificates: their state, as last read
    POST /ui/certificates/delete               its button Delete Selected: the question, then the deletion
    GET  /ui/certificates/new                  Add New: the choice of the certificate; then, with ?what=<server>:<service>, a new
                                               one
    POST /ui/certificates/new                  its button Save
    GET  /ui/certificates/<id>                 one certificate
    POST /ui/certificates/<id>/save
    GET, POST /ui/certificates/<id>/delete     the question, then the deletion
    GET  /ui/certificates/<id>/issued/<n>.pem  one issued earlier, with its chain

What is shown comes from the last run or check (inventory.CertificateState): opening a page asks nothing of a server. The buttons
that start a run post to web/runs.py.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any

from ciscoapps_client import Session, forms, lists, texts
from ciscoapps_client.forms import Cell, Fact, Field, Grid, Group, Row, Typed
from ciscoapps_client.lists import Column, ListRow
from ciscoapps_client.pages import FORM_FIELDS, SAVE, Button, add_new, delete, list_buttons
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm import history
from ciscoclm.config import PRODUCTION, STAGING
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
from ciscoclm.plural import plural
from ciscoclm.status import OK, Status, status_of
from ciscoclm.web.common import DELETE, INCOMPLETE, RUN_BUSY, Shared, add_problems

log = logging.getLogger(__name__)

PATH = "/certificates"
LIST_TITLE, TITLE, TOPIC = "Find and List Certificates", "Certificate Configuration", "certificates"
BACK = [("certificates", "Back To Find/List")]
LETS_ENCRYPT = "0"  # the form's value for Let's Encrypt
SERVICE_NAMES = {SERVER_SERVICE: "server certificate", CMS_SERVICE: "service certificate"}
ISSUED_STATES = {"issued": "Signed, not installed", INSTALLED: "Installed", IN_SERVICE: "In service"}
ISSUERS = {PRODUCTION: "Let's Encrypt", STAGING: "Let's Encrypt (test service)"}

# What the pages say, besides CUCM's own sentences (ciscoapps_client.texts).
LOST = [("warning", "The one installed on the server stays there until it expires: nobody will renew it.")]
ALL_LOST = [("warning", "The ones installed on the servers stay there until they expire: nobody will renew them.")]
NEXT = ("“Check” reads the certificate installed now; “Test Renewal” goes through a renewal without installing anything.")
NAMES_TAKEN = "The names of the certificate installed are in the fields below (not saved yet)."
LACKS = ("It lacks names set below: they come with the next renewal (“Renew Now” does it at once).")
NOT_SCHEDULED = "The daily renewal is off (System > Renewal Schedule): nothing is renewed by itself."
ONCE = "A multi-server certificate is added once, on the publisher."

# The fields of a certificate; a page has the ones of its product. What a value must be is check_certificate()'s (inventory.py).
NAME = Field("name", "Name", required=True, size=40, longest=64,
             help="The name that Cisco CLM gives to it on its pages and in its emails.")
ENABLED = Field("enabled", "Renew Automatically", "bool",
                help="Without the check mark, the daily run and Check All leave this certificate alone. The buttons of its page "
                     "still work.")
ISSUER = Field("authority_id", "Issuer", "choice", ((LETS_ENCRYPT, "Let's Encrypt"),),
               help="Who signs it. An authority of your own is added on Certificates > Certificate Authority.")
DAYS = Field("days_before", "Renew Before the End", "optint", size=6, low=1, high=3650, unit="days",
             after="(empty: as on Renewal Schedule)",
             help="Empty: the general setting, on System > Renewal Schedule. 80 at most for Let's Encrypt, whose certificates last "
                  "90 days.")
COMMON_NAME = Field("common_name", "Common Name", required=True, size=50,
                    help="The server's full DNS name, like cucm-pub.example.net.")
NAMES = Field("names", "Subject Alternative Names", "lines", size=60, after="(one per line)",
              help="The other DNS names of the certificate, one per line, 100 at most. The common name is always added. Use the "
                   "Names Installed fills in the names of the certificate that the server has now.")
DISTRIBUTION = Field("distribution", "Distribution", "choice",
                     ((THIS_SERVER, "This server only"), (MULTI_SERVER, "Multi-server (SAN)")),
                     help="Multi-server: one certificate for the whole cluster. The publisher sends it to every node, and its "
                          "names must include each of them.")
KEY = Field("key", "Key", "choice", tuple((f"{kind}-{n}", f"{kind} {n}") for kind, lengths in KEY_LENGTHS.items() for n in lengths),
            help="Of an Expressway, which makes a new key for each renewal.")
SUBJECT = (
    Field("country", "Country", size=4, longest=2, after="(two letters)", help="Two letters, like FR."),
    Field("province", "State or Province", size=40, longest=64, help="Of the certificate's subject, as the next ones."),
    Field("locality", "Locality", size=40, longest=64, help="The city."),
    Field("organization", "Organization", size=40, longest=64,
          help="An Expressway requires these four in a certificate request."),
    Field("organizational_unit", "Organizational Unit", size=40, longest=64, help="Never required."),
)
RESTART = Field("restart", "Put in Service", "bool",
                help="With the check mark, what uses the certificate restarts as soon as it is installed: the services to restart, "
                     "the whole Expressway, or the services of the Meeting Server. Without it, the certificate is installed and "
                     "waits for a restart that you do yourself.")
RESTART_SERVICES = Field("restart_services", "Services to Restart", "lines", size=60, after="(one per line, in order)",
                         help="Their names as Cisco Unified Serviceability writes them, one per line, in the order of the "
                              "restarts.")
RESTART_SERVERS = Field("restart_servers", "Also Restart On", "checks",
                        help="For a multi-server certificate: the other nodes of the cluster that use it.")
CLIENT_COPY = Field("client_copy", "Also as Client Certificate", "bool",
                    help="From X15.5, an Expressway may keep another certificate for the connections that it opens. With the check "
                         "mark, it stays identical to this one.")
SERVICES = Field("cms_services", "Services", "checks", tuple((s, s) for s in CMS_SERVICES), required=True,
                 help="The services of the Meeting Server that use this certificate.")
SLOT = Field("slot", "File Name", required=True, size=30, longest=31, error="Small letters and digits, starting with a letter.",
             help="Its files on the Meeting Server are named so, then a or b in turn: the ones in use are never overwritten. Small "
                  "letters and digits, starting with a letter.")
TRUST_STORES = Field("trust_services", "Trust Stores", "checks",
                     help="Where the server keeps the authorities of this certificate.")
TRUST_SERVERS = Field("trust_servers", "Also Trusted By", "checks",
                      help="The servers that connect to this one and must know its authority before it changes. Expressways "
                           "always do.")
INFORMATION, SUBJECT_INFORMATION, INSTALLATION, TRUST = (
    "Certificate Information", "Subject Information", "Installation Settings", "Trust Settings")
# Every field, for the online help.
GROUPS = (
    (INFORMATION, (NAME, ENABLED, replace(ISSUER, choices=(*ISSUER.choices, ("1", "each authority of your own"))), DAYS)),
    (SUBJECT_INFORMATION, (COMMON_NAME, NAMES, DISTRIBUTION, KEY, *SUBJECT)),
    (INSTALLATION, (RESTART, RESTART_SERVICES, RESTART_SERVERS, CLIENT_COPY, SERVICES, SLOT)),
    (TRUST, (TRUST_STORES, TRUST_SERVERS)),
)
# What a restart cuts is said before Save.
CUTS = {
    "vos": "The services below restart at once, which may cut calls or logins for a few minutes. Without the check mark, the "
           "certificate is installed and waits for a restart that you do yourself.",
    "expressway": "The Expressway restarts, which cuts the calls and registrations that it carries. Without the check mark, the "
                  "certificate is installed and waits for a restart that you do yourself.",
    "cms": "Each service restarts, which ends its meetings. Without the check mark, the files are made and wait.",
}

COLUMNS = (Column("name", "Name"), Column("server", "Server"), Column("service", "Certificate"), Column("issuer", "Issuer"),
           Column("end", "Expiration"), Column("status", "Status"))


def service_name(service: str) -> str:
    return SERVICE_NAMES.get(service, service)


def new_certificate(server: Server, service: str) -> Certificate:
    """What Add New proposes for this certificate of this server."""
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


def key_of(cert: Certificate) -> str:
    """The certificate that a question names, and no other: the id of a deleted one may be given to a new one."""
    return lists.key_of(cert.id, cert.name, cert.server_id, cert.service, cert.common_name)


def as_field(f: Field, cert: Certificate) -> Any:
    """What the field of a certificate shows."""
    if f is KEY:
        return f"{cert.key_type}-{cert.key_length}"
    return forms.as_text(f, getattr(cert, f.key) or LETS_ENCRYPT if f.key == ISSUER.key else getattr(cert, f.key))


def as_stored(values: Mapping[str, Any]) -> dict[str, Any]:
    """The values of the page as Certificate holds them."""
    out = {key: tuple(value) if isinstance(value, list) else value for key, value in values.items()}
    if "key" in out:
        kind, _, length = out.pop("key").partition("-")
        out.update(key_type=kind, key_length=int(length))
    if "authority_id" in out:
        out["authority_id"] = int(out["authority_id"]) or None
    for key in ("restart_servers", "trust_servers"):
        if key in out:
            out[key] = tuple(sorted(int(id) for id in out[key]))
    return out


class CertificatePages(Shared):
    """(a part of AdminViews)"""

    def certificate_routes(self) -> list[Route]:
        return [
            Route(f"/ui{PATH}", self.certificate_list),
            Route(f"/ui{PATH}/new", self.add_certificate),
            Route(f"/ui{PATH}/new", self.save_new_certificate, methods=["POST"]),
            Route(f"/ui{PATH}/delete", self.delete_certificates, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}", self.certificate),
            Route(f"/ui{PATH}/{{id:int}}/save", self.save_certificate, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.ask_delete_certificate),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.delete_certificate, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/issued/{{issued:int}}.pem", self.certificate_issued),
        ]

    # ----- Find and List --------------------------------------------------------------------------

    def _statuses(self) -> dict[int, Status]:
        """How each certificate is doing, as last read."""
        states, days = self.inventory.states(), self.state.current().renewal.days_before
        return {c.id: status_of(c, states.get(c.id), days) for c in self.inventory.certificates()}

    def _run_buttons(self, cert: Certificate | None = None) -> list[Button]:
        """What starts a run, on one certificate or on all; none of them while one lasts (_run_line() says so)."""
        if self.state.engine.busy:
            return []
        one = {"certificate": str(cert.id)} if cert else {}
        check = Button("Check" if cert else "Check All", "refresh", post="/runs/start", hidden={**one, "kind": history.CHECK})
        if cert is None:
            return [check, Button("Renew What Is Due", "start", post="/runs/start", hidden={"kind": history.RENEWAL})]
        return [check, *(Button(word, icon, post="/runs/start", hidden={**one, "kind": history.RENEWAL, "mode": mode})
                         for word, icon, mode in (("Test Renewal", "test", history.TEST), ("Renew Now", "start", history.FORCE)))]

    async def certificate_list(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        servers = {s.id: s for s in self.inventory.servers()}
        authorities = {a.id: a.name for a in self.inventory.authorities()}
        everything, statuses = self.inventory.certificates(), self._statuses()
        listing = lists.listing(request.query_params, session.lists, "certificates", path=PATH, columns=COLUMNS,
                                search=("name", "server", "service", "issuer", "status"))
        values = {
            "name": lambda c: c.name,
            "server": lambda c: servers[c.server_id].name,
            "service": lambda c: service_name(c.service),
            "issuer": lambda c: authorities.get(c.authority_id, "Let's Encrypt"),
            "end": lambda c: statuses[c.id].cert.not_after if statuses[c.id].cert else "",
            "status": lambda c: statuses[c.id].text,
        }

        def urgency(c: Certificate) -> tuple[bool, bool, str]:  # what needs attention first
            status = statuses[c.id]
            return not status.attention, status.level == OK, status.text.casefold()

        rows = []
        for c in listing.show(everything, values, {"status": urgency}):
            status = statuses[c.id]
            rows.append(ListRow([
                Cell(c.name, to=f"{PATH}/{c.id}"), Cell(values["server"](c), to=f"/servers/{c.server_id}"), values["service"](c),
                values["issuer"](c), self.when(values["end"](c)),
                Cell(status.text, icon=status.level if status.attention else "")], key=key_of(c)))
        attention = sum(status.attention for status in statuses.values())
        notices = [("warning", plural("{n} certificate to look at.", "{n} certificates to look at.", attention).format(
            n=attention))] if attention else []
        notices += [("warning", NOT_SCHEDULED)] if everything and not self.state.current().renewal.enabled else []
        return self.page("ciscoapps/findlist.html", session, title=LIST_TITLE, topic=TOPIC, listing=listing, name="Certificates",
                         object="Certificate", rows=rows, selected=f"{PATH}/delete",
                         empty="No certificate yet: add its server first (Servers > Server).",
                         buttons=[*list_buttons(listing, add=f"{PATH}/new", select=True),
                                  *(self._run_buttons() if everything else [])],
                         messages=listing.result, notices=[*notices, *self._run_line()])

    async def delete_certificates(self, request: Request) -> Response:
        servers = {s.id: s.name for s in self.inventory.servers()}
        return await self._delete_selected(
            request, path=PATH, title=LIST_TITLE, topic=TOPIC, names="Certificates", related=BACK,
            records=lambda: {key_of(c): c for c in self.inventory.certificates()}, columns=("Name", "Server", "Certificate"),
            row=lambda c: (c.name, servers.get(c.server_id, ""), service_name(c.service)), lost=ALL_LOST,
            delete=self._delete_certificate)

    # ----- one certificate ------------------------------------------------------------------------

    def _issuers(self) -> Field:
        """The issuer, with the authorities that there are."""
        return replace(ISSUER, choices=(*ISSUER.choices, *((str(a.id), a.name) for a in self.inventory.authorities())))

    def _certificate_fields(self, server: Server, service: str) -> dict[str, list[Field]]:
        """{the name of a group: its fields} for a certificate of this server."""
        others = tuple((str(s.id), s.name) for s in self.inventory.servers() if s.id != server.id and s.vos)
        trusted_by = [replace(TRUST_SERVERS, choices=others)] if others else []
        groups = {INFORMATION: [NAME, ENABLED, self._issuers(), DAYS], SUBJECT_INFORMATION: [COMMON_NAME, NAMES]}
        subject = groups[SUBJECT_INFORMATION]
        if server.vos:
            subject += [DISTRIBUTION] if service in MULTI_SERVER_SERVICES else []
            groups[INSTALLATION] = [RESTART, RESTART_SERVICES, *([replace(RESTART_SERVERS, choices=others)] if others else [])]
            stores = tuple((store, f"{store}-trust") for store in STORES[server.kind])
            trusted_by.insert(0, replace(TRUST_STORES, choices=stores))
        elif server.expressway:
            subject += [KEY, *(replace(f, required=f.key != "organizational_unit") for f in SUBJECT)]
            groups[INSTALLATION] = [RESTART, CLIENT_COPY]
        else:
            subject += SUBJECT
            groups[INSTALLATION] = [SERVICES, SLOT, RESTART]
        return {**groups, TRUST: trusted_by} if trusted_by else groups

    def _certificate_page(self, session: Session, cert: Certificate, server: Server, status: int = 200, *,
                          typed: Typed | None = None, errors: Mapping[str, str] | None = None,
                          messages: Iterable[tuple[str, str]] = (), digest: str = "") -> Response:
        """The page of a certificate, or of a new one (its id is 0). `typed`: a form that is shown again; `errors`: why it is
        refused."""
        shown, errors = typed.texts if typed is not None else {}, errors or {}
        state = self.inventory.states().get(cert.id) if cert.id else None
        installed = state.installed if state else None
        wanted = self._certificate_fields(server, cert.service)
        if errors and not messages:
            fields = [f for fields in wanted.values() for f in fields]
            messages = [("error", forms.refused(errors, fields, new=not cert.id))]
        cuts = CUTS["vos" if server.vos else "cms" if server.cms else "expressway"]

        def row(f: Field) -> Row:
            button = Button("Use the Names Installed", action="names") if f is NAMES and installed else None
            return Row(f, shown.get(f.key, as_field(f, cert)), errors.get(f.key, ""), button=button,
                       note=cuts if f is RESTART else "")

        rows: dict[str, list[Row | Fact]] = {legend: [row(f) for f in fields] for legend, fields in wanted.items()}
        rows[INFORMATION][:0] = [Fact("Server", f"{server.name} ({server.kind_name})"),
                                 Fact("Certificate", service_name(cert.service))]
        groups = [Group(*group) for group in rows.items()]
        common = {"title": TITLE, "topic": TOPIC, "related": BACK, "messages": messages}
        if not cert.id:
            return self.page("ciscoapps/form.html", session, status, new=True, buttons=[SAVE], save=f"{PATH}/new",
                             hidden={"what": f"{server.id}:{cert.service}"}, groups=groups, **common)
        now = status_of(cert, state, self.state.current().renewal.days_before)
        facts = [Fact("Status", now.text, now.level if now.attention else "")]
        if installed is not None:
            facts += [Fact("Installed", installed.subject), Fact("Issued By", installed.issuer),
                      Fact("Valid", f"{self.when(installed.not_before)} to {self.when(installed.not_after)}"),
                      Fact("Names", ", ".join(installed.names) or "None",
                           more=Cell(LACKS, icon="warning") if {n.lower() for n in cert.all_names} - installed.names_lower else ""),
                      Fact("SHA-256 Fingerprint", installed.sha256, fixed=True)]
        facts += [Fact("Last Read", self.when(state.checked_at))] if state is not None else []
        facts.append(Fact("Modified", self._change(cert.set_at, cert.set_by)))
        path = f"{PATH}/{cert.id}"
        issued = [(self.when(i.at), ISSUERS.get(i.issuer, "Internal authority"), ", ".join(i.names), ISSUED_STATES[i.state],
                   Cell("Download", to=f"{path}/issued/{i.id}.pem", file=True)) for i in self.inventory.issued(cert.id, 20)]
        groups = [Group("Certificate Status", facts), *groups]
        groups += [Group("Certificates Issued", grid=Grid(("Signed On", "Issuer", "Names", "State", "File"), issued))] \
            if issued else []
        return self.page("ciscoapps/form.html", session, status, save=f"{path}/save", groups=groups,
                         buttons=[SAVE, delete(f"{path}/delete"), *self._run_buttons(cert), add_new(f"{PATH}/new")],
                         digest=digest or forms.digest(cert), notices=self._run_line(), **common)

    def _certificate(self, id: int) -> tuple[Certificate | None, Server | None]:
        cert = self.inventory.certificate(id)
        return cert, self.inventory.server(cert.server_id) if cert else None

    def _no_certificate(self, session: Session, id: object) -> Response:
        return self.missing(session, title=TITLE, key=id, topic=TOPIC, related=BACK)

    async def certificate(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        cert, server = self._certificate(request.path_params["id"])
        return self._certificate_page(session, cert, server) if cert else self._no_certificate(session, request.path_params["id"])

    def _not_managed(self) -> Field:
        """The certificates of each server that Cisco CLM does not manage yet."""
        taken = {(c.server_id, c.service) for c in self.inventory.certificates()}
        groups = [(s.name, tuple((f"{s.id}:{service}", f"{s.name}: {service_name(service)}") for service in services_of(s.kind)
                                 if (s.id, service) not in taken)) for s in self.inventory.servers()]
        return Field("what", "Certificate", "choice", tuple(group for group in groups if group[1]), required=True)

    def _chosen(self, what: str) -> tuple[Certificate, Server]:
        id, _, service = what.partition(":")
        server = self.inventory.server(int(id))
        return new_certificate(server, service), server

    async def add_certificate(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        what = self._not_managed()
        common = {"title": "Add a New Certificate", "topic": TOPIC, "related": BACK}
        if not what.choices:
            nothing = "Every certificate of the servers is managed already." if self.inventory.servers() else \
                "Add the server first (Servers > Server)."
            return self.page("ciscoapps/form.html", session, messages=[("info", nothing)], **common)
        typed = forms.read([what], request.query_params)
        if typed.values:
            return self._certificate_page(session, *self._chosen(typed.values["what"]))
        return self._first_page(session, typed, what, path=f"{PATH}/new", legend="Select the certificate to manage", text=[ONCE],
                                **common)

    async def save_new_certificate(self, request: Request) -> Response:
        session, form, refused = await self._posted(request, back=PATH, max_fields=self._most_fields())
        if refused is not None:
            return refused
        typed = forms.read([self._not_managed()], form)  # a hidden field of the page
        if not typed.values:
            session.flash += [("error", why) for why in typed.errors.values()]
            return self._redirect(f"{PATH}/new")
        return self._save_certificate(request, session, form, *self._chosen(typed.values["what"]))

    async def save_certificate(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._posted(request, back=f"{PATH}/{id}", max_fields=self._most_fields())
        if refused is not None:
            return refused
        cert, server = self._certificate(id)
        return self._save_certificate(request, session, form, cert, server) if cert else self._no_certificate(session, id)

    def _most_fields(self) -> int:
        """Of a certificate's form: each server may be ticked twice."""
        return FORM_FIELDS + 2 * len(self.inventory.servers())

    def _save_certificate(self, request: Request, session: Session, form: Any, saved: Certificate, server: Server) -> Response:
        """The buttons of the form: Save, and Use the Names Installed. `saved`: the certificate as it is."""
        take_names = form.get("action") == "names"  # nothing is written: the digest is checked by the next Save
        if saved.id and not take_names and form.get("digest") != forms.digest(saved):
            return self._certificate_page(session, saved, server, 409, messages=[
                ("error", texts.changed_meanwhile("This certificate", saved.set_by or ""))])
        fields = [f for group in self._certificate_fields(server, saved.service).values() for f in group]
        typed = forms.read(fields, form)
        # The first other server may have been added since the page was sent: it had no list of them, and what is saved stays.
        if typed.absent - {RESTART_SERVERS.key, TRUST_SERVERS.key}:
            return self.refusal(request, 400, INCOMPLETE)
        if take_names:
            state = self.inventory.states().get(saved.id)
            if state is not None and state.installed is not None:
                names = state.installed.names
                common = state.installed.common_name or (names[0] if names else "")
                typed.texts.update(common_name=common, names="\n".join(n for n in names if n.lower() != common.lower()))
            return self._certificate_page(session, saved, server, typed=typed, messages=[("warning", NAMES_TAKEN)],
                                          digest=str(form.get("digest") or ""))
        cert = replace(saved, **as_stored(typed.values))
        if server.cms:
            cert = replace(cert, key_type=RSA, key_length=2048)
        problems = check_certificate(cert, {s.id: s for s in self.inventory.servers()},
                                     [a.id for a in self.inventory.authorities()])
        add_problems(typed, fields, {"key" if key == "key_length" else key: why for key, why in problems.items()})
        if typed.errors:
            return self._certificate_page(session, saved, server, 400, typed=typed, errors=typed.errors)
        if cert == saved and saved.id:
            session.flash.append(("info", texts.NO_CHANGE))
            return self._redirect(f"{PATH}/{saved.id}")
        try:
            id = self.inventory.save_certificate(cert, session.userid)
        except InventoryError as exc:
            return self._certificate_page(session, saved, server, 409, typed=typed, errors={"": str(exc)})
        log.info("%s %s the certificate %s (%s %s)", session.userid, "changed" if saved.id else "added", cert.name,
                 server.name, cert.service)
        session.flash += [("info", texts.UPDATED)] if saved.id else [("info", texts.ADDED), ("info", NEXT)]
        return self._redirect(f"{PATH}/{id}")

    async def ask_delete_certificate(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        id = request.path_params["id"]
        cert, server = self._certificate(id)
        if cert is None:
            return self._no_certificate(session, id)
        path = f"{PATH}/{id}"
        return self.question(session, title=TITLE, question=texts.delete_one("Certificate"), button=DELETE,
                             path=f"{path}/delete", back=path, topic=TOPIC, related=BACK, messages=LOST,
                             hidden={"key": key_of(cert)}, legend="Certificate to Delete",
                             facts=[Fact("Name", cert.name), Fact("Server", server.name),
                                    Fact("Certificate", service_name(cert.service))])

    async def delete_certificate(self, request: Request) -> Response:
        id = request.path_params["id"]
        session, form, refused = await self._posted(request, back=PATH)
        if refused is not None:
            return refused
        cert, _server = self._certificate(id)
        if cert is None or form.get("key") != key_of(cert):
            return self._no_certificate(session, id)
        if self.state.engine.busy:
            session.flash.append(("error", RUN_BUSY))
            return self._redirect(f"{PATH}/{id}")
        self._delete_certificate(session, cert)
        session.flash.append(("info", texts.DELETED))
        return self._redirect(PATH)

    def _delete_certificate(self, session: Session, cert: Certificate) -> None:
        self.inventory.delete_certificate(cert.id)
        log.info("%s deleted the certificate %s", session.userid, cert.name)

    async def certificate_issued(self, request: Request) -> Response:
        """One issued through Cisco CLM, with its chain (public data: no private key ever leaves a server)."""
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        id, wanted = request.path_params["id"], request.path_params["issued"]
        found = next((i for i in self.inventory.issued(id) if i.id == wanted), None)
        if found is None:
            return self._no_certificate(session, id)
        return self._download(f"certificate-{id}-{wanted}.pem", found.pem.strip() + "\n" + found.chain)

    def _certificate_summary(self) -> str:
        """The line of the About page."""
        statuses = list(self._statuses().values())
        if not statuses:
            return "none managed yet"
        attention = sum(status.attention for status in statuses)
        ends = [status.cert.not_after for status in statuses if status.cert is not None]
        first = f", the first one expires on {self.when(min(ends))}" if ends else ""
        return f"{len(statuses)} managed, {attention or 'none'} to look at{first}"
