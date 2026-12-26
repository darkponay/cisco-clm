"""Certificates > Certificate Authority, and Certificates > Trusted Authorities.

    GET  /ui/authorities                      Find and List Certificate Authorities: the internal ones (ca.py)
    GET  /ui/authorities/new                  Add New: create one, or bring one from elsewhere; then, with ?how=<way>, a new one
    POST /ui/authorities/new                  its button Save
    GET  /ui/authorities/<id>                 one authority
    POST /ui/authorities/<id>/save
    GET, POST /ui/authorities/<id>/delete     the question, then the deletion
    GET  /ui/authorities/<id>/<root|issuing|chain>.pem   its certificates, for the other systems
    POST /ui/authorities/<id>/rootkey         Download the Root Key
    GET, POST /ui/authorities/<id>/rootkey/delete        the question, then the deletion

    GET  /ui/trust                            what each server's trust stores hold and lack (trust.py)
    GET, POST /ui/trust/new                   an authority to keep, or to remove, everywhere
    GET, POST /ui/trust/<sha256>              the same for one found in a trust store
    GET, POST /ui/trust/<sha256>/delete       Forget the Rule: the question, then the change

The issuing key signs at each renewal and stays in the database. The root key is needed again only to replace the issuing
certificate: Download the Root Key gives it encrypted with a passphrase, then Delete the Root Key takes it off this server.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from ciscoapps_client import Session, forms, lists, texts
from ciscoapps_client.forms import Cell, Fact, Field, Grid, Group, Row, Typed
from ciscoapps_client.lists import Column, ListRow
from ciscoapps_client.pages import SAVE, Button, add_new, delete, list_buttons
from cryptography.hazmat.primitives import serialization
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm import ca, history, trust
from ciscoclm.certinfo import CertInfo, from_pem
from ciscoclm.engine import TRUSTED_CAS, wanted_authorities
from ciscoclm.inventory import NAME_RULE, SUBJECT_RULE, Authority, InventoryError, is_name, is_subject
from ciscoclm.pki import PkiError, load_key
from ciscoclm.web.common import BIG, DELETE, INCOMPLETE, RUN_BUSY, Shared, add_problems, in_use, password_row, sentence

log = logging.getLogger(__name__)

PATH, TRUST_PATH = "/authorities", "/trust"
LIST_TITLE, TITLE, TOPIC = "Find and List Certificate Authorities", "Certificate Authority Configuration", "certificate-authorities"
TRUST_LIST_TITLE, TRUST_TITLE, TRUST_TOPIC = "Trusted Authorities", "Trusted Authority Configuration", "trusted-authorities"
BACK, TRUST_BACK = [("authorities", "Back To Find/List")], [("trust", "Back To Find/List")]
MIN_PASSPHRASE = 12
SHA256_RE = re.compile(r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$")

# What the pages say, besides CUCM's own sentences (ciscoapps_client.texts).
PUBLIC = ("Let's Encrypt is always there: this is for an authority of your own, whose root every phone and computer must be told "
          "to trust.")
LOST = [("warning", "Its private keys are deleted too: without a copy of your own, this authority can never sign again. The "
                    "certificates that it signed stay valid.")]
KEY_LOST = [("warning", "Check first that the file you downloaded opens with its passphrase: without it, this authority ends with "
                        "its issuing certificate.")]
KEEP_THE_KEY = ("Download the root key now and keep it offline, then delete it here: this server needs it only to replace the "
                "issuing certificate.")
KEY_HERE = "On this server: download it, keep it offline, then delete it here"
ENCRYPTED = "The file is encrypted with this passphrase, 12 characters at least: without it, the key is lost."
NOT_AN_AUTHORITY = "This certificate is not a certificate authority's. Nothing was saved."
CISCOS_OWN = "This is one of Cisco's own authorities: phones and servers need it, Cisco CLM never removes it. Nothing was saved."
RULE_NOTE = ("The rule applies at the next “Update Trust Stores”; an authority to keep is also added by each renewal.")
FORGET = "You are about to forget the rule of this authority: it is then left as it is on each server. Continue?"
STORES_NOTE = ("Each renewal adds the authorities that its certificate needs before it installs it. “Update Trust Stores” does it "
               "for every server now, and removes the authorities marked “Remove”.")

NAME = Field("name", "Name", required=True, size=40, longest=64,
             help="The name that Cisco CLM gives to this authority on its pages.")
DAYS = Field("days", "Validity of Its Certificates", "int", required=True, size=6, low=1, high=ca.MAX_DAYS, unit="days",
             help=f"How long the certificates that it signs from now on last, up to {ca.MAX_DAYS} days. Apple's systems accept "
                  f"{ca.DEFAULT_DAYS} at most.")
SUBJECT = (
    Field("organization", "Organization", size=40, longest=64,
          help="Your company, in the subject of both certificates, as the next ones. None of them is required."),
    Field("organizational_unit", "Organizational Unit", size=40, longest=64, help="A department."),
    Field("locality", "Locality", size=40, longest=64, help="The city."),
    Field("province", "State or Province", size=40, longest=64, help="Its name, not abbreviated."),
    Field("country", "Country", size=4, longest=2, after="(two letters)", help="Two letters, like FR."),
)
INFORMATION = "Certificate Authority Information"


@dataclass(frozen=True)
class Way:
    """A way to add an authority."""

    word: str
    groups: tuple[tuple[str, tuple[Field, ...]], ...]


WAYS = {
    "create": Way("Create a new authority", ((INFORMATION, (NAME, DAYS)), ("Root and Issuing Certificate Information", (
        Field("root_name", "Root Common Name", required=True, size=40, longest=64,
              help="The name of the root certificate, like Example Root CA: the one that the other systems must trust."),
        Field("issuing_name", "Issuing Common Name", required=True, size=40, longest=64,
              help="The name of the issuing certificate, like Example Issuing CA: the one that signs the servers' certificates."),
        *SUBJECT)))),
    "import": Way("Bring in an authority made elsewhere", ((INFORMATION, (NAME, DAYS)), (
        "Root and Issuing Certificate Information", (
            Field("root_pem", "Root Certificate", "pem", required=True, help="In PEM format, self-signed."),
            Field("issuing_pem", "Issuing Certificate", "pem", required=True, help="In PEM format, signed by the root."),
            Field("issuing_key", "Issuing Private Key", "secret", required=True,
                  help="In PEM format, not encrypted. It is kept in the database and never shown."))))),
}
HOW = Field("how", "Certificate Authority", "choice", tuple((key, way.word) for key, way in WAYS.items()), required=True)
PASSPHRASE = Field("passphrase", "Passphrase", "password", required=True, size=30, longest=200, note=ENCRYPTED,
                   help="Of your choice, 12 characters at least. The file is encrypted with it: without it, the key is lost.")

KEEP, REMOVE = "keep", "remove"
CA_PEM = Field("pem", "Certificate", "pem", required=True, help="The authority's certificate, in PEM format.")
RULE = Field("rule", "On Every Server", "choice", ((KEEP, "Keep"), (REMOVE, "Remove")),
             help="Keep: added to every trust store that Cisco CLM looks after, for example the authority of a partner. Remove: "
                  "deleted from every trust store of every server at the next Update Trust Stores, for example an authority that "
                  "you retired. One that a certificate in use needs stays, and Cisco's own authorities cannot be marked.")
NOTE = Field("note", "Note", size=60, longest=200, help="Why, for the next administrator.")

COLUMNS = (Column("name", "Name"), Column("root", "Root Certificate"), Column("issuing", "Issuing Certificate"),
           Column("end", "Expiration"), Column("certificates", "Certificates"), Column("root_key", "Root Key", sort=False))
TRUST_COLUMNS = (Column("name", "Common Name"), Column("issuer", "Issuer"), Column("end", "Expiration"),
                 Column("held", "Held By", sort=False), Column("needed", "Needed"), Column("rule", "Rule"))


def key_of(authority: Authority) -> str:
    """The authority that a question names, and no other: the id of a deleted one may be given to a new one."""
    return lists.key_of(authority.id, authority.name, authority.root.sha256, authority.issuing.sha256)


def store_name(store: str) -> str:
    return "Trusted CA certificates" if store == TRUSTED_CAS else f"{store}-trust"


def place(server: str, store: str) -> str:
    return f"{server} ({store_name(store)})"


def name_of(cert: CertInfo) -> str:
    return cert.common_name or cert.subject


def issuer_of(cert: CertInfo) -> str:
    return "Itself" if cert.self_signed else cert.issuer_name


class AuthorityPages(Shared):
    """(a part of AdminViews)"""

    def authority_routes(self) -> list[Route]:
        return [
            Route(f"/ui{PATH}", self.authority_list),
            Route(f"/ui{PATH}/new", self.add_authority),
            Route(f"/ui{PATH}/new", self.save_new_authority, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}", self.authority),
            Route(f"/ui{PATH}/{{id:int}}/save", self.save_authority, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.ask_delete_authority),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.delete_authority, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/rootkey", self.download_root_key, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/rootkey/delete", self.ask_delete_root_key),
            Route(f"/ui{PATH}/{{id:int}}/rootkey/delete", self.delete_root_key, methods=["POST"]),
            Route(f"/ui{PATH}/{{id:int}}/{{which}}.pem", self.authority_pem),
            Route(f"/ui{TRUST_PATH}", self.trust_list),
            Route(f"/ui{TRUST_PATH}/new", self.add_trusted),
            Route(f"/ui{TRUST_PATH}/new", self.save_new_trusted, methods=["POST"]),
            Route(f"/ui{TRUST_PATH}/{{sha256}}", self.trusted),
            Route(f"/ui{TRUST_PATH}/{{sha256}}", self.save_trusted, methods=["POST"]),
            Route(f"/ui{TRUST_PATH}/{{sha256}}/delete", self.ask_forget_trusted),
            Route(f"/ui{TRUST_PATH}/{{sha256}}/delete", self.forget_trusted, methods=["POST"]),
        ]

    # ----- the internal authorities: Find and List ------------------------------------------------

    async def authority_list(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        count: dict[int | None, int] = {}
        for c in self.inventory.certificates():
            count[c.authority_id] = count.get(c.authority_id, 0) + 1
        listing = lists.listing(request.query_params, session.lists, "authorities", path=PATH, columns=COLUMNS,
                                search=("name", "root", "issuing"))
        rows = []
        for a in listing.show(self.inventory.authorities(), {
                "name": lambda a: a.name, "root": lambda a: a.root.common_name, "issuing": lambda a: a.issuing.common_name,
        }, {"end": lambda a: a.issuing.not_after, "certificates": lambda a: count.get(a.id, 0)}):
            here = self.inventory.has_root_key(a.id)
            rows.append(ListRow([
                Cell(a.name, to=f"{PATH}/{a.id}"), a.root.common_name, a.issuing.common_name, self._end(a.issuing, "error"),
                count.get(a.id, 0), Cell("On this server" if here else "Offline", icon="warning" if here else "")]))
        return self.page("ciscoapps/findlist.html", session, title=LIST_TITLE, topic=TOPIC, listing=listing,
                         name="Certificate Authorities", object="Certificate Authority", rows=rows, messages=listing.result,
                         empty="No internal authority. Let's Encrypt needs none.",
                         buttons=list_buttons(listing, add=f"{PATH}/new"))

    def _end(self, cert: CertInfo, icon: str) -> Cell:
        return Cell(self.when(cert.not_after) + (", expired" if cert.expired else ""), icon=icon if cert.expired else "")

    # ----- to add one -----------------------------------------------------------------------------

    async def add_authority(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        typed = forms.read([HOW], request.query_params)
        if typed.values:
            return self._new_authority_page(session, typed.values["how"])
        return self._first_page(session, typed, HOW, title="Add a New Certificate Authority", path=f"{PATH}/new", topic=TOPIC,
                                related=BACK, legend="Select what to do", text=[PUBLIC])

    def _new_authority_page(self, session: Session, how: str, status: int = 200, *, typed: Typed | None = None,
                            messages: Iterable[tuple[str, str]] = (), lost: bool = False) -> Response:
        """`typed`: a form that is shown again, with why it is refused; `lost`: a private key was in it."""
        way = WAYS[how]
        shown, errors = (typed.texts, typed.errors) if typed is not None else ({"days": str(ca.DEFAULT_DAYS)}, {})
        if errors:
            messages = [("error", forms.refused(errors, [f for _legend, fields in way.groups for f in fields], new=True))]

        def row(f: Field) -> Row:
            if f.kind == "secret":
                return password_row(f, errors.get(f.key, ""), "", lost)
            return Row(f, shown.get(f.key, ""), errors.get(f.key, ""))

        return self.page("ciscoapps/form.html", session, status, title=TITLE, topic=TOPIC, related=BACK, new=True,
                         buttons=[SAVE], save=f"{PATH}/new", hidden={"how": how}, messages=messages,
                         groups=[Group(legend, [row(f) for f in fields]) for legend, fields in way.groups])

    async def save_new_authority(self, request: Request) -> Response:
        session, form, refused = await self._posted(request, back=PATH, **BIG)
        if refused is not None:
            return refused
        how = forms.read([HOW], form).values.get("how")  # a hidden field of the page
        if how is None:
            return self._redirect(f"{PATH}/new")
        fields = [f for _legend, group in WAYS[how].groups for f in group]
        typed = forms.read(fields, form)
        if typed.absent:
            return self.refusal(request, 400, INCOMPLETE)
        values, problems = typed.values, {}
        if not is_name(values.get("name", "")):
            problems["name"] = NAME_RULE
        for key in ("root_name", "issuing_name", *(f.key for f in SUBJECT)):
            if values.get(key) and not is_subject(values[key]):
                problems[key] = SUBJECT_RULE
        if values.get("country") and not re.fullmatch(r"[A-Za-z]{2}", values["country"]):
            problems["country"] = "Two letters, like FR."
        add_problems(typed, fields, problems)
        again = {"typed": typed, "lost": bool(form.get("issuing-key"))}
        if typed.errors:
            return self._new_authority_page(session, how, 400, **again)
        root_key = None
        try:
            if how == "create":
                subject = {f.key: values[f.key] for f in SUBJECT}
                root, issuing, key, root_key = await asyncio.to_thread(ca.create, values["root_name"], values["issuing_name"],
                                                                       subject)
            else:
                root, issuing, key = values["root_pem"], values["issuing_pem"], values["issuing_key"]
                found = [from_pem(text)[0] for text in (root, issuing)]
                ca.check(*found, key)
                root, issuing = (c.pem for c in found)
            id = self.inventory.add_authority(Authority(values["name"], root, issuing, values["days"]), key, root_key,
                                              session.userid)
        except (PkiError, ValueError, IndexError, InventoryError) as exc:
            return self._new_authority_page(session, how, 400, messages=[("error", f"{sentence(exc)} Nothing was saved.")], **again)
        log.info("%s added the certificate authority %s (%s)", session.userid, values["name"], how)
        session.flash.append(("info", texts.ADDED))
        if root_key:
            session.flash.append(("warning", KEEP_THE_KEY))
        return self._redirect(f"{PATH}/{id}")

    # ----- one authority --------------------------------------------------------------------------

    def _authority_page(self, session: Session, a: Authority, status: int = 200, *, typed: Typed | None = None,
                        messages: Iterable[tuple[str, str]] = (), key_error: str = "") -> Response:
        """`typed`: a refused form, shown again; `key_error`: why the root key was not given."""
        path, here = f"{PATH}/{a.id}", self.inventory.has_root_key(a.id)
        shown, errors = (typed.texts, typed.errors) if typed is not None else ({}, {})
        if errors or key_error:
            messages = [("error", forms.refused(errors, [DAYS]) if errors else key_error)]

        def certificate(word: str, cert: CertInfo, which: str, use: str) -> Group:
            return Group(f"{word} Certificate Information", [
                Fact("Subject", cert.subject),
                Fact("Valid Until", self.when(cert.not_after) + (", expired" if cert.expired else ""),
                     "error" if cert.expired else ""),
                Fact("SHA-256 Fingerprint", cert.sha256, fixed=True),
                Fact("File", "Download", to=f"{path}/{which}.pem", file=True, more=use)])

        groups = [
            Group("Certificate Authority Status", [
                Fact("Root Key", KEY_HERE if here else "Not on this server", "warning" if here else ""),
                Fact("Modified", self._change(a.set_at, a.set_by))]),
            Group(INFORMATION, [Fact("Name", a.name), Row(DAYS, shown.get("days", a.days), errors.get("days", ""))]),
            certificate("Root", a.root, "root", "For the systems that must trust it."),
            certificate("Issuing", a.issuing, "issuing", "It signs the servers' certificates."),
            Group("Certificates", [Fact("Both Certificates", "Download", to=f"{path}/chain.pem", file=True)],
                  grid=Grid(("Signed by This Authority",), [(Cell(c.name, to=f"/certificates/{c.id}"),) for c in
                                                            self.inventory.certificates() if c.authority_id == a.id],
                            empty="No certificate has this authority as its issuer.")),
        ]
        root_key = Group("Root Key Backup", [
            password_row(PASSPHRASE, key_error, "", False),
            Fact("", button=Button("Download the Root Key", action="download", form="rootkey", file=True)),
            Fact("", button=Button("Delete the Root Key", to=f"{path}/rootkey/delete"))]) if here else None
        return self.page("authority.html", session, status, title=TITLE, topic=TOPIC, related=BACK, save=f"{path}/save",
                         buttons=[SAVE, delete(f"{path}/delete"), add_new(f"{PATH}/new")], digest=forms.digest(a),
                         messages=messages, groups=groups, focus="passphrase" if key_error else None, root_key=root_key,
                         download=f"{path}/rootkey")

    def _no_authority(self, session: Session, id: object) -> Response:
        return self.missing(session, title=TITLE, key=id, topic=TOPIC, related=BACK)

    async def _authority(self, request: Request) -> tuple[Session | None, Authority | None, Response | None]:
        """(the session, the authority of the address, None) of a GET; or (None, None, the response to send instead)."""
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return None, None, refused
        id = request.path_params["id"]
        a = self.inventory.authority(id)
        return (session, a, None) if a else (None, None, self._no_authority(session, id))

    async def _authority_posted(self, request: Request, **limits: Any
                                ) -> tuple[Session | None, Any, Authority | None, Response | None]:
        """... and of a post, with its form."""
        id = request.path_params["id"]
        session, form, refused = await self._posted(request, back=f"{PATH}/{id}", **limits)
        if refused is not None:
            return None, None, None, refused
        a = self.inventory.authority(id)
        return (session, form, a, None) if a else (None, None, None, self._no_authority(session, id))

    async def authority(self, request: Request) -> Response:
        session, a, refused = await self._authority(request)
        return refused if refused is not None else self._authority_page(session, a)

    async def save_authority(self, request: Request) -> Response:
        session, form, a, refused = await self._authority_posted(request)
        if refused is not None:
            return refused
        if form.get("digest") != forms.digest(a):
            return self._authority_page(session, a, 409, messages=[
                ("error", texts.changed_meanwhile("This certificate authority", a.set_by or ""))])
        typed = forms.read([DAYS], form)
        if typed.absent:
            return self.refusal(request, 400, INCOMPLETE)
        if typed.errors:
            return self._authority_page(session, a, 400, typed=typed)
        if typed.values["days"] == a.days:
            session.flash.append(("info", texts.NO_CHANGE))
        else:
            self.inventory.set_authority_days(a.id, typed.values["days"], session.userid)
            session.flash.append(("info", texts.UPDATED))
        return self._redirect(f"{PATH}/{a.id}")

    async def ask_delete_authority(self, request: Request) -> Response:
        session, a, refused = await self._authority(request)
        if refused is not None:
            return refused
        path = f"{PATH}/{a.id}"
        return self.question(session, title=TITLE, question=texts.delete_one("Certificate Authority"), button=DELETE,
                             path=f"{path}/delete", back=path, topic=TOPIC, related=BACK, messages=LOST,
                             hidden={"key": key_of(a)}, legend="Certificate Authority to Delete",
                             facts=[Fact("Name", a.name), Fact("Root Certificate", a.root.subject)])

    async def delete_authority(self, request: Request) -> Response:
        session, form, a, refused = await self._authority_posted(request)
        if refused is not None:
            return refused
        if form.get("key") != key_of(a):
            return self._no_authority(session, a.id)
        if self.state.engine.busy:
            session.flash.append(("error", RUN_BUSY))
            return self._redirect(f"{PATH}/{a.id}")
        try:
            self.inventory.delete_authority(a.id)
        except InventoryError as exc:
            session.flash.append(("error", in_use(a.name, exc)))
            return self._redirect(f"{PATH}/{a.id}")
        log.warning("%s deleted the certificate authority %s and its keys", session.userid, a.name)
        session.flash.append(("info", texts.DELETED))
        return self._redirect(PATH)

    async def authority_pem(self, request: Request) -> Response:
        session, a, refused = await self._authority(request)
        if refused is not None:
            return refused
        pems = {"root": a.root_pem, "issuing": a.issuing_pem, "chain": "\n".join(p.strip() for p in a.chain)}
        which = request.path_params["which"]
        if which not in pems:
            return self._no_authority(session, a.id)
        return self._download(f"authority-{a.id}-{which}.pem", pems[which].strip() + "\n")

    async def download_root_key(self, request: Request) -> Response:
        """The root key, encrypted with the passphrase typed: it never leaves in clear. The page stays open, so its form can
        still be sent afterwards."""
        session, form, a, refused = await self._authority_posted(request, keep_token=True)
        if refused is not None:
            return refused
        key = self.inventory.root_key(a.id)
        if key is None:
            return self._redirect(f"{PATH}/{a.id}")
        typed = forms.read([PASSPHRASE], form)
        if typed.absent:
            return self.refusal(request, 400, INCOMPLETE)
        passphrase = typed.values.get("passphrase", "")
        if not typed.errors and len(passphrase) < MIN_PASSPHRASE:
            typed.errors["passphrase"] = f"Type a passphrase of {MIN_PASSPHRASE} characters at least."
        if typed.errors:
            return self._authority_page(session, a, 400, key_error=typed.errors["passphrase"])
        pem = load_key(key).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.BestAvailableEncryption(passphrase.encode())).decode("ascii")
        log.warning("%s downloaded the root key of %s (encrypted)", session.userid, a.name)
        return self._download(f"authority-{a.id}-root-key.pem", pem)

    async def ask_delete_root_key(self, request: Request) -> Response:
        session, a, refused = await self._authority(request)
        if refused is not None:
            return refused
        path = f"{PATH}/{a.id}"
        if not self.inventory.has_root_key(a.id):
            return self._redirect(path)
        return self.question(session, title=TITLE, question=texts.delete_one("Root Key"),
                             button=Button("Delete the Root Key", "delete"), path=f"{path}/rootkey/delete", back=path,
                             topic=TOPIC, related=BACK, messages=KEY_LOST, hidden={"key": key_of(a)},
                             legend="Root Key to Delete",
                             facts=[Fact("Name", a.name), Fact("Issuing Valid Until", self.when(a.issuing.not_after))])

    async def delete_root_key(self, request: Request) -> Response:
        session, form, a, refused = await self._authority_posted(request)
        if refused is not None:
            return refused
        if form.get("key") != key_of(a):
            return self._no_authority(session, a.id)
        self.inventory.delete_root_key(a.id)
        log.warning("%s deleted the root key of %s", session.userid, a.name)
        session.flash.append(("info", texts.DELETED))
        return self._redirect(f"{PATH}/{a.id}")

    # ----- the servers' trust stores --------------------------------------------------------------

    def _trust_known(self) -> dict[str, tuple[CertInfo, list[str]]]:
        """{fingerprint: (authority, the trust stores that held it when last read)}."""
        servers = {s.id: s.name for s in self.inventory.servers()}
        found: dict[str, tuple[CertInfo, list[str]]] = {}
        for id, store, _at, _problem, certs in self.inventory.trust_stores():
            for cert in certs:
                found.setdefault(cert.sha256, (cert, []))[1].append(place(servers.get(id, "?"), store))
        for cert, *_more in self.inventory.trusted_cas():
            found.setdefault(cert.sha256, (cert, []))
        return found

    def _trust_rules(self) -> dict[str, tuple[str, str, str, str | None]]:
        """{fingerprint: (keep or remove, the note, when it was set, by whom)}."""
        return {cert.sha256: (rule, note, at, by) for cert, rule, note, at, by in self.inventory.trusted_cas()}

    def _trust_changes(self) -> list[tuple[str, str]]:
        """What Update Trust Stores would do, from what was last read."""
        servers = {s.id: s.name for s in self.inventory.servers()}
        held = {(id, store): certs for id, store, _at, _problem, certs in self.inventory.trust_stores()}
        out = []
        for (id, store), wanted in sorted(wanted_authorities(self.inventory).items()):
            lacking = trust.missing(wanted.values(), held.get((id, store), []))
            if lacking:
                out.append((place(servers[id], store), f"to add: {trust.names(lacking)}" if (id, store) in held else
                            "never read: what it lacks is added"))
        known = self._trust_known()
        for cert, rule, *_more in self.inventory.trusted_cas():
            places = known[cert.sha256][1]
            if rule == REMOVE and places:
                out.append((cert.common_name, f"to remove from {', '.join(places)}"))
        return out or [("Changes", "none, from what was last read")]

    def _trust_stores(self) -> Group:
        servers = {s.id: s.name for s in self.inventory.servers()}
        wanted = wanted_authorities(self.inventory)
        read = {(id, store): (at, problem, certs) for id, store, at, problem, certs in self.inventory.trust_stores()}
        rows = []
        for key in sorted({*wanted, *read}, key=lambda k: (servers.get(k[0], "").casefold(), k[1])):
            at, problem, certs = read.get(key, ("", "", []))
            lacking = trust.missing(wanted.get(key, {}).values(), certs)
            state = Cell("Not read yet", icon="info") if not at else Cell(sentence(problem), icon="error") if problem else \
                Cell(f"Lacks {trust.names(lacking)}", icon="warning") if lacking else "Complete"
            rows.append((servers.get(key[0], "?"), store_name(key[1]), len(certs) if at else "", len(wanted.get(key, {})),
                         self.when(at), state))
        return Group("Trust Stores", text=[STORES_NOTE], grid=Grid(
            ("Server", "Trust Store", "Authorities Held", "Needed", "Last Read", "State"), rows,
            empty="No trust store yet: they follow the certificates that you manage."))

    async def trust_list(self, request: Request) -> Response:
        """The trust stores, then the authorities found in them, from what the last run or check read."""
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        rules = self._trust_rules()
        needed = {sha256 for held in wanted_authorities(self.inventory).values() for sha256 in held}
        listing = lists.listing(request.query_params, session.lists, "trust", path=TRUST_PATH, columns=TRUST_COLUMNS,
                                search=("name", "issuer", "held", "rule"), sort="rule")

        def rule(cert: CertInfo) -> str:
            return RULE.offered[rules[cert.sha256][0]] if cert.sha256 in rules else ""

        known = self._trust_known()
        by_name = sorted((cert for cert, _places in known.values()), key=lambda c: (c.sha256 not in needed, name_of(c).casefold()))
        rows = []
        for cert in listing.show(by_name, {
                "name": name_of, "issuer": issuer_of, "held": lambda c: known[c.sha256][1], "rule": rule,
        }, {"end": lambda c: c.not_after, "needed": lambda c: c.sha256 not in needed,
                "rule": lambda c: (c.sha256 not in rules, rule(c))}):
            rows.append(ListRow([
                Cell(name_of(cert), to=f"{TRUST_PATH}/{cert.sha256}"), issuer_of(cert), self._end(cert, "warning"),
                ", ".join(known[cert.sha256][1]), "Yes" if cert.sha256 in needed else "",
                Cell(rule(cert), more=rules[cert.sha256][1]) if cert.sha256 in rules else ""]))
        runs = [] if self.state.engine.busy else [
            Button("Update Trust Stores", "start", post="/runs/start", hidden={"kind": history.TRUST}),
            Button("Read Again", "refresh", post="/runs/start", hidden={"kind": history.CHECK})]
        return self.page("trust.html", session, title=TRUST_LIST_TITLE, topic=TRUST_TOPIC, listing=listing, name="Authorities",
                         object="Authority", rows=rows, stores=self._trust_stores(),
                         empty="The trust stores read hold none." if self.inventory.trust_stores() else
                         "None read yet: “Read Again”.",
                         buttons=[*list_buttons(listing, add=f"{TRUST_PATH}/new"), *runs],
                         messages=listing.result, notices=self._run_line())

    # ----- the rule of one authority --------------------------------------------------------------

    def _trust_page(self, session: Session, cert: CertInfo | None, status: int = 200, *, typed: Typed | None = None,
                    error: str = "") -> Response:
        """The rule of an authority, or of one to paste (`cert` is None). `typed`: a refused form, shown again."""
        rule = self._trust_rules().get(cert.sha256) if cert else None
        shown = {RULE.key: rule[0] if rule else KEEP, NOTE.key: rule[1] if rule else "",
                 **(typed.texts if typed is not None else {})}
        errors = typed.errors if typed is not None else {}
        fields = [*([] if cert else [CA_PEM]), RULE, NOTE]
        groups = [Group("Rule Information", [Row(f, shown.get(f.key, ""), errors.get(f.key, "")) for f in fields],
                        text=[RULE_NOTE])]
        common = {"title": TRUST_TITLE, "topic": TRUST_TOPIC, "related": TRUST_BACK,
                  "messages": [("error", error or forms.refused(errors, fields, new=rule is None))] if error or errors else []}
        if cert is None:
            return self.page("ciscoapps/form.html", session, status, new=True, buttons=[SAVE], save=f"{TRUST_PATH}/new",
                             groups=groups, **common)
        path, places = f"{TRUST_PATH}/{cert.sha256}", self._trust_known().get(cert.sha256, (cert, []))[1]
        facts = [Fact("Rule", f"{'Kept' if rule[0] == KEEP else 'Removed'} everywhere, set on {self._change(*rule[2:])}" if rule
                      else "None: left as it is on each server"),
                 Fact("Held By", ", ".join(places) or "No trust store read so far")]
        information = Group("Certificate Information", [
            Fact("Subject", cert.subject), Fact("Issuer", "Itself" if cert.self_signed else cert.issuer),
            Fact("Valid", f"{self.when(cert.not_before)} to {self.when(cert.not_after)}", "warning" if cert.expired else ""),
            Fact("SHA-256 Fingerprint", cert.sha256, fixed=True)])
        return self.page("ciscoapps/form.html", session, status, save=path, digest=self._trust_digest(cert),
                         groups=[Group("Trusted Authority Status", facts), information, *groups],
                         buttons=[SAVE, *([Button("Forget the Rule", "delete", to=f"{path}/delete")] if rule else []),
                                  add_new(f"{TRUST_PATH}/new")], **common)

    def _trust_digest(self, cert: CertInfo) -> str:
        return forms.digest(cert.sha256, self._trust_rules().get(cert.sha256))

    def _rule_changed(self, session: Session, cert: CertInfo) -> Response:
        by = (self._trust_rules().get(cert.sha256) or ("", "", "", ""))[3]
        return self._trust_page(session, cert, 409, error=texts.changed_meanwhile("This rule", by or ""))

    def _no_trusted(self, session: Session, sha256: str) -> Response:
        return self.missing(session, title=TRUST_TITLE, key=sha256, topic=TRUST_TOPIC, related=TRUST_BACK)

    def _trusted(self, request: Request) -> CertInfo | None:
        sha256 = request.path_params["sha256"]
        return self._trust_known().get(sha256, (None,))[0] if SHA256_RE.match(sha256) else None

    async def add_trusted(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        return refused if refused is not None else self._trust_page(session, None)

    async def trusted(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        cert = self._trusted(request)
        return self._trust_page(session, cert) if cert else self._no_trusted(session, request.path_params["sha256"])

    async def save_new_trusted(self, request: Request) -> Response:
        session, form, refused = await self._posted(request, back=TRUST_PATH, **BIG)
        if refused is not None:
            return refused
        typed = forms.read([CA_PEM, RULE, NOTE], form)
        if typed.absent:
            return self.refusal(request, 400, INCOMPLETE)
        try:
            found = from_pem(typed.values.get("pem", ""))
        except ValueError:
            found = []
        if len(found) != 1 or not found[0].readable:
            add_problems(typed, [CA_PEM], {"pem": "Paste one certificate, the -----BEGIN CERTIFICATE----- and -----END "
                                                  "CERTIFICATE----- lines included."})
        if typed.errors:
            return self._trust_page(session, None, 400, typed=typed)
        return self._save_trusted(session, found[0], typed, None)

    async def save_trusted(self, request: Request) -> Response:
        session, form, refused = await self._posted(request, back=TRUST_PATH)
        if refused is not None:
            return refused
        cert = self._trusted(request)
        if cert is None:
            return self._no_trusted(session, request.path_params["sha256"])
        if form.get("digest") != self._trust_digest(cert):
            return self._rule_changed(session, cert)
        typed = forms.read([RULE, NOTE], form)
        if typed.absent:
            return self.refusal(request, 400, INCOMPLETE)
        if typed.errors:
            return self._trust_page(session, cert, 400, typed=typed)
        return self._save_trusted(session, cert, typed, cert)

    def _save_trusted(self, session: Session, cert: CertInfo, typed: Typed, shown: CertInfo | None) -> Response:
        """`shown`: the certificate of the page that was sent, None for one that was pasted."""
        rule, note = typed.values[RULE.key], typed.values[NOTE.key]
        wrong = NOT_AN_AUTHORITY if not cert.ca else CISCOS_OWN if rule == REMOVE and trust.is_cisco(cert) else ""
        if wrong:
            return self._trust_page(session, shown, 400, typed=typed, error=wrong)
        before = self._trust_rules().get(cert.sha256)
        if before is not None and before[:2] == (rule, note):
            session.flash.append(("info", texts.NO_CHANGE))
            return self._redirect(TRUST_PATH)
        self.inventory.set_trusted_ca(cert, rule, note, session.userid)
        log.info("%s set the authority %s (%s) to %s", session.userid, cert.common_name, cert.sha256, rule)
        session.flash.append(("info", texts.UPDATED if before else texts.ADDED))
        return self._redirect(TRUST_PATH)

    async def ask_forget_trusted(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        cert = self._trusted(request)
        if cert is None:
            return self._no_trusted(session, request.path_params["sha256"])
        path, rule = f"{TRUST_PATH}/{cert.sha256}", self._trust_rules().get(cert.sha256)
        if rule is None:
            return self._redirect(path)
        return self.question(session, title=TRUST_TITLE, question=FORGET, button=Button("Forget the Rule", "delete"),
                             path=f"{path}/delete", back=path, topic=TRUST_TOPIC, related=TRUST_BACK,
                             hidden={"digest": self._trust_digest(cert)}, legend="Rule to Forget", facts=[
                                 Fact("Common Name", name_of(cert)), Fact("On Every Server", RULE.offered[rule[0]]),
                                 *([Fact("Note", rule[1])] if rule[1] else [])])

    async def forget_trusted(self, request: Request) -> Response:
        """Forget the Rule: the authority is left as it is on each server from now on."""
        session, form, refused = await self._posted(request, back=TRUST_PATH)
        if refused is not None:
            return refused
        cert = self._trusted(request)
        if cert is None or cert.sha256 not in self._trust_rules():
            return self._no_trusted(session, request.path_params["sha256"])
        if form.get("digest") != self._trust_digest(cert):  # not the rule that the question named
            return self._rule_changed(session, cert)
        self.inventory.forget_trusted_ca(cert.sha256)
        log.info("%s forgot the rule of the authority %s (%s)", session.userid, cert.common_name, cert.sha256)
        session.flash.append(("info", texts.DELETED))
        return self._redirect(TRUST_PATH)
