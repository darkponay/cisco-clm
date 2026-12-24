"""Certificates > Certificate Authority, and Certificates > Trusted Authorities.

    GET  /ui/authorities                       “Find and List Certificate Authorities”: the internal ones (ca.py)
    GET  /ui/authorities/new, POST             “Add New”: create one, or bring one from elsewhere
    GET  /ui/authorities/<id>                  one; POST .../save, .../delete, .../rootkey, .../rootkey/delete
    GET  /ui/authorities/<id>/<root|issuing|chain>.pem   its certificates, for the other systems

    GET  /ui/trust                             what each server's trust stores hold and lack (trust.py)
    GET  /ui/trust/new, POST                   an authority to keep, or to remove, everywhere
    GET  /ui/trust/<sha256>, POST              the same for one found in a trust store

The issuing key signs at each renewal and stays in the database. The root key is needed again only to
replace the issuing certificate: “Download the Root Key” gives it encrypted with a passphrase, then “Delete
the Root Key” takes it off this server.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives import serialization
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm import ca, history, trust
from ciscoclm.certinfo import CertInfo, from_pem
from ciscoclm.engine import TRUSTED_CAS, wanted_authorities
from ciscoclm.inventory import NAME_RULE, SUBJECT_RULE, Authority, InventoryError, is_name, is_subject
from ciscoclm.pki import PkiError, load_key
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
    sentence,
    shown,
)
from ciscoclm.web.fields import Field
from ciscoclm.web.findlist import SEARCH_OPS, matches, text_key
from ciscoclm.web.status import ADD, DELETE, UPDATE, succeeded

if TYPE_CHECKING:
    from ciscoclm.web.sessions import Session

log = logging.getLogger(__name__)

PATH, TRUST_PATH = "/authorities", "/trust"
TITLE, TRUST_TITLE = "Certificate Authority Configuration", "Trusted Authority Configuration"
SMALL = 16 * 1024
MIN_PASSPHRASE = 12
NOT_FOUND = "This certificate authority is not in the database (or no longer is)."
SHA256_RE = re.compile(r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$")

SEARCH = {"name": "Name", "root": "Root Certificate", "issuing": "Issuing Certificate"}
SORTS = {
    "name": lambda r: text_key(r["authority"].name),
    "root": lambda r: text_key(r["root"].common_name),
    "issuing": lambda r: text_key(r["issuing"].common_name),
    "end": lambda r: r["issuing"].not_after,
    "certificates": lambda r: r["certificates"],
}

NAME = Field("name", "Name", "text", "How Cisco CLM calls it on its pages.", "Type a name.", required=True, size=40)
DAYS = Field("days", "Validity of Its Certificates (days)", "int",
             f"How long the certificates it signs last (1 to {ca.MAX_DAYS}). Apple's systems accept {ca.DEFAULT_DAYS} at "
             "most.", f"A number of days from 1 to {ca.MAX_DAYS}.", required=True, size=6)
CREATE = {
    "Certificate Authority": [NAME, DAYS],
    "Its Two Certificates": [
        Field("root_name", "Root Common Name", "text", "The one the other systems must trust.", "Type a name.",
              required=True, size=40, placeholder="Example Root CA"),
        Field("issuing_name", "Issuing Common Name", "text", "The one that signs the servers' certificates.", "Type a name.",
              required=True, size=40, placeholder="Example Issuing CA"),
        Field("organization", "Organization", "text", "", "", size=40),
        Field("organizational_unit", "Organizational Unit", "text", "", "", size=40),
        Field("locality", "Locality", "text", "", "", size=40),
        Field("province", "State or Province", "text", "", "", size=40),
        Field("country", "Country", "text", "Two letters, like FR.", "", size=4)],
}
IMPORT = {
    "Certificate Authority": [NAME, DAYS],
    "Its Two Certificates": [
        Field("root_pem", "Root Certificate", "pem", "In PEM format, self-signed.", "Paste the root certificate.",
              required=True),
        Field("issuing_pem", "Issuing Certificate", "pem", "In PEM format, signed by the root.",
              "Paste the issuing certificate.", required=True),
        Field("issuing_key", "Issuing Private Key", "secret", "In PEM format, not encrypted. Cisco CLM keeps it in its "
                                                              "database and never shows it.", "Paste its private key.",
              required=True)],
}
HOW = {"create": ("Create a new authority", CREATE), "import": ("Bring in an authority made elsewhere", IMPORT)}

KEEP, REMOVE = "keep", "remove"
ACTION = Field("action_", "On Every Server", "choice",
               "Keep: added to every trust store Cisco CLM looks after. Remove: deleted from every trust store of every "
               "server, unless a certificate in use needs it.", "",
               ((KEEP, "Keep"), (REMOVE, "Remove")))
NOTE = Field("note", "Note", "text", "Why, for the next administrator.", "", size=60)
CA_PEM = Field("pem", "Certificate", "pem", "The authority's certificate, in PEM format.", "Paste one certificate.",
               required=True)


class AuthorityPages(EntryPages):
    """(a mixin of AdminViews)"""

    def authority_routes(self) -> list[Route]:
        post = {"methods": ["POST"], "max_body_size": SMALL}
        return [
            Route(f"/ui{PATH}", self.authorities),
            Route(f"/ui{PATH}/new", self.authority_new, methods=["GET", "POST"], max_body_size=ENTRY_BODY),
            Route(f"/ui{PATH}/{{id:int}}", self.authority_page),
            Route(f"/ui{PATH}/{{id:int}}/save", self.authority_save, **post),
            Route(f"/ui{PATH}/{{id:int}}/delete", self.authority_delete, **post),
            Route(f"/ui{PATH}/{{id:int}}/rootkey", self.authority_root_key, **post),
            Route(f"/ui{PATH}/{{id:int}}/rootkey/delete", self.authority_root_key_delete, **post),
            Route(f"/ui{PATH}/{{id:int}}/{{which}}.pem", self.authority_pem),
            Route(f"/ui{TRUST_PATH}", self.trust),
            Route(f"/ui{TRUST_PATH}/new", self.trust_new, methods=["GET", "POST"], max_body_size=ENTRY_BODY),
            Route(f"/ui{TRUST_PATH}/{{sha256}}", self.trust_one, methods=["GET", "POST"], max_body_size=SMALL),
            Route(f"/ui{TRUST_PATH}/{{sha256}}/delete", self.trust_forget, **post),
        ]

    # ----- the internal authorities -------------------------------------------------------------

    async def authorities(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        count: dict[int | None, int] = {}
        for c in self.inventory.certificates():
            count[c.authority_id] = count.get(c.authority_id, 0) + 1
        rows = [{"authority": a, "root": a.root, "issuing": a.issuing, "certificates": count.get(a.id, 0),
                 "root_key": self.inventory.has_root_key(a.id)} for a in self.inventory.authorities()]
        found = findlist.listing(request.query_params, session.lists, "authorities", path=PATH, fields=SEARCH,
                                 default_field="name", sorts=SORTS, default_sort="name")

        def values(row: Mapping[str, Any]) -> list[str]:
            return [row["authority"].name if found.field == "name" else row[found.field].common_name]

        return self._render("authorities.html", session, title="Find and List Certificate Authorities", listing=found,
                            fields=SEARCH, ops=SEARCH_OPS,
                            rows=found.show(rows, lambda r: matches(values(r), found.op, found.query), SORTS))

    async def authority_new(self, request: Request) -> Response:
        post = request.method == "POST"
        if post:
            session, form, refused = await self._entry_form(request, PATH)
        else:
            session, refused = await self._guard(request, post=False)
            form = request.query_params
        if refused is not None:
            return refused
        how = str(form.get("how") or "")
        if how not in HOW:
            return self._choose(session, title="Add a New Certificate Authority", path=f"{PATH}/new", back="authorities",
                                legend="Certificate Authority", label="Select what to do", name="how",
                                groups=[("", [(k, text) for k, (text, _fields) in HOW.items()])],
                                note="Let's Encrypt is always there: this is for an authority of your own, whose root "
                                     "every phone and computer must be told to trust.")
        sections = HOW[how][1]
        if not post:
            return self._authority_form(session, how, {"days": str(ca.DEFAULT_DAYS)})
        values, texts, errors = read([f for group in sections.values() for f in group], form)
        if "name" not in errors and not is_name(values["name"]):
            errors["name"] = NAME_RULE
        if "days" not in errors and not 1 <= values["days"] <= ca.MAX_DAYS:
            errors["days"] = DAYS.error
        for key in ("root_name", "issuing_name", "organization", "organizational_unit", "locality", "province", "country"):
            if values.get(key) and not is_subject(values[key]):
                errors.setdefault(key, SUBJECT_RULE)
        if values.get("country") and not re.fullmatch(r"[A-Za-z]{2}", values["country"]):
            errors["country"] = "Two letters, like FR."
        if errors:
            return self._authority_form(session, how, texts, errors=errors)
        root_key = None
        try:
            if how == "create":
                subject = {k: values[k] for k in ("organization", "organizational_unit", "locality", "province", "country")}
                root, issuing, key, root_key = await asyncio.to_thread(ca.create, values["root_name"],
                                                                       values["issuing_name"], subject)
            else:
                root, issuing, key = values["root_pem"], values["issuing_pem"], values["issuing_key"]
                found = [from_pem(text)[0] for text in (root, issuing)]
                ca.check(*found, key)
                root, issuing = (c.pem for c in found)
            id = self.inventory.add_authority(Authority(values["name"], root, issuing, values["days"]), key, root_key,
                                              session.userid)
        except (PkiError, ValueError, IndexError, InventoryError) as exc:
            return self._authority_form(session, how, texts, status=400, error=f"{sentence(exc)} Nothing was saved.")
        log.info("%s added the certificate authority %s (%s)", session.userid, values["name"], how)
        succeeded(session.flash, ADD)
        if root_key:
            session.flash.append(("warning", "Download the root key now and keep it offline, then delete it here: this server "
                                             "needs it only to replace the issuing certificate."))
        return self._redirect(f"{PATH}/{id}")

    def _authority_form(self, session: Session, how: str, texts: Mapping[str, Any], *, status: int = 200,
                        errors: Mapping[str, str] | None = None, error: str = "") -> Response:
        title, sections = HOW[how]
        return self._entry(
            session, 400 if errors else status, title=TITLE, path=f"{PATH}/new", back="authorities", new=True,
            sections=[Section(legend, [Row(f, texts.get(f.key, ""), (errors or {}).get(f.key, "")) for f in group])
                      for legend, group in sections.items()],
            facts=[("What", title, "")], facts_legend="Certificate Authority", errors=errors, error=error,
            hidden={"how": how})

    def _authority_view(self, session: Session, a: Authority, status: int = 200, *, texts: Mapping[str, Any] | None = None,
                        errors: Mapping[str, str] | None = None, error: str = "") -> Response:
        uses = [c for c in self.inventory.certificates() if c.authority_id == a.id]
        there = self.inventory.has_root_key(a.id)
        facts = [("Name", a.name, "")]
        for label, cert in (("Root", a.root), ("Issuing", a.issuing)):
            facts += [(f"{label} Certificate", cert.subject, ""),
                      (f"{label} Valid Until", self._when(cert.not_after), "error" if cert.expired else ""),
                      (f"{label} SHA-256", cert.sha256, "")]
        facts += [("Root Key", "On this server: download it, keep it offline, then delete it here" if there
                   else "Not on this server", "warning" if there else ""),
                  ("Modified", self._when(a.set_at) + (f" by {a.set_by}" if a.set_by else ""), "")]
        path = f"{PATH}/{a.id}"
        return self._entry(
            session, 400 if errors else status, title=TITLE, path=path, back="authorities",
            sections=[Section("Certificates It Signs", [Row(DAYS, (texts or {}).get("days", str(a.days)),
                                                            (errors or {}).get("days", ""))])],
            facts=facts, facts_legend="Certificate Authority", errors=errors, error=error, digest=revision(a),
            links=[(f"{path}/root.pem", "Root certificate", "for the systems that must trust it"),
                   (f"{path}/issuing.pem", "Issuing certificate", ""), (f"{path}/chain.pem", "Both", ""),
                   *((f"/certificates/{c.id}", c.name, "signed by it") for c in uses)],
            links_legend="Downloads and Certificates", root_key_path=f"{path}/rootkey" if there else "")

    async def _authority_post(self, request: Request) -> tuple[Session | None, Any, Authority | None, Response | None]:
        id = request.path_params["id"]
        session, form, refused = await self._entry_form(request, f"{PATH}/{id}")
        if refused is not None:
            return None, None, None, refused
        a = self.inventory.authority(id)
        if a is None:
            return None, None, None, await self._missing(session, TITLE, "authorities", NOT_FOUND)
        return session, form, a, None

    async def authority_page(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        a = self.inventory.authority(request.path_params["id"])
        if a is None:
            return await self._missing(session, TITLE, "authorities", NOT_FOUND)
        return self._authority_view(session, a)

    async def authority_save(self, request: Request) -> Response:
        session, form, a, refused = await self._authority_post(request)
        if refused is not None:
            return refused
        if form.get("digest") != revision(a):
            return self._authority_view(session, a, 409, error=CHANGED_MEANWHILE.format(by=a.set_by or "another admin"))
        values, texts, errors = read([DAYS], form)
        if not errors and not 1 <= values["days"] <= ca.MAX_DAYS:
            errors["days"] = DAYS.error
        if errors:
            return self._authority_view(session, a, texts=texts, errors=errors)
        self.inventory.set_authority_days(a.id, values["days"], session.userid)
        succeeded(session.flash, UPDATE)
        return self._redirect(f"{PATH}/{a.id}")

    async def authority_delete(self, request: Request) -> Response:
        session, form, a, refused = await self._authority_post(request)
        if refused is not None:
            return refused
        path = f"{PATH}/{a.id}"
        if form.get("confirm") != "1":
            return self._confirm(session, title=TITLE, path=f"{path}/delete", button="Delete", cancel=path,
                                 legend="Certificate Authority to Delete", hidden={"confirm": "1"},
                                 question="You are about to permanently delete this certificate authority and its private "
                                          "keys. They cannot be recovered: without a copy of your own, this authority can "
                                          "never sign again. The certificates it signed stay valid.",
                                 facts=[("Name", a.name, ""), ("Root Certificate", a.root.subject, "")])
        if self.state.engine.busy:
            session.flash.append(("error", RUN_BUSY))
            return self._redirect(path)
        try:
            self.inventory.delete_authority(a.id)
        except InventoryError as exc:
            session.flash.append(("error", str(exc)))
            return self._redirect(path)
        log.warning("%s deleted the certificate authority %s and its keys", session.userid, a.name)
        succeeded(session.flash, DELETE)
        return self._redirect(PATH)

    async def authority_pem(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        a = self.inventory.authority(request.path_params["id"])
        texts = {"root": a.root_pem, "issuing": a.issuing_pem, "chain": "\n".join(p.strip() for p in a.chain)} if a else {}
        which = request.path_params["which"]
        if which not in texts:
            return await self._missing(session, TITLE, "authorities", NOT_FOUND)
        return self._download(f"authority-{a.id}-{which}.pem", texts[which].strip() + "\n")

    async def authority_root_key(self, request: Request) -> Response:
        """The root key, encrypted with the passphrase typed: it never leaves in clear."""
        session, form, a, refused = await self._authority_post(request)
        if refused is not None:
            return refused
        typed, again = str(form.get("passphrase") or ""), str(form.get("again") or "")
        key = self.inventory.root_key(a.id)
        if key is None:
            return self._redirect(f"{PATH}/{a.id}")
        if len(typed) < MIN_PASSPHRASE or typed != again:
            return self._authority_view(session, a, 400, error="The two passphrases are not the same." if typed != again else
                                        f"Type a passphrase of {MIN_PASSPHRASE} characters at least.")
        pem = load_key(key).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.BestAvailableEncryption(typed.encode())).decode("ascii")
        log.warning("%s downloaded the root key of %s (encrypted)", session.userid, a.name)
        return self._download(f"authority-{a.id}-root-key.pem", pem)

    async def authority_root_key_delete(self, request: Request) -> Response:
        session, form, a, refused = await self._authority_post(request)
        if refused is not None:
            return refused
        path = f"{PATH}/{a.id}"
        if form.get("confirm") != "1":
            return self._confirm(session, title=TITLE, path=f"{path}/rootkey/delete", button="Delete the Root Key",
                                 cancel=path, legend="Root Key to Delete", hidden={"confirm": "1"},
                                 question="You are about to permanently delete the root key from this server. Check first that "
                                          "the file you downloaded opens with its passphrase: without it, this authority "
                                          "ends with its issuing certificate.",
                                 facts=[("Name", a.name, ""), ("Issuing Valid Until", self._when(a.issuing.not_after), "")])
        self.inventory.delete_root_key(a.id)
        log.warning("%s deleted the root key of %s", session.userid, a.name)
        succeeded(session.flash, DELETE)
        return self._redirect(path)

    # ----- the servers' trust stores --------------------------------------------------------------

    def _trust_known(self) -> dict[str, tuple[CertInfo, list[str]]]:
        """{fingerprint: (authority, the trust stores that held it when last read)}."""
        servers = {s.id: s.name for s in self.inventory.servers()}
        found: dict[str, tuple[CertInfo, list[str]]] = {}
        for id, store, _at, _problem, certs in self.inventory.trust_stores():
            for cert in certs:
                found.setdefault(cert.sha256, (cert, []))[1].append(_place(servers.get(id, "?"), store))
        for cert, *_more in self.inventory.trusted_cas():
            found.setdefault(cert.sha256, (cert, []))
        return found

    def _trust_changes(self) -> list[tuple[str, str, str]]:
        """What “Update Trust Stores” would do, from what was last read."""
        servers = {s.id: s.name for s in self.inventory.servers()}
        held = {(id, store): certs for id, store, _at, _problem, certs in self.inventory.trust_stores()}
        out = []
        for (id, store), wanted in sorted(wanted_authorities(self.inventory).items()):
            lacking = trust.missing(wanted.values(), held.get((id, store), []))
            if lacking:
                out.append((_place(servers[id], store), f"to add: {trust.names(lacking)}"
                            if (id, store) in held else "never read: what it lacks is added", ""))
        for cert, action, *_more in self.inventory.trusted_cas():
            places = self._trust_known()[cert.sha256][1]
            if action == REMOVE and places:
                out.append((cert.common_name, f"to remove from {', '.join(places)}", ""))
        return out or [("Changes", "none, from what was last read", "")]

    async def trust(self, request: Request) -> Response:
        """“Trusted Authorities”, from what the last run or check read."""
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        servers = {s.id: s.name for s in self.inventory.servers()}
        wanted = wanted_authorities(self.inventory)
        read_ = {(id, store): (at, problem, certs) for id, store, at, problem, certs in self.inventory.trust_stores()}
        stores = []
        for key in sorted({*wanted, *read_}, key=lambda k: (servers.get(k[0], "").casefold(), k[1])):
            at, problem, certs = read_.get(key, ("", "", []))
            lacking = trust.missing(wanted.get(key, {}).values(), certs)
            state = ("Not read yet", "info") if not at else (sentence(problem), "error") if problem else \
                (f"Lacks {trust.names(lacking)}", "warning") if lacking else ("Complete", "")
            stores.append({"server": servers.get(key[0], "?"), "store": _store_name(key[1]), "held": len(certs), "at": at,
                           "wanted": len(wanted.get(key, {})), "state": state[0], "icon": state[1]})
        rules = {c.sha256: (action, note, at, by) for c, action, note, at, by in self.inventory.trusted_cas()}
        needed = {sha256 for held in wanted.values() for sha256 in held}
        rows = [{"cert": cert, "places": places, "rule": rules.get(sha256), "needed": sha256 in needed}
                for sha256, (cert, places) in self._trust_known().items()]
        rows.sort(key=lambda r: (r["rule"] is None, not r["needed"], r["cert"].common_name.casefold()))
        return self._render("trust.html", session, title="Trusted Authorities", stores=stores, rows=rows,
                            kind=history.TRUST, running=self.state.engine.running)

    def _trust_view(self, session: Session, cert: CertInfo | None, *, status: int = 200,
                    texts: Mapping[str, Any] | None = None, errors: Mapping[str, str] | None = None,
                    error: str = "") -> Response:
        rule = next(((a, n, at, by) for c, a, n, at, by in self.inventory.trusted_cas()
                     if cert and c.sha256 == cert.sha256), None)
        shown_ = {"action_": rule[0] if rule else KEEP, "note": rule[1] if rule else "", **(texts or {})}
        facts = []
        if cert is not None:
            places = self._trust_known().get(cert.sha256, (cert, []))[1]
            facts = [("Subject", cert.subject, ""), ("Issuer", "itself" if cert.self_signed else cert.issuer, ""),
                     ("Valid", f"{self._when(cert.not_before)} to {self._when(cert.not_after)}",
                      "warning" if cert.expired else ""), ("SHA-256", cert.sha256, ""),
                     ("Held By", ", ".join(places) or "no trust store read so far", ""),
                     ("Rule", f"{'Kept' if rule[0] == KEEP else 'Removed'} everywhere, set on {self._when(rule[2])}"
                              f"{f' by {rule[3]}' if rule[3] else ''}" if rule else "None: left as it is on each server", "")]
        wanted = [*([CA_PEM] if cert is None else []), ACTION, NOTE]
        return self._entry(
            session, 400 if errors else status, title=TRUST_TITLE,
            path=f"{TRUST_PATH}/new" if cert is None else f"{TRUST_PATH}/{cert.sha256}", back="trust", new=cert is None,
            sections=[Section("Rule", [Row(f, shown(f, shown_.get(f.key, "")), (errors or {}).get(f.key, "")) for f in wanted],
                              note="The rule applies at the next “Update Trust Stores”; an authority to keep is also added by "
                                   "each renewal.")],
            facts=facts, facts_legend="Certificate", errors=errors, error=error, can_delete=rule is not None,
            save_to="" if cert is None else f"{TRUST_PATH}/{cert.sha256}", delete_label="Forget the Rule")

    async def _trust_write(self, session: Session, cert: CertInfo, form) -> Response:
        action = str(form.get(ACTION.name) or "")
        note = " ".join(str(form.get(NOTE.name) or "").split())[:200]
        if action not in (KEEP, REMOVE):
            return self._refuse(400, "Unknown rule.")
        if not cert.ca:
            return self._trust_view(session, cert if form.get("pem") is None else None, status=400,
                                    error="This certificate is not a certificate authority's. Nothing was saved.")
        if action == REMOVE and trust.is_cisco(cert):
            return self._trust_view(session, cert if form.get("pem") is None else None, status=400, error=(
                "This is one of Cisco's own authorities: phones and servers need it, Cisco CLM never removes it. Nothing "
                "was saved."))
        self.inventory.set_trusted_ca(cert, action, note, session.userid)
        log.info("%s set the authority %s (%s) to %s", session.userid, cert.common_name, cert.sha256, action)
        succeeded(session.flash, UPDATE)
        return self._redirect(TRUST_PATH)

    async def trust_new(self, request: Request) -> Response:
        if request.method == "GET":
            session, refused = await self._guard(request, post=False)
            return refused if refused is not None else self._trust_view(session, None)
        session, form, refused = await self._entry_form(request, TRUST_PATH)
        if refused is not None:
            return refused
        _values, texts, errors = read([CA_PEM, ACTION, NOTE], form)
        try:
            found = from_pem(str(form.get("pem") or ""))
        except ValueError:
            found = []
        if len(found) != 1 or not found[0].readable:
            errors["pem"] = "Paste one certificate, the -----BEGIN CERTIFICATE----- and -----END CERTIFICATE----- lines included."
        if errors:
            return self._trust_view(session, None, texts=texts, errors=errors)
        return await self._trust_write(session, found[0], form)

    async def trust_one(self, request: Request) -> Response:
        post = request.method == "POST"
        if post:
            session, form, refused = await self._entry_form(request, TRUST_PATH)
        else:
            session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        sha256 = request.path_params["sha256"]
        found = self._trust_known().get(sha256) if SHA256_RE.match(sha256) else None
        if found is None:
            return await self._missing(session, TRUST_TITLE, "trust", "This authority is in no trust store read so far.")
        return await self._trust_write(session, found[0], form) if post else self._trust_view(session, found[0])

    async def trust_forget(self, request: Request) -> Response:
        """“Forget the Rule”: the authority is left as it is on each server from now on."""
        session, _form, refused = await self._entry_form(request, TRUST_PATH)
        if refused is not None:
            return refused
        self.inventory.forget_trusted_ca(request.path_params["sha256"])
        succeeded(session.flash, DELETE)
        return self._redirect(TRUST_PATH)


def _store_name(store: str) -> str:
    return "Trusted CA certificates" if store == TRUSTED_CAS else f"{store}-trust"


def _place(server: str, store: str) -> str:
    return f"{server} ({_store_name(store)})"


