"""What Cisco CLM manages, in its database: the servers, their certificates, the internal certificate
authorities, the DNS accounts and Let's Encrypt's accounts.

Each kind has a dataclass, `check()` (what is wrong with one, by field, in the words of its page) and
the Inventory methods that read and write it. Every page goes through the
same checks, so nothing gets into the database that a run could not use.

Passwords, keys and tokens are secrets of the store: they are never in these dataclasses, only in what
secret() returns to the code that sends them.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, fields
from datetime import UTC, datetime, timedelta
from typing import Any

from ciscoclm.certinfo import CertInfo, from_pem
from ciscoclm.config import MAX_DAYS_BEFORE, MAX_PEM
from ciscoclm.net import parse_ip
from ciscoclm.plural import plural
from ciscoclm.store import Store, _now

CUCM, IMP, UNITY, EXPRESSWAY_C, EXPRESSWAY_E, CMS = "cucm", "imp", "unity", "expressway-c", "expressway-e", "cms"
KINDS = {
    CUCM: "Cisco Unified CM",
    IMP: "IM and Presence Service",
    UNITY: "Cisco Unity Connection",
    EXPRESSWAY_C: "Cisco Expressway-C",
    EXPRESSWAY_E: "Cisco Expressway-E",
    CMS: "Cisco Meeting Server",
}
VOS = (CUCM, IMP, UNITY)  # the ones with Cisco Unified OS Administration
EXPRESSWAYS = (EXPRESSWAY_C, EXPRESSWAY_E)

# The certificates of Cisco Unified OS Administration that Cisco CLM renews, by server, with the
# services that must restart to use the new one (Cisco's Security Guide), as a new certificate's page
# proposes them.
TOMCAT_RESTART = ("Cisco Tomcat",)
XMPP_RESTART = ("Cisco XCP Router",)
SERVICES: dict[str, dict[str, tuple[str, ...]]] = {
    CUCM: {
        "tomcat": TOMCAT_RESTART,
        "tomcat-ECDSA": TOMCAT_RESTART,
        "CallManager": ("Cisco CallManager", "Cisco Tftp", "Cisco CTIManager"),
        "CallManager-ECDSA": ("Cisco CallManager", "Cisco Tftp", "Cisco CTIManager"),
        "TVS": ("Cisco Trust Verification Service",),
        "CAPF": ("Cisco Certificate Authority Proxy Function",),
    },
    IMP: {
        "tomcat": TOMCAT_RESTART,
        "tomcat-ECDSA": TOMCAT_RESTART,
        "cup": ("Cisco SIP Proxy", "Cisco Presence Engine"),
        "cup-ECDSA": ("Cisco SIP Proxy", "Cisco Presence Engine"),
        "cup-xmpp": XMPP_RESTART,
        "cup-xmpp-ECDSA": XMPP_RESTART,
        "cup-xmpp-s2s": ("Cisco XCP XMPP Federation Connection Manager",),
        "cup-xmpp-s2s-ECDSA": ("Cisco XCP XMPP Federation Connection Manager",),
    },
    UNITY: {"tomcat": TOMCAT_RESTART, "tomcat-ECDSA": TOMCAT_RESTART},
}
SERVER_SERVICE, CMS_SERVICE = "server", "cms"  # the one certificate of an Expressway, of a Meeting Server
CMS_SERVICES = ("webadmin", "callbridge", "webbridge3")
GUI_SERVICES = ("cup-xmpp", "cup-xmpp-ECDSA", "cup-xmpp-s2s", "cup-xmpp-s2s-ECDSA")
THIS_SERVER, MULTI_SERVER = "this-server", "multi-server"
MULTI_SERVER_SERVICES = ("tomcat", "tomcat-ECDSA", "CallManager", "CallManager-ECDSA", "cup-xmpp", "cup-xmpp-ECDSA",
                         "cup-xmpp-s2s", "cup-xmpp-s2s-ECDSA")
RSA, ECDSA = "RSA", "ECDSA"
KEY_LENGTHS = {RSA: (2048, 3072, 4096), ECDSA: (256, 384, 521)}
RESTART, TRUST = "restart", "trust"

# Secrets' names in the store.
PASSWORD, APP_PASSWORD = "password", "app_password"

_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 ._()-]{0,62}[A-Za-z0-9.)])?$")
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_DOMAIN_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+$")
_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/()-]{0,79}$")
_SLOT_RE = re.compile(r"^[a-z][a-z0-9]{0,30}$")
_HOST_KEY_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
_SUBJECT_RE = re.compile(r"^[^\x00-\x1f\x7f\"\\;:'`$]{0,64}$")

NAME_RULE = "Letters, digits, spaces and . _ - ( ), 64 characters at most, starting with a letter or a digit."
SUBJECT_RULE = "64 characters at most, without quotation marks, “\\”, “;”, “:”, “$” or control characters."


class InventoryError(Exception):
    """Something cannot be written: the message says what, for the page."""


@dataclass(frozen=True)
class Server:
    name: str
    kind: str
    host: str
    username: str
    description: str = ""
    app_username: str = ""
    ssh_port: int = 22
    tls_pem: str = ""
    ssh_host_key: str = ""
    id: int = 0
    set_at: str = ""
    set_by: str | None = None

    @property
    def kind_name(self) -> str:
        return KINDS[self.kind]

    @property
    def vos(self) -> bool:
        return self.kind in VOS

    @property
    def expressway(self) -> bool:
        return self.kind in EXPRESSWAYS

    @property
    def cms(self) -> bool:
        return self.kind == CMS

    @property
    def uses_tls(self) -> bool:
        return self.kind != CMS

    @property
    def uses_ssh(self) -> bool:
        return self.vos or self.cms


@dataclass(frozen=True)
class Certificate:
    name: str
    server_id: int
    service: str
    common_name: str
    authority_id: int | None = None  # None: Let's Encrypt
    enabled: bool = True
    names: tuple[str, ...] = ()
    distribution: str = THIS_SERVER
    key_type: str = RSA
    key_length: int = 4096
    country: str = ""
    province: str = ""
    locality: str = ""
    organization: str = ""
    organizational_unit: str = ""
    days_before: int | None = None
    trust_services: tuple[str, ...] = ()
    restart_services: tuple[str, ...] = ()
    restart: bool = True
    client_copy: bool = False
    cms_services: tuple[str, ...] = ()
    slot: str = ""
    restart_servers: tuple[int, ...] = ()  # server ids, besides server_id
    trust_servers: tuple[int, ...] = ()
    id: int = 0
    set_at: str = ""
    set_by: str | None = None

    @property
    def all_names(self) -> tuple[str, ...]:
        """The common name and the alternative names, each once."""
        out = {n.lower(): n for n in (*([self.common_name] if self.common_name else []), *self.names)}
        return tuple(out.values())


@dataclass(frozen=True)
class CertificateState:
    certificate_id: int
    checked_at: str
    installed: CertInfo | None = None
    served: CertInfo | None = None
    problem: str = ""


@dataclass(frozen=True)
class Authority:
    name: str
    root_pem: str
    issuing_pem: str
    days: int
    id: int = 0
    set_at: str = ""
    set_by: str | None = None

    @property
    def root(self) -> CertInfo:
        return from_pem(self.root_pem)[0]

    @property
    def issuing(self) -> CertInfo:
        return from_pem(self.issuing_pem)[0]

    @property
    def chain(self) -> list[str]:
        """Its two certificates in PEM, the issuing one first."""
        return [self.issuing_pem, self.root_pem]


@dataclass(frozen=True)
class DnsAccount:
    name: str
    provider: str
    settings: Mapping[str, str] = field(default_factory=dict)  # the fields that are not secret
    domains: tuple[str, ...] = ()
    id: int = 0
    set_at: str = ""
    set_by: str | None = None


@dataclass(frozen=True)
class Issued:
    at: str
    certificate_id: int | None
    server_id: int | None
    name: str
    issuer: str
    names: tuple[str, ...]
    pem: str
    chain: str
    state: str
    id: int = 0


ISSUED, INSTALLED, IN_SERVICE = "issued", "installed", "in service"


def lines(text: str) -> tuple[str, ...]:
    """A list as a form or the database holds it: one value per line, each once (without case)."""
    out: dict[str, str] = {}
    for line in text.replace("\r", "\n").split("\n"):
        value = " ".join(line.split())
        if value:
            out.setdefault(value.casefold(), value)
    return tuple(out.values())


def is_domain(name: str) -> bool:
    """A DNS name with at least one dot, "_" allowed, no wildcard."""
    return bool(_DOMAIN_RE.match(name))


def is_certificate_name(name: str) -> bool:
    """What a certificate may name: a DNS name, a wildcard of one, or an IP address."""
    return parse_ip(name) is not None or is_domain(name.removeprefix("*."))


def is_name(text: str) -> bool:
    """What Cisco CLM calls something (NAME_RULE)."""
    return bool(_NAME_RE.match(text))


def is_subject(text: str) -> bool:
    """A part of a certificate's subject (SUBJECT_RULE)."""
    return bool(_SUBJECT_RE.match(text))


def check_server(server: Server) -> dict[str, str]:
    """{field: what is wrong with it}."""
    out = {}
    if not _NAME_RE.match(server.name):
        out["name"] = NAME_RULE
    if server.kind not in KINDS:
        out["kind"] = "Choose the server's product."
    if parse_ip(server.host) is None and not is_domain(server.host):
        out["host"] = "Type the server's full name (FQDN) or its IP address, without https://, port or path."
    if not _ACCOUNT_RE.match(server.username):
        out["username"] = "Type the account's name (letters, digits and . _ @ -)."
    if server.app_username and not _ACCOUNT_RE.match(server.app_username):
        out["app_username"] = "Type the account's name (letters, digits and . _ @ -), or nothing."
    if not 1 <= server.ssh_port <= 65535:
        out["ssh_port"] = "A port number from 1 to 65535."
    if len(server.description) > 128:
        out["description"] = "128 characters at most."
    if server.tls_pem:
        try:
            if len(server.tls_pem) > MAX_PEM or not from_pem(server.tls_pem):
                raise ValueError
        except ValueError:
            out["tls_pem"] = ("Paste one or more certificates in PEM format (-----BEGIN CERTIFICATE----- … -----END "
                              "CERTIFICATE-----).")
    if server.ssh_host_key and not _HOST_KEY_RE.match(server.ssh_host_key):
        out["ssh_host_key"] = "A fingerprint is written like SHA256: followed by 43 characters."
    return out


def check_certificate(cert: Certificate, servers: Mapping[int, Server], authorities: Iterable[int]) -> dict[str, str]:
    """{field: what is wrong with it}, for the servers and authorities there are (by id)."""
    out = {}
    server = servers.get(cert.server_id)
    if not _NAME_RE.match(cert.name):
        out["name"] = NAME_RULE
    if server is None:
        return {**out, "server_id": "Choose a server."}
    if cert.service not in services_of(server.kind):
        out["service"] = "Choose one of this server's certificates."
    if cert.authority_id is not None and cert.authority_id not in set(authorities):
        out["authority_id"] = "Choose Let's Encrypt or one of the certificate authorities."
    if not is_domain(cert.common_name):
        out["common_name"] = "Type a full DNS name, like cucm-pub.example.net."
    bad = [n for n in cert.names if not is_certificate_name(n)]
    if bad:
        out["names"] = f"“{bad[0][:80]}” is not a DNS name."
    elif len(cert.all_names) > 100:
        out["names"] = "100 names at most (Let's Encrypt's limit)."
    elif cert.authority_id is None and any(parse_ip(n) is not None for n in cert.all_names):
        out["names"] = "Let's Encrypt validates names through DNS here: no IP address."
    if cert.key_length not in KEY_LENGTHS.get(cert.key_type, ()):
        out["key_length"] = "Choose one of the lengths offered for this type of key."
    if cert.days_before is not None and not 1 <= cert.days_before <= 3650:
        out["days_before"] = "A number of days, or nothing for the general setting."
    elif cert.days_before is not None and cert.authority_id is None and cert.days_before > MAX_DAYS_BEFORE:
        out["days_before"] = f"{MAX_DAYS_BEFORE} at most for Let's Encrypt, whose certificates last 90 days."
    for key in ("country", "province", "locality", "organization", "organizational_unit"):
        if not _SUBJECT_RE.match(getattr(cert, key)):
            out[key] = SUBJECT_RULE
    if cert.country and not re.fullmatch(r"[A-Za-z]{2}", cert.country):
        out["country"] = "Two letters, like FR."
    if server.expressway:
        for key in ("country", "province", "locality", "organization"):
            if not getattr(cert, key):
                out.setdefault(key, "Expressway requires it in a certificate request.")
    if server.vos:
        for key in ("restart_services", "trust_services"):
            bad = [v for v in getattr(cert, key) if not _SERVICE_RE.match(v)]
            if bad:
                out[key] = f"“{bad[0][:80]}” is not a service name."
        if cert.distribution == MULTI_SERVER and cert.service not in MULTI_SERVER_SERVICES:
            out["distribution"] = "This certificate exists only for one server."
        if any(servers.get(i) is None or not servers[i].vos for i in cert.restart_servers):
            out["restart_servers"] = "Choose servers of the same cluster."
    if server.cms:
        for key in ("province", "locality", "organization", "organizational_unit"):
            if re.search(r"[ ,&|<>()]", getattr(cert, key)):
                out.setdefault(key, "A Meeting Server takes no space, comma, “&” or parenthesis here.")
        if not cert.cms_services or set(cert.cms_services) - set(CMS_SERVICES):
            out["cms_services"] = "Choose at least one service."
        if not _SLOT_RE.match(cert.slot):
            out["slot"] = "Small letters and digits, starting with a letter."
    if any(servers.get(i) is None or servers[i].cms for i in cert.trust_servers):
        out["trust_servers"] = "Choose among the servers offered."
    return out


def services_of(kind: str) -> dict[str, tuple[str, ...]]:
    """The certificates a server of this kind has, each with the services to restart."""
    if kind in EXPRESSWAYS:
        return {SERVER_SERVICE: ()}
    if kind == CMS:
        return {CMS_SERVICE: ()}
    return SERVICES.get(kind, {})


class Inventory:
    """The database's tables of what Cisco CLM manages."""

    def __init__(self, store: Store) -> None:
        self.store = store

    # ----- servers -------------------------------------------------------------------

    def servers(self) -> list[Server]:
        return [_make(Server, row) for row in self.store._read("SELECT * FROM server ORDER BY name")]

    def server(self, id: int) -> Server | None:
        rows = self.store._read("SELECT * FROM server WHERE id = ?", (id,))
        return _make(Server, rows[0]) if rows else None

    def save_server(self, server: Server, by: str | None, secrets: Mapping[str, str] | None = None) -> int:
        """Add (id 0) or change a server, with the passwords to set (PASSWORD, APP_PASSWORD). Returns its id."""
        values = _values(server)
        with self._writing("server", server.name) as db:
            id = _upsert(db, "server", server.id, {**values, "set_at": _now(), "set_by": by})
            for key, value in (secrets or {}).items():
                if value:
                    _set_secret(db, f"server.{id}.{key}", value, by)
        return id

    def delete_server(self, id: int) -> None:
        used = self.store._read(
            "SELECT name FROM certificate WHERE server_id = ? UNION SELECT c.name FROM certificate c JOIN "
            "certificate_server s ON s.certificate_id = c.id WHERE s.server_id = ? ORDER BY 1", (id, id))
        if used:
            names = ", ".join(f"“{r['name']}”" for r in used[:5])
            raise InventoryError(f"This server is used by {_count(used)}: {names}. Change or delete {_them(used)} first.")
        with self.store._write() as db:
            db.execute("DELETE FROM server WHERE id = ?", (id,))
            _delete_secrets(db, f"server.{id}.")

    def server_secret(self, id: int, key: str) -> str | None:
        """A server's password: only for what sends it. Never log or show it."""
        return self.store.secret(f"server.{id}.{key}")

    def server_secret_info(self, id: int, key: str) -> tuple[str, str | None] | None:
        return self.store.secret_info(f"server.{id}.{key}")

    # ----- certificates --------------------------------------------------------------

    def certificates(self) -> list[Certificate]:
        roles: dict[tuple[int, str], list[int]] = {}
        for r in self.store._read("SELECT * FROM certificate_server ORDER BY server_id"):
            roles.setdefault((r["certificate_id"], r["role"]), []).append(r["server_id"])
        return [_make(Certificate, row, restart_servers=tuple(roles.get((row["id"], RESTART), ())),
                      trust_servers=tuple(roles.get((row["id"], TRUST), ())))
                for row in self.store._read("SELECT * FROM certificate ORDER BY name")]

    def certificate(self, id: int) -> Certificate | None:
        return next((c for c in self.certificates() if c.id == id), None)

    def save_certificate(self, cert: Certificate, by: str | None) -> int:
        values = _values(cert)
        with self._writing("certificate", cert.name) as db:
            id = _upsert(db, "certificate", cert.id, {**values, "set_at": _now(), "set_by": by})
            db.execute("DELETE FROM certificate_server WHERE certificate_id = ?", (id,))
            for role, ids in ((RESTART, cert.restart_servers), (TRUST, cert.trust_servers)):
                db.executemany("INSERT INTO certificate_server VALUES (?, ?, ?)",
                               [(id, server, role) for server in dict.fromkeys(ids)])
        return id

    def delete_certificate(self, id: int) -> None:
        with self.store._write() as db:
            db.execute("DELETE FROM certificate WHERE id = ?", (id,))

    def states(self) -> dict[int, CertificateState]:
        return {r["certificate_id"]: CertificateState(r["certificate_id"], r["checked_at"], _one(r["installed_pem"]),
                                                      _one(r["served_pem"]), r["problem"])
                for r in self.store._read("SELECT * FROM certificate_state")}

    def save_state(self, id: int, installed: CertInfo | None, served: CertInfo | None, problem: str = "") -> None:
        """What was read. A failed read keeps the certificates last seen."""
        with self.store._write(bump=False) as db:
            if problem:
                db.execute("INSERT INTO certificate_state (certificate_id, checked_at, problem) VALUES (?, ?, ?) ON "
                           "CONFLICT (certificate_id) DO UPDATE SET checked_at = excluded.checked_at, "
                           "problem = excluded.problem", (id, _now(), problem))
                return
            db.execute("INSERT OR REPLACE INTO certificate_state VALUES (?, ?, ?, ?, '')",
                       (id, _now(), installed.pem if installed else "", served.pem if served else ""))

    # ----- the certificates issued ---------------------------------------------------

    def add_issued(self, issued: Issued) -> int:
        with self.store._write(bump=False) as db:
            return db.execute(
                "INSERT INTO issued (at, certificate_id, server_id, name, issuer, names, pem, chain, state) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (issued.at or _now(), issued.certificate_id, issued.server_id, issued.name, issued.issuer,
                 "\n".join(issued.names), issued.pem, issued.chain, issued.state)).lastrowid

    def set_issued_state(self, id: int, state: str) -> None:
        with self.store._write(bump=False) as db:
            db.execute("UPDATE issued SET state = ? WHERE id = ?", (state, id))

    def issued(self, certificate_id: int | None = None, limit: int = 500) -> list[Issued]:
        """The latest first."""
        where, args = ("WHERE certificate_id = ? ", (certificate_id,)) if certificate_id is not None else ("", ())
        return [_make(Issued, r, names=lines(r["names"])) for r in
                self.store._read(f"SELECT * FROM issued {where}ORDER BY id DESC LIMIT ?", (*args, limit))]

    def identical_issued(self, names: Iterable[str], issuer: str, days: int = 7) -> list[Issued]:
        """The certificates this issuer signed for exactly these names in the last `days` days, the
        oldest first (Let's Encrypt signs at most 5 a week)."""
        since = (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds")
        key = "\n".join(sorted({n.lower() for n in names}))
        return [_make(Issued, r, names=lines(r["names"])) for r in self.store._read(
            "SELECT * FROM issued WHERE issuer = ? AND names = ? AND at > ? ORDER BY at", (issuer, key, since))]

    def server_anchors(self, server: Server) -> tuple[list[str], list[str]]:
        """What identifies a server over TLS (devices/tls.server_context): what an admin set for it, and the
        certificates Cisco CLM installed on it since."""
        since = (datetime.now(UTC) - timedelta(days=400)).isoformat(timespec="seconds")
        # A multi-server certificate is also the one of the other servers it restarts.
        rows = self.store._read(
            "SELECT pem FROM issued WHERE (server_id = ? OR certificate_id IN (SELECT certificate_id FROM "
            "certificate_server WHERE server_id = ? AND role = 'restart')) AND state IN ('installed', 'in service') "
            "AND at > ? ORDER BY id DESC LIMIT 20", (server.id, server.id, since))
        return [server.tls_pem] if server.tls_pem else [], [r["pem"] for r in rows]

    # ----- certificate authorities ---------------------------------------------------

    def authorities(self) -> list[Authority]:
        return [_make(Authority, r) for r in self.store._read("SELECT * FROM authority ORDER BY name")]

    def authority(self, id: int) -> Authority | None:
        rows = self.store._read("SELECT * FROM authority WHERE id = ?", (id,))
        return _make(Authority, rows[0]) if rows else None

    def add_authority(self, authority: Authority, issuing_key: str, root_key: str | None, by: str | None) -> int:
        with self._writing("certificate authority", authority.name) as db:
            id = _upsert(db, "authority", 0, {**_values(authority), "set_at": _now(), "set_by": by})
            _set_secret(db, f"authority.{id}.issuing_key", issuing_key, by)
            if root_key:
                _set_secret(db, f"authority.{id}.root_key", root_key, by)
        return id

    def set_authority_days(self, id: int, days: int, by: str | None) -> None:
        with self.store._write() as db:
            db.execute("UPDATE authority SET days = ?, set_at = ?, set_by = ? WHERE id = ?", (days, _now(), by, id))

    def authority_key(self, id: int) -> str | None:
        """The issuing certificate's private key: only for ca.py. Never log or show it."""
        return self.store.secret(f"authority.{id}.issuing_key")

    def root_key(self, id: int) -> str | None:
        return self.store.secret(f"authority.{id}.root_key")

    def has_root_key(self, id: int) -> bool:
        return self.store.secret_info(f"authority.{id}.root_key") is not None

    def delete_root_key(self, id: int) -> None:
        with self.store._write() as db:
            db.execute("DELETE FROM secret WHERE name = ?", (f"authority.{id}.root_key",))

    def delete_authority(self, id: int) -> None:
        used = self.store._read("SELECT name FROM certificate WHERE authority_id = ? ORDER BY name", (id,))
        if used:
            names = ", ".join(f"“{r['name']}”" for r in used[:5])
            raise InventoryError(f"This authority signs {_count(used)}: {names}. Change {_them(used)} first.")
        with self.store._write() as db:
            db.execute("DELETE FROM authority WHERE id = ?", (id,))
            _delete_secrets(db, f"authority.{id}.")

    # ----- DNS accounts --------------------------------------------------------------

    def dns_accounts(self) -> list[DnsAccount]:
        settings: dict[int, dict[str, str]] = {}
        domains: dict[int, list[str]] = {}
        for r in self.store._read("SELECT * FROM dns_field"):
            settings.setdefault(r["account_id"], {})[r["key"]] = r["value"]
        for r in self.store._read("SELECT * FROM dns_domain ORDER BY domain"):
            domains.setdefault(r["account_id"], []).append(r["domain"])
        return [_make(DnsAccount, r, settings=settings.get(r["id"], {}), domains=tuple(domains.get(r["id"], ())))
                for r in self.store._read("SELECT * FROM dns_account ORDER BY name")]

    def dns_account(self, id: int) -> DnsAccount | None:
        return next((a for a in self.dns_accounts() if a.id == id), None)

    def save_dns_account(self, account: DnsAccount, by: str | None, secrets: Mapping[str, str] | None = None) -> int:
        taken = {d: a.name for a in self.dns_accounts() if a.id != account.id for d in a.domains}
        for domain in account.domains:
            if domain in taken:
                raise InventoryError(f"The domain {domain} already belongs to the DNS account “{taken[domain]}”.")
        with self._writing("DNS account", account.name) as db:
            id = _upsert(db, "dns_account", account.id,
                         {"name": account.name, "provider": account.provider, "set_at": _now(), "set_by": by})
            db.execute("DELETE FROM dns_field WHERE account_id = ?", (id,))
            db.executemany("INSERT INTO dns_field VALUES (?, ?, ?)", [(id, k, v) for k, v in account.settings.items() if v])
            db.execute("DELETE FROM dns_domain WHERE account_id = ?", (id,))
            db.executemany("INSERT INTO dns_domain VALUES (?, ?)", [(d, id) for d in dict.fromkeys(account.domains)])
            for key, value in (secrets or {}).items():
                if value:
                    _set_secret(db, f"dns.{id}.{key}", value, by)
        return id

    def delete_dns_account(self, id: int) -> None:
        with self.store._write() as db:
            db.execute("DELETE FROM dns_account WHERE id = ?", (id,))
            _delete_secrets(db, f"dns.{id}.")

    def dns_secret(self, id: int, key: str) -> str | None:
        return self.store.secret(f"dns.{id}.{key}")

    def dns_secret_info(self, id: int, key: str) -> tuple[str, str | None] | None:
        return self.store.secret_info(f"dns.{id}.{key}")

    # ----- Let's Encrypt's accounts --------------------------------------------------

    def acme_account(self, directory: str) -> tuple[str, str] | None:
        """(the account's URL, its private key in PEM), None if there is none yet."""
        rows = self.store._read("SELECT url FROM acme_account WHERE directory = ?", (directory,))
        key = self.store.secret(f"acme.{directory}.key")
        return (rows[0]["url"] if rows else "", key) if key else None

    def acme_accounts(self) -> dict[str, tuple[str, str, str | None]]:
        """{directory: (URL, set at, set by)}."""
        return {r["directory"]: (r["url"], r["set_at"], r["set_by"])
                for r in self.store._read("SELECT * FROM acme_account")}

    def save_acme_account(self, directory: str, url: str, key_pem: str, by: str | None) -> None:
        with self.store._write() as db:
            db.execute("INSERT OR REPLACE INTO acme_account VALUES (?, ?, ?, ?)", (directory, url, _now(), by))
            _set_secret(db, f"acme.{directory}.key", key_pem, by)

    # ----- CA certificates and trust stores -------------------------------------------

    def trusted_cas(self) -> list[tuple[CertInfo, str, str, str, str | None]]:
        """(certificate, 'keep' or 'remove', note, set at, set by)."""
        return [(from_pem(r["pem"])[0], r["action"], r["note"], r["set_at"], r["set_by"])
                for r in self.store._read("SELECT * FROM trusted_ca ORDER BY set_at")]

    def set_trusted_ca(self, cert: CertInfo, action: str, note: str, by: str | None) -> None:
        with self.store._write() as db:
            db.execute("INSERT OR REPLACE INTO trusted_ca VALUES (?, ?, ?, ?, ?, ?)",
                       (cert.sha256, cert.pem, action, note, _now(), by))

    def forget_trusted_ca(self, sha256: str) -> None:
        with self.store._write() as db:
            db.execute("DELETE FROM trusted_ca WHERE sha256 = ?", (sha256,))

    def trust_stores(self) -> list[tuple[int, str, str, str, list[CertInfo]]]:
        """(server id, store, read at, problem, certificates), as last read."""
        return [(r["server_id"], r["store"], r["read_at"], r["problem"], from_pem(r["pem"]) if r["pem"] else [])
                for r in self.store._read("SELECT * FROM trust_store ORDER BY server_id, store")]

    def save_trust_store(self, server_id: int, store: str, certs: Iterable[CertInfo], problem: str = "") -> None:
        with self.store._write(bump=False) as db:
            db.execute("INSERT OR REPLACE INTO trust_store VALUES (?, ?, ?, ?, ?)",
                       (server_id, store, _now(), problem, "\n".join(c.pem for c in certs)))

    # ----- writing -------------------------------------------------------------------

    @contextmanager
    def _writing(self, what: str, name: str) -> Iterator[sqlite3.Connection]:
        """A write transaction whose refusal of a duplicate is said in the page's words."""
        try:
            with self.store._write() as db:
                yield db
        except sqlite3.IntegrityError as problem:
            text = str(problem)
            if "certificate.server_id" in text:
                raise InventoryError("Another entry already manages this certificate of this server.") from None
            if ".host" in text:
                raise InventoryError("Another server has this address.") from None
            if "UNIQUE" in text:
                raise InventoryError(f"There is already a {what} named “{name}”.") from None
            raise InventoryError(f"The database refused this {what} ({text}).") from None


_LISTS = ("names", "trust_services", "restart_services", "cms_services")
_FLAGS = ("enabled", "restart", "client_copy")


def _make(kind, row: sqlite3.Row, **more):
    """A dataclass from its table's row."""
    known = {f.name for f in fields(kind)}
    values = {k: row[k] for k in row.keys() if k in known}
    for key in _LISTS:
        if key in values:
            values[key] = lines(values[key])
    for key in _FLAGS:
        if key in values:
            values[key] = bool(values[key])
    return kind(**{**values, **more})


def _values(item) -> dict[str, object]:
    """A dataclass as its table's columns, less those written apart."""
    skip = {"id", "set_at", "set_by", "restart_servers", "trust_servers"}
    out = {}
    for f in fields(item):
        if f.name in skip:
            continue
        value = getattr(item, f.name)
        out[f.name] = "\n".join(value) if isinstance(value, tuple) else int(value) if isinstance(value, bool) else value
    return out


def _upsert(db: sqlite3.Connection, table: str, id: int, values: Mapping[str, object]) -> int:
    """INSERT (id 0) or UPDATE. `table` and the columns are this module's own, never a request's."""
    if id:
        sets = ", ".join(f"{k} = ?" for k in values)
        if not db.execute(f"UPDATE {table} SET {sets} WHERE id = ?", (*values.values(), id)).rowcount:
            raise InventoryError("It was deleted meanwhile: nothing was saved.")
        return id
    marks = ", ".join("?" for _ in values)
    return db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({marks})", tuple(values.values())).lastrowid


def _count(certificates: Sequence[Any]) -> str:
    return plural("1 certificate", "{n} certificates", len(certificates)).format(n=len(certificates))


def _them(certificates: Sequence[Any]) -> str:
    return plural("it", "them", len(certificates))


def _set_secret(db: sqlite3.Connection, name: str, value: str, by: str | None) -> None:
    db.execute("INSERT OR REPLACE INTO secret (name, value, set_at, set_by) VALUES (?, ?, ?, ?)", (name, value, _now(), by))


def _delete_secrets(db: sqlite3.Connection, prefix: str) -> None:
    db.execute("DELETE FROM secret WHERE substr(name, 1, ?) = ?", (len(prefix), prefix))


def _one(pem: str) -> CertInfo | None:
    found = from_pem(pem) if pem else []
    return found[0] if found else None
