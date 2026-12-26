"""The runs: what renews the certificates, checks them, and keeps the servers' trusted authorities right.

One run at a time, started by the daily schedule or on a page, in the service itself: closing the browser
does not stop it, and Cisco CLM does not restart during one. What a run does is written in the database as
it goes (history.py).

The order of a renewal run, and why:

1. The authorities first (trust.py): every server trusts the new certificate's issuer before any server
   presents it.
2. Cisco Unified OS servers, one certificate after the other: its request, the signature, the upload, the
   services' restart, and what the server presents then.
3. Expressways: the request and the upload only. They restart together at the end, so that the
   Expressway-C and the Expressway-E drop their traversal zone once.
4. Meeting Servers.
5. The Expressways' restart, waited for until each presents its new certificate.

A certificate that fails does not stop the others. A server that refuses its password is not asked again in
the same run: each refusal counts toward its account's lockout. And a certificate that cannot be read is a
failure, never a reason to renew it.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from ciscoclm import acme, ca, history, notify, pki, trust
from ciscoclm.acme import AcmeError
from ciscoclm.certinfo import CertInfo
from ciscoclm.clients import Clients
from ciscoclm.config import PRODUCTION, STAGING, Config, NotifyConfig
from ciscoclm.devices.cms import choose_slot, ordered, slot_files
from ciscoclm.devices.errors import DeviceAuthError, DeviceError, DeviceUnreachable
from ciscoclm.devices.expressway import Subject
from ciscoclm.dns.lookup import DnsError, caa_problems, check_public
from ciscoclm.dns.providers import ProviderError
from ciscoclm.dns.solver import DnsSolver, closest
from ciscoclm.history import FORCE, NORMAL, TEST, History
from ciscoclm.inventory import (
    CUCM,
    EXPRESSWAYS,
    GUI_SERVICES,
    IMP,
    IN_SERVICE,
    INSTALLED,
    ISSUED,
    MULTI_SERVER,
    UNITY,
    Authority,
    Certificate,
    DnsAccount,
    Inventory,
    Issued,
    Server,
)
from ciscoclm.pki import PkiError, Signed
from ciscoclm.plural import plural
from ciscoclm.store import Store

log = logging.getLogger(__name__)

WEEKLY_LIMIT = 5  # certificates Let's Encrypt signs for exactly the same names in 7 days
CERTIFICATE_SECONDS = 2 * 3600.0  # one certificate, all of it
UPLOAD_CHECKS = 5  # reads of a server that answered an error to an upload it may have done
WEB_BACK_SECONDS = 300.0  # Cisco Tomcat, after its restart
EXPRESSWAY_BACK_SECONDS = 900.0
SCHEDULE_CHECK_SECONDS = 20.0
SCHEDULE_WINDOW = timedelta(minutes=10)
TRUSTED_CAS = "trusted CAs"  # an Expressway's one trust store, as trust_store calls it
# The trust stores where a retired authority is looked for, on a Cisco Unified OS server.
STORES = {
    CUCM: ("tomcat", "CallManager", "CAPF", "TVS", "ipsec"),
    IMP: ("tomcat", "cup", "cup-xmpp", "cup-xmpp-s2s", "ipsec"),
    UNITY: ("tomcat", "ipsec"),
}
# Where a server that must trust another one's issuer (Certificate.trust_servers) keeps it.
PEER_STORE = {CUCM: "CallManager", IMP: "cup", UNITY: "tomcat"}
DESCRIPTION = "Managed by Cisco CLM"

# What a run turns into one certificate's failure: said in the run, and the next one goes on.
_EXPECTED = (DeviceError, AcmeError, DnsError, ProviderError, PkiError)


class EngineError(Exception):
    """A step cannot be done: one English sentence for the run's page."""


class Busy(Exception):
    """A run is in progress already."""


def lacking(c: Certificate, installed: CertInfo) -> list[str]:
    """The names set for this certificate that the one installed does not have. None for those whose request
    the server fills in by itself."""
    return [] if c.service in GUI_SERVICES else sorted({n.lower() for n in c.all_names} - installed.names_lower)


def seen_outside(names: Iterable[str], accounts: Sequence[DnsAccount]) -> list[str]:
    """The names whose records only the public DNS shows. Not those of an account that writes to a DNS server of
    one's own (RFC 2136): it may well have an internal address, and send its zone to public ones."""
    providers = {a.id: a.provider for a in accounts}
    domains = {d: a.id for a in accounts for d in a.domains}
    return [n for n in names if providers.get(closest(n.removeprefix("*."), domains)) != "rfc2136"]


Wanted = dict[tuple[int, str], dict[str, CertInfo]]


def wanted_authorities(inventory: Inventory) -> Wanted:
    """{(server, its trust store): {fingerprint: authority}}: what each store must hold, from the
    certificates managed. The Trust page and the runs both start from this.

    Expressways hold every authority in use: they check their peers with their own list only."""
    servers = {s.id: s for s in inventory.servers()}
    authorities = {a.id: a for a in inventory.authorities()}
    certificates = [c for c in inventory.certificates() if c.enabled and c.server_id in servers]
    known = inventory.trusted_cas()
    keep = [cert for cert, action, *_more in known if action == "keep"]
    retired = {cert.sha256 for cert, action, *_more in known if action == "remove"}
    public = [a.cert for a in trust.lets_encrypt()]
    public_vos = [a.cert for a in trust.lets_encrypt() if a.vos]
    out: Wanted = {}

    def add(server: Server, store: str, certs: Iterable[CertInfo]) -> None:
        held = out.setdefault((server.id, store), {})
        held.update({c.sha256: c for c in certs})

    for c in certificates:
        server, authority = servers[c.server_id], authorities.get(c.authority_id or 0)
        own = [authority.issuing, authority.root] if authority else []
        if server.vos:
            for store in c.trust_services or (c.service.removesuffix("-ECDSA"),):
                add(server, store, own or public_vos)
                add(server, store, keep)
        for id in c.trust_servers:
            peer = servers.get(id)
            if peer is not None and peer.vos:
                add(peer, PEER_STORE[peer.kind], own or public_vos)
        for peer in servers.values():
            if peer.expressway:
                add(peer, TRUSTED_CAS, own or public)
                add(peer, TRUSTED_CAS, keep)
    live = {x.sha256 for a in authorities.values() for x in (a.root, a.issuing)
            if any(c.authority_id == a.id for c in certificates)}
    for held in out.values():
        for sha256 in retired - live:
            held.pop(sha256, None)
    return out


def right_issuer(cert: CertInfo, authority: Authority | None) -> bool:
    return pki.signed_by(cert, authority.issuing) if authority else trust.is_lets_encrypt(cert)


def local_day(iso: str, zone: ZoneInfo | None) -> str:
    """The day of a certificate's date, as the pages show it."""
    return datetime.fromisoformat(iso).astimezone(zone).strftime("%Y-%m-%d")


class Engine:
    """Starts the runs. `current` gives the configuration in force; `installed` is told of each certificate
    put on a server (server.State: Cisco CLM's own connection to CUCM must accept it)."""

    def __init__(self, store: Store, current: Callable[[], Config], *,
                 clients: Callable[[Inventory], Clients] = Clients,
                 installed: Callable[[Server, Certificate, CertInfo], None] = lambda *_: None,
                 sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
                 send: Callable[..., None] = notify.send,
                 mail: Callable[[], tuple[NotifyConfig, str]] | None = None) -> None:
        self.store = store
        self.inventory = Inventory(store)
        self.history = History(store)
        self.current = current
        self.clients = clients
        self.on_installed = installed
        self.sleep = sleep
        self.send = send
        # The mail settings and the password that go together (server.State.mail). Without them: no password.
        self.mail = mail or (lambda: (self.current().notify, ""))
        self._task: asyncio.Task[None] | None = None
        self.running: int | None = None  # the id of the run in progress

    @property
    def busy(self) -> bool:
        return self._task is not None and not self._task.done()

    def start(self, kind: str, mode: str = NORMAL, certificates: Sequence[int] | None = None, scope: str = "",
              by: str | None = None) -> int:
        """Start a run and return its id. `certificates`: these ones only (None: all that are enabled)."""
        if self.busy:
            raise Busy
        cfg = self.current()
        id = self.history.start(kind, mode, scope, by)
        self.running = id
        work = _Run(self, id, cfg, kind, mode, None if certificates is None else tuple(certificates))
        self._task = asyncio.create_task(self._follow(work), name=f"run {id}")
        log.info("run %d started: %s, %s%s, by %s", id, kind, mode, f", {scope}" if scope else "", by or "the schedule")
        return id

    async def _follow(self, work: _Run) -> None:
        outcome = history.INTERRUPTED
        try:
            await work.go()
            outcome = history.FAILURE if work.errors else history.WARNING if work.warnings else history.SUCCESS
        except Exception:
            log.exception("run %d failed", work.id)
            work.say("error", "", "Cisco CLM met an unexpected error and stopped this run: see its log (journalctl -u "
                                  "cisco-clm)")
            outcome = history.FAILURE
        finally:
            await work.aclose()
            self.history.end(work.id, outcome)
            self.running = None
        log.info("run %d ended: %s", work.id, outcome)
        await self._tell(work)

    async def _tell(self, work: _Run) -> None:
        run = self.history.run(work.id)
        if run is None:
            return
        try:
            # As saved now, not when the run started: the server and its password may have changed meanwhile.
            cfg, password = self.mail()
            if not notify.wanted(cfg, run):
                return
            message = notify.compose(cfg, run, self.history.events(run.id), work.cfg.web.admin_base_url)
            await asyncio.to_thread(self.send, cfg, password, message)
            self.history.event(run.id, "info", "", f"Email sent to {', '.join(cfg.recipients)}")
        except notify.NotifyError as exc:
            log.warning("no email sent for run %d: %s", run.id, exc)
            self.history.event(run.id, "warning", "", f"No email sent: {exc}")

    async def wait(self) -> None:
        """Until the run in progress ends (tests, the command line)."""
        if self._task is not None:
            await asyncio.wait({self._task})

    async def stop(self) -> None:
        """The service stops: a run in progress is cut and shown as interrupted."""
        if self.busy:
            self._task.cancel()
            await asyncio.wait({self._task}, timeout=15)

    # ----- the daily schedule ------------------------------------------------------------

    async def schedule(self) -> None:
        """Start the daily run at its time. A time missed (the server was off) is not made up for later in the
        day, when a restart of services would disturb: the next day's run does the same work, and a renewal
        has weeks of margin."""
        while True:
            await self.sleep(SCHEDULE_CHECK_SECONDS)
            try:
                if self.time_to_run(datetime.now(UTC)):
                    self.start(history.RENEWAL)
            except Exception:
                log.exception("the daily run could not start")

    def time_to_run(self, now: datetime) -> bool:
        cfg = self.current()
        if self.busy or not cfg.renewal.enabled:
            return False
        zone = ZoneInfo(cfg.timezone) if cfg.timezone else None
        hour, minute = map(int, cfg.renewal.time.split(":"))
        time = now.astimezone(zone).replace(hour=hour, minute=minute, second=0, microsecond=0)
        if not time <= now < time + SCHEDULE_WINDOW:
            return False
        last = self.history.last_scheduled()
        if last is not None and datetime.fromisoformat(last) >= time:
            return False
        return any(c.enabled for c in self.inventory.certificates())


class _Run:
    """One run, from its first event to its last."""

    def __init__(self, engine: Engine, id: int, cfg: Config, kind: str, mode: str, only: tuple[int, ...] | None) -> None:
        self.engine, self.id, self.cfg, self.kind, self.mode = engine, id, cfg, kind, mode
        self.inventory, self.history = engine.inventory, engine.history
        self.clients = engine.clients(engine.inventory)
        self.zone = ZoneInfo(cfg.timezone) if cfg.timezone else None
        self.servers: Mapping[int, Server] = {s.id: s for s in self.inventory.servers()}
        self.authorities: Mapping[int, Authority] = {a.id: a for a in self.inventory.authorities()}
        everything = self.inventory.certificates()
        self.certificates = [c for c in everything if (c.enabled if only is None else c.id in only)]
        self.whole = only is None
        self.errors = self.warnings = 0
        self._refused: dict[tuple[int, str], str] = {}
        self._present: dict[tuple[int, str], dict[str, CertInfo]] = {}  # the trust stores read in this run
        self._acme: acme.AcmeClient | None = None
        self._acme_problem = ""
        self._restarting: list[tuple[Certificate, Server, CertInfo, int | None]] = []

    # ----- saying what happens ------------------------------------------------------------

    def say(self, level: str, subject: str, text: str) -> None:
        if level == "error":
            self.errors += 1
        elif level == "warning":
            self.warnings += 1
        log.log({"error": logging.ERROR, "warning": logging.WARNING}.get(level, logging.INFO), "run %d: %s%s", self.id,
                f"{subject}: " if subject else "", text)
        self.history.event(self.id, level, subject, text)

    def _teller(self, subject: str) -> acme.Say:
        """`say` for what runs in a thread, or knows only its own step."""
        loop, thread = asyncio.get_running_loop(), threading.get_ident()

        def say(text: str) -> None:
            if threading.get_ident() == thread:
                self.say("info", subject, text)
            else:
                loop.call_soon_threadsafe(self.say, "info", subject, text)

        return say

    def fail(self, subject: str, exc: Exception) -> None:
        self.say("error", subject, _sentence(exc))
        self.history.result(self.id, subject, history.FAILED, _sentence(exc))

    @contextmanager
    def _asking(self, server: Server, account: str = "platform") -> Iterator[None]:
        """Around everything sent to a server with one of its accounts: once it refused the account, nothing
        more is sent with it in this run."""
        key = (server.id, account)
        if key in self._refused:
            raise DeviceAuthError(f"{server.name} refused its account earlier in this run: not asked again")
        try:
            yield
        except DeviceAuthError as exc:
            self._refused[key] = str(exc)
            raise

    # ----- the run --------------------------------------------------------------------------

    async def go(self) -> None:
        if self.kind == history.CHECK:
            await self._check()
        elif self.kind == history.TRUST:
            await self._trust_run()
        else:
            await self._renew()

    async def aclose(self) -> None:
        if self._acme is not None:
            await self._acme.aclose()

    async def _renew(self) -> None:
        if not self.certificates:
            self.say("warning", "", "There is no certificate to renew: add one on Certificates > Certificate")
            return
        if self.mode != TEST:
            await self._trust(self._concerned(), retire=False)
        order = {**dict.fromkeys(EXPRESSWAYS, 1), "cms": 2}
        for c in sorted(self.certificates, key=lambda c: order.get(self.servers[c.server_id].kind, 0)):
            await self._one(c)
        await self._restart_expressways()

    def _concerned(self) -> set[int] | None:
        """The servers whose trust a run on a few certificates looks after (None: all of them). The
        Expressways check every server's certificate, so they always are."""
        if self.whole:
            return None
        ids = {i for c in self.certificates for i in (c.server_id, *c.trust_servers)}
        return ids | {s.id for s in self.servers.values() if s.expressway}

    async def _one(self, c: Certificate) -> None:
        server = self.servers[c.server_id]
        steps = self._expressway if server.expressway else self._cms if server.cms else self._vos
        try:
            async with asyncio.timeout(CERTIFICATE_SECONDS):
                await steps(c, server)
        except TimeoutError:
            self.fail(c.name, EngineError(f"given up after {CERTIFICATE_SECONDS / 3600:.0f} hours"))
        except (*_EXPECTED, EngineError) as exc:
            self.fail(c.name, exc)
        except Exception:
            log.exception("run %d: %s", self.id, c.name)
            self.fail(c.name, EngineError("Cisco CLM met an unexpected error: see its log (journalctl -u cisco-clm)"))

    # ----- is it due? -----------------------------------------------------------------------

    def _authority(self, c: Certificate) -> Authority | None:
        if c.authority_id is None:
            return None
        if c.authority_id not in self.authorities:
            raise EngineError("its certificate authority no longer exists")
        return self.authorities[c.authority_id]

    def _due(self, c: Certificate, installed: CertInfo | None) -> str:
        """Why this certificate must be renewed, "" when it need not be."""
        if installed is None:
            return "there is no certificate"
        if not installed.readable:
            raise EngineError("the certificate installed is not readable: Cisco CLM does not know whether to renew it "
                              "(“Renew Now” replaces it)")
        authority = self._authority(c)
        if not right_issuer(installed, authority):
            wanted = authority.name if authority else "Let's Encrypt"
            return f"its issuer is {installed.issuer_name or installed.issuer}, not {wanted}"
        days = c.days_before or self.cfg.renewal.days_before
        if installed.expires_within(timedelta(days=days)):
            return f"it expires on {local_day(installed.not_after, self.zone)}, in " + plural(
                "{n} day", "{n} days", installed.days_left).format(n=installed.days_left)
        missing = lacking(c, installed)
        last = next(iter(self.inventory.issued(c.id, 1)), None)
        # Only for a name added since the last certificate made here: a server may leave one out by itself, and it
        # would then be renewed every day. One made elsewhere is good as it is: it is no reason to restart services.
        if missing and last is not None and last.at < c.set_at:
            return f"it does not have the name {missing[0]}"
        return ""

    def _valid(self, c: Certificate, cert: CertInfo) -> None:
        until = f"valid until {local_day(cert.not_after, self.zone)} ({cert.days_left} days)"
        if missing := lacking(c, cert):
            until += f", without the name {', '.join(missing)}"
        self.say("ok", c.name, f"{until[0].upper()}{until[1:]}: nothing to do")
        self.history.result(self.id, c.name, history.VALID, until)

    def _decide(self, c: Certificate, installed: CertInfo | None) -> str:
        """The reason to go on, "" to leave this certificate alone."""
        if self.mode == TEST:
            return "test: everything but the certificate's installation"
        if self.mode == FORCE:
            return "asked for on its page"
        return self._due(c, installed)

    # ----- a signature ------------------------------------------------------------------------

    @property
    def _staging(self) -> bool:
        return self.cfg.acme.directory == STAGING

    def _only_tested(self, c: Certificate) -> bool:
        """A test, or Let's Encrypt's staging service, whose certificates no one must ever get installed."""
        return self.mode == TEST or (c.authority_id is None and self._staging)

    def _check_names(self, c: Certificate, csr: str) -> tuple[str, ...]:
        names = pki.request_names(pki.load_request(csr))
        left_out = sorted({n.lower() for n in c.all_names} - set(names))
        if left_out and c.service not in GUI_SERVICES:
            raise EngineError(f"the server left {', '.join(left_out)} out of its request")
        self.say("info", c.name, f"Certificate request for {', '.join(names)}")
        return names

    def _reusable(self, c: Certificate, csr: str | None = None) -> tuple[Issued, Signed] | None:
        """The last certificate issued for this one, if it never got installed and still would do: signed for
        this very request (`csr`), or whatever its request was (None)."""
        last = next(iter(self.inventory.issued(c.id, 1)), None)
        if last is None or last.state != ISSUED or last.issuer != self._issuer_code(c):
            return None
        signed = pki.split_chain(f"{last.pem}\n{last.chain}")
        days = c.days_before or self.cfg.renewal.days_before
        if signed.leaf.expires_within(timedelta(days=days)) or lacking(c, signed.leaf):
            return None
        if csr is not None and not pki.same_key(pki.load_request(csr), signed.leaf):
            return None
        return last, signed

    def _issuer_code(self, c: Certificate) -> str:
        return f"authority:{c.authority_id}" if c.authority_id is not None else PRODUCTION

    async def _sign(self, c: Certificate, csr: str) -> tuple[int, Signed]:
        """The certificate for this request: (its row among the certificates issued, it)."""
        names = self._check_names(c, csr)
        authority = self._authority(c)
        if authority is not None:
            key = self.inventory.authority_key(authority.id)
            if not key:
                raise EngineError(f"the private key of {authority.name} is missing")
            signed = await asyncio.to_thread(ca.sign_request, csr, authority.root, authority.issuing, key, authority.days)
        else:
            self._weekly_limit(names)
            client, solver = await self._lets_encrypt(c, names)
            try:
                signed = await client.obtain(csr, solver, self._teller(c.name), self.cfg.acme.preferred_chain)
            finally:
                await _close_all(solver.providers)
            if not trust.is_lets_encrypt(signed.leaf):
                raise EngineError(f"Let's Encrypt's certificate comes from an unknown issuer ({signed.leaf.issuer})")
        id = self.inventory.add_issued(Issued(
            "", c.id, c.server_id, c.name, self._issuer_code(c), tuple(sorted({n.lower() for n in names})), signed.leaf.pem,
            "".join(signed.chain_pems), ISSUED))
        self.say("ok", c.name, f"Signed by {signed.leaf.issuer_name}, valid until "
                               f"{local_day(signed.leaf.not_after, self.zone)}")
        if not pki.same_key(pki.load_request(csr), signed.leaf):
            raise EngineError("the certificate received is not for the key of this request")
        if authority is None:
            self._learn(signed)
        return id, signed

    async def _try_sign(self, c: Certificate, csr: str) -> None:
        """All that can be tried without a real certificate."""
        names = self._check_names(c, csr)
        authority = self._authority(c)
        if authority is not None:
            key = self.inventory.authority_key(authority.id) or ""
            await asyncio.to_thread(ca.sign_request, csr, authority.root, authority.issuing, key, authority.days)
            done = f"{authority.name} can sign it"
        else:
            client, solver = await self._lets_encrypt(c, names)
            try:
                if self._staging:
                    await client.obtain(csr, solver, self._teller(c.name))
                    done = "Let's Encrypt's staging service signed it (such a certificate is never installed)"
                else:
                    await client.validate(csr, solver, self._teller(c.name))
                    done = "Let's Encrypt validated every name"
            finally:
                await _close_all(solver.providers)
        self.say("ok", c.name, f"{done}: nothing was installed")
        self.history.result(self.id, c.name, history.TESTED, done)
        if self.mode != TEST:
            self.say("warning", c.name, "Let's Encrypt Settings choose the staging service: choose the production one to "
                                        "renew this certificate")

    def _weekly_limit(self, names: Iterable[str]) -> None:
        same = self.inventory.identical_issued(names, PRODUCTION)
        if len(same) >= WEEKLY_LIMIT:
            again = datetime.fromisoformat(same[-WEEKLY_LIMIT].at) + timedelta(days=7)
            raise EngineError(f"Let's Encrypt signs at most {WEEKLY_LIMIT} certificates a week for the same names, and "
                              f"{len(same)} were: not asked again before {again.astimezone(self.zone):%Y-%m-%d %H:%M}")

    async def _lets_encrypt(self, c: Certificate, names: Sequence[str]) -> tuple[acme.AcmeClient, _Solver]:
        client = await self._acme_client()
        lookup = self.clients.lookup(self.cfg.acme.dns_servers)
        await check_public(lookup, seen_outside(names, self.inventory.dns_accounts()))
        # The staging service checks the CAA records with its own account's address: only the real one's count.
        if not self._staging:
            problems = await caa_problems(lookup, names, client.account)
            if problems:
                raise AcmeError("; ".join(problems), "caa")
        accounts = {a.id: a for a in self.inventory.dns_accounts()}
        domains = {d: a.id for a in accounts.values() for d in a.domains}
        providers = _Providers(self.clients, accounts)
        return client, _Solver(lookup, domains, providers, self._teller(c.name), seconds=self.cfg.acme.propagation_seconds,
                               sleep=self.engine.sleep)

    async def _acme_client(self) -> acme.AcmeClient:
        """Let's Encrypt, with its account (created the first time). A failure here is every public
        certificate's, asked for once."""
        if self._acme_problem:
            raise AcmeError(self._acme_problem)
        if self._acme is None:
            try:
                self._acme = await open_account(self.inventory, self.clients, self.cfg)
            except (AcmeError, PkiError) as exc:
                self._acme_problem = str(exc)
                raise
        return self._acme

    def _learn(self, signed: Signed) -> None:
        """An authority of Let's Encrypt not seen before reaches every server from now on."""
        known = [cert for cert, *_more in self.inventory.trusted_cas()]
        for cert in trust.unknown(signed.chain, known):
            self.inventory.set_trusted_ca(cert, "keep", "Found in a chain of Let's Encrypt", None)
            self.say("info", "", f"New authority of Let's Encrypt: {cert.common_name}. It will be kept on every server")

    # ----- the servers' trusted authorities ------------------------------------------------------

    async def _store(self, server: Server, store: str) -> dict[str, CertInfo]:
        """What a trust store holds, read once a run."""
        key = (server.id, store)
        if key not in self._present:
            with self._asking(server):
                if server.expressway:
                    async with self.clients.expressway(server) as client:
                        certs = await client.trusted_cas()
                else:
                    async with self.clients.vos(server) as client:
                        certs = await client.trust(store)
            self._keep_store(key, certs)
        return self._present[key]

    def _keep_store(self, key: tuple[int, str], certs: Iterable[CertInfo]) -> None:
        self._present[key] = {c.sha256: c for c in certs}
        self.inventory.save_trust_store(*key, self._present[key].values())

    async def _ensure(self, server: Server, store: str, wanted: Iterable[CertInfo]) -> int:
        """Add to a trust store the authorities it lacks; how many."""
        present = await self._store(server, store)
        add = trust.missing(wanted, present.values())
        if not add:
            return 0
        with self._asking(server):
            if server.expressway:
                async with self.clients.expressway(server) as client:
                    await client.append_trusted([c.pem for c in add])
                    now = await client.trusted_cas()
            else:
                async with self.clients.vos(server) as client:
                    try:
                        await client.upload_trust([store], [c.pem for c in add], DESCRIPTION)
                    except DeviceAuthError:
                        raise
                    except DeviceError as exc:  # it may have been done all the same
                        now = await client.trust(store)
                        if trust.missing(add, now):
                            raise
                        log.info("%s answered an error to an upload it did: %s", server.name, exc)
                    else:
                        now = await client.trust(store)
        self._keep_store((server.id, store), now)
        self.say("ok", server.name, f"{trust.names(add)} added to "
                                    f"{'its trusted CAs' if server.expressway else f'{store}-trust'}")
        return len(add)

    async def _trust(self, only: set[int] | None, *, retire: bool) -> None:
        """Every trust store as it must be. A failure here is a warning: each renewal checks its own
        issuer's authorities again before it uploads anything."""
        for (id, store), wanted in sorted(wanted_authorities(self.inventory).items()):
            server = self.servers.get(id)
            if server is None or (only is not None and id not in only):
                continue
            try:
                added = await self._ensure(server, store, wanted.values())
                if self.kind == history.TRUST:
                    self.history.result(self.id, server.name, history.UPDATED if added else history.VALID)
            except _EXPECTED as exc:
                self._trust_failed(server, store, exc)
        if retire:
            await self._retire()

    def _trust_failed(self, server: Server, store: str, exc: Exception) -> None:
        where = "its trusted CAs" if server.expressway else f"{store}-trust"
        text = f"{where[0].upper()}{where[1:]}: {_sentence(exc)}"
        self.inventory.save_trust_store(server.id, store, self._present.get((server.id, store), {}).values(), _sentence(exc))
        if self.kind == history.TRUST:
            self.fail(server.name, EngineError(text))
        else:
            self.say("warning", server.name, text)

    async def _retire(self) -> None:
        """Take the retired authorities off every server, except one that signs a certificate in use."""
        retired = [cert for cert, action, *_more in self.inventory.trusted_cas() if action == "remove"]
        needed = {sha256 for held in wanted_authorities(self.inventory).values() for sha256 in held}
        for cert in [c for c in retired if c.sha256 in needed]:
            self.say("warning", "", f"{cert.common_name} is still in use: it is not removed")
        retired = [c for c in retired if c.sha256 not in needed]
        for server in self.servers.values() if retired else ():
            for store in (TRUSTED_CAS,) if server.expressway else STORES.get(server.kind, ()):
                try:
                    for cert in retired:
                        await self._remove(server, store, cert)
                except _EXPECTED as exc:
                    self._trust_failed(server, store, exc)

    async def _remove(self, server: Server, store: str, cert: CertInfo) -> None:
        if cert.sha256 not in await self._store(server, store):
            return
        with self._asking(server):
            if server.expressway:
                async with self.clients.expressway(server) as client:
                    await client.remove_trusted(cert)
                    now = await client.trusted_cas()
            else:
                async with self.clients.vos(server) as client:
                    await client.delete_trust(store, cert)
                    now = await client.trust(store)
        self._keep_store((server.id, store), now)
        if cert.sha256 in self._present[(server.id, store)]:
            raise EngineError(f"{cert.common_name} is still there after its removal")
        self.say("ok", server.name, f"{cert.common_name} removed from "
                                    f"{'its trusted CAs' if server.expressway else f'{store}-trust'}")
        self.history.result(self.id, server.name, history.UPDATED)

    async def _trust_run(self) -> None:
        await self._trust(None, retire=True)
        if not self.errors and not self.warnings:
            self.say("ok", "", "Every server trusts the authorities it must")

    async def _spread(self, c: Certificate, server: Server, signed: Signed) -> None:
        """The new certificate's authorities, on the server that gets it (this must work), then on the servers
        that check it (a warning if it does not: they may be off)."""
        internal = c.authority_id is not None
        for_vos = list(signed.chain) if internal else trust.for_vos(signed.chain)
        if server.vos:
            for store in c.trust_services or (c.service.removesuffix("-ECDSA"),):
                await self._ensure(server, store, for_vos)
        elif server.expressway:
            await self._ensure(server, TRUSTED_CAS, signed.chain)
        for peer in self.servers.values():
            if peer.id == server.id or not (peer.expressway or peer.id in c.trust_servers):
                continue
            store = TRUSTED_CAS if peer.expressway else PEER_STORE.get(peer.kind, "")
            if not store:
                continue
            try:
                await self._ensure(peer, store, signed.chain if peer.expressway else for_vos)
            except _EXPECTED as exc:
                self.say("warning", c.name, f"{peer.name} may refuse the new certificate: its issuer could not be added "
                                            f"there ({_sentence(exc)})")

    # ----- Cisco Unified CM, IM and Presence, Unity Connection ---------------------------------------

    async def _read_vos(self, c: Certificate, server: Server) -> tuple[CertInfo | None, CertInfo | None]:
        """(the certificate installed, the one presented, where it can be told)."""
        with self._asking(server):
            async with self.clients.vos(server) as client:
                installed = await client.identity(c.service)
        served = None
        if c.service.startswith("tomcat"):
            try:
                served = await self.clients.tomcat_presented(server)
            except DeviceError as exc:
                self.say("warning", c.name, f"What {server.name} presents could not be read: {_sentence(exc)}")
            # Its web pages present the RSA or the ECDSA certificate: only the same kind can be compared.
            if served is not None and installed is not None and served.key != installed.key:
                served = None
        self.inventory.save_state(c.id, installed, served)
        return installed, served

    async def _reading(self, c: Certificate, read: Awaitable):
        """A read whose failure is kept with the certificate, for its page."""
        try:
            return await read
        except _EXPECTED as exc:
            self.inventory.save_state(c.id, None, None, _sentence(exc))
            raise

    async def _vos(self, c: Certificate, server: Server) -> None:
        installed, served = await self._reading(c, self._read_vos(c, server))
        why = self._decide(c, installed)
        if not why:
            await self._finish_vos(c, server, installed, served)
            return
        self.say("info", c.name, f"To renew: {why}" if self.mode != TEST else f"{why[0].upper()}{why[1:]}")
        if c.distribution == MULTI_SERVER:
            await self._peers_presentable(c)
        with self._asking(server):
            async with self.clients.vos(server) as client:
                pending = await client.pending_csr(c.service)
                if self._only_tested(c):
                    csr = pending or await self._request_vos(client, c)
                    try:
                        await self._try_sign(c, csr)
                    finally:
                        if pending is None:
                            await client.delete_csr(c.service)
                    return
                ready = self._reusable(c, pending) if pending else None
                csr = pending if ready else await self._request_vos(client, c)
        if ready:
            self.say("info", c.name, f"The certificate signed on {local_day(ready[0].at, self.zone)} was never installed: used "
                                     "now")
            issued, signed = ready[0].id, ready[1]
        else:
            issued, signed = await self._sign(c, csr)
        await self._spread(c, server, signed)
        with self._asking(server):
            async with self.clients.vos(server) as client:
                await self._upload_vos(client, c, signed.leaf)
        self._installed(c, server, issued, signed.leaf)
        with self._asking(server):
            async with self.clients.vos(server) as client:
                try:  # it is spent, but the server would show it as pending
                    await client.delete_csr(c.service)
                except DeviceAuthError:
                    raise
                except DeviceError as exc:
                    self.say("info", c.name, f"The used request could not be deleted: {_sentence(exc)}")
        self.inventory.save_state(c.id, signed.leaf, served)
        await self._activate_vos(c, server, issued, signed.leaf, history.RENEWED)

    async def _request_vos(self, client, c: Certificate) -> str:
        if c.service in GUI_SERVICES:
            try:
                csr, _names = await client.generate_csr_gui(c.service, c.common_name)
                return csr
            except DeviceAuthError:
                raise
            except DeviceError as exc:  # its page may have made the request all the same
                pending = await client.pending_csr(c.service)
                if pending is None:
                    raise
                self.say("info", c.name, f"{_sentence(exc)}. The server has a pending request all the same: used")
                return pending
        return await client.generate_csr(c.service, c.distribution, c.common_name, c.names)

    async def _peers_presentable(self, c: Certificate) -> None:
        """The publisher sends its request to the other servers over HTTPS and fails, with a message that does
        not say so, if one of them presents an expired certificate."""
        for id in c.restart_servers:
            peer = self.servers.get(id)
            if peer is not None and (await self.clients.tomcat_presented(peer)).expired:
                raise EngineError(f"{peer.name} presents an expired web certificate, so the publisher cannot send it a "
                                  "multi-server request: regenerate that server's own tomcat certificate first (Cisco Unified "
                                  "OS Administration > Security > Certificate Management)")

    async def _upload_vos(self, client, c: Certificate, leaf: CertInfo) -> None:
        try:
            await client.upload_identity(c.service, leaf.pem)
            return
        except DeviceAuthError:
            raise
        except DeviceError as exc:  # it may have been done all the same
            self.say("info", c.name, f"{_sentence(exc)}. Checking whether it was installed")
            failure = exc
        for attempt in range(1, UPLOAD_CHECKS + 1):
            await self.engine.sleep(3.0 * attempt)
            try:
                found = await client.identity(c.service)
            except DeviceAuthError:
                raise
            except DeviceError:
                continue
            if found is not None and found.sha256 == leaf.sha256:
                return
        raise failure

    def _installed(self, c: Certificate, server: Server, issued: int, leaf: CertInfo) -> None:
        self.inventory.set_issued_state(issued, INSTALLED)
        self.engine.on_installed(server, c, leaf)
        self.say("ok", c.name, f"Installed on {server.name}")

    async def _finish_vos(self, c: Certificate, server: Server, installed: CertInfo, served: CertInfo | None) -> None:
        """A valid certificate: is it in service?"""
        last = next(iter(self.inventory.issued(c.id, 1)), None)
        waiting = last is not None and last.state == INSTALLED and pki.split_chain(last.pem).leaf.sha256 == installed.sha256
        if waiting and (served is None or served.sha256 != installed.sha256):
            if c.restart:
                self.say("info", c.name, "Installed by an earlier run, whose restart of the services did not succeed: they are "
                                         "restarted now")
                await self._activate_vos(c, server, last.id, installed, history.RENEWED)
                return
            self._not_in_service(c)
            return
        if waiting:
            self.inventory.set_issued_state(last.id, IN_SERVICE)
        elif served is not None and served.sha256 != installed.sha256:
            self.say("warning", c.name, f"{server.name} still presents another certificate than the one installed: Cisco Tomcat "
                                        "must restart")
        self._valid(c, installed)

    def _not_in_service(self, c: Certificate) -> None:
        text = f"installed, and in service once restarted: {', '.join(c.restart_services) or 'the services that use it'}"
        self.say("warning", c.name, f"{text[0].upper()}{text[1:]}")
        self.history.result(self.id, c.name, history.STAGED, text)

    async def _activate_vos(self, c: Certificate, server: Server, issued: int, leaf: CertInfo, action: str) -> None:
        if not c.restart or not c.restart_services:
            self._not_in_service(c)
            return
        targets = [server, *(self.servers[i] for i in c.restart_servers if i in self.servers and i != server.id)]
        failed = []
        for target in targets:  # the publisher first, one server at a time: the others keep the service up
            for service in c.restart_services:
                try:
                    await self._restart_service(c, target, service)
                except _EXPECTED as exc:
                    failed.append(f"{service} on {target.name}")
                    self.say("error", c.name, f"{service} did not restart on {target.name}: {_sentence(exc)}")
        if failed:
            raise EngineError(f"installed, but not in service everywhere: restart {', '.join(failed)}")
        await self._verify_vos(c, targets, leaf)
        self.inventory.set_issued_state(issued, IN_SERVICE)
        until = f"valid until {local_day(leaf.not_after, self.zone)}"
        self.say("ok", c.name, f"In service, {until}")
        self.history.result(self.id, c.name, action, until)

    async def _restart_service(self, c: Certificate, server: Server, service: str) -> None:
        say = self._teller(c.name)

        def by_command_line() -> bool:
            with self.clients.shell(server) as shell:
                return shell.restart_service(service, say=lambda text: say(f"{server.name}: {text}"))

        with self._asking(server):
            done = await asyncio.to_thread(by_command_line)
        if not done:
            self.say("info", c.name, f"{server.name}: restarting {service} through Cisco Unified Serviceability")
            with self._asking(server, "application"):
                await self.clients.restart_feature_service(server, service)

    async def _verify_vos(self, c: Certificate, targets: Sequence[Server], leaf: CertInfo) -> None:
        """What each server presents (tomcat), or has installed (the others: their services cannot be asked)."""
        if c.service.startswith("tomcat"):
            for server in targets if c.distribution == MULTI_SERVER else targets[:1]:
                presented = await self._until(lambda server=server: self.clients.tomcat_presented(server), leaf,
                                              WEB_BACK_SECONDS)
                if presented is not None and presented.key == leaf.key:
                    raise EngineError(f"{server.name} still presents the certificate {presented.common_name} that expires on "
                                      f"{local_day(presented.not_after, self.zone)}")
            self.inventory.save_state(c.id, leaf, leaf)
        server = targets[0]

        async def identity() -> CertInfo | None:
            with self._asking(server):
                async with self.clients.vos(server) as client:
                    return await client.identity(c.service)

        found = await self._until(identity, leaf, WEB_BACK_SECONDS)
        if found is not None:
            raise EngineError(f"{server.name} does not have the new certificate installed")

    async def _until(self, read: Callable[[], Awaitable[CertInfo | None]], leaf: CertInfo, seconds: float) -> CertInfo | None:
        """Read again until it is `leaf` (then None). At the end of the time, what is there instead, or the
        server's failure."""
        waited, other, failure = 0.0, None, None
        while True:
            try:
                other, failure = await read(), None
                if other is not None and other.sha256 == leaf.sha256:
                    return None
                if other is not None and other.key != leaf.key:
                    return other  # the RSA certificate for the ECDSA one: waiting changes nothing
            except DeviceAuthError:
                raise
            except DeviceError as exc:
                failure = exc
            if waited >= seconds:
                if failure is not None:
                    raise failure
                if other is None:
                    raise EngineError("the server has no certificate installed any more")
                return other
            await self.engine.sleep(10.0)
            waited += 10.0

    # ----- Expressway ----------------------------------------------------------------------------------

    async def _read_expressway(self, c: Certificate, server: Server) -> tuple[CertInfo | None, CertInfo | None, bool]:
        """(installed, presented, is the client certificate the same one)."""
        with self._asking(server):
            async with self.clients.expressway(server) as client:
                installed = await client.server_certificate()
                served = await client.served_certificate()
                same = not c.client_copy or installed is None
                if not same:
                    own = await client.client_certificate()
                    same = own is not None and own.sha256 == installed.sha256
        self.inventory.save_state(c.id, installed, served)
        return installed, served, same

    async def _expressway(self, c: Certificate, server: Server) -> None:
        installed, served, same = await self._reading(c, self._read_expressway(c, server))
        why = self._decide(c, installed)
        if not why:
            await self._finish_expressway(c, server, installed, served, same)
            return
        self.say("info", c.name, f"To renew: {why}" if self.mode != TEST else f"{why[0].upper()}{why[1:]}")
        subject = Subject(c.common_name, c.country.upper(), c.province, c.locality, c.organization, c.organizational_unit)
        if self._only_tested(c):
            await self._try_expressway(c, server, subject)
            return
        with self._asking(server):
            async with self.clients.expressway(server) as client:
                # Its own ACME client would renew over this certificate, and leaves requests behind.
                await client.set_native_acme(False)
                await client.delete_csr()
                csr = await client.generate_csr(subject, c.names, c.key_length, c.key_type)
        issued, signed = await self._sign(c, csr)
        await self._spread(c, server, signed)
        with self._asking(server):
            async with self.clients.expressway(server) as client:
                await client.upload_server_certificate(signed.leaf.pem)
                if c.client_copy:
                    await client.copy_server_as_client()
        self._installed(c, server, issued, signed.leaf)
        self.inventory.save_state(c.id, signed.leaf, served)
        self._restart_later(c, server, signed.leaf, issued)

    async def _try_expressway(self, c: Certificate, server: Server, subject: Subject) -> None:
        with self._asking(server):
            async with self.clients.expressway(server) as client:
                try:
                    csr = await client.generate_csr(subject, c.names, c.key_length, c.key_type)
                except DeviceError as exc:
                    if exc.status == 409:
                        raise EngineError("a certificate request is already pending on it: the test does not replace it "
                                          "(discard it on Maintenance > Security > Server certificate)") from None
                    raise
                try:
                    await self._try_sign(c, csr)
                finally:
                    await client.delete_csr()

    async def _finish_expressway(self, c: Certificate, server: Server, installed: CertInfo, served: CertInfo,
                                 same: bool) -> None:
        last = next(iter(self.inventory.issued(c.id, 1)), None)
        ours = last if last and pki.split_chain(last.pem).leaf.sha256 == installed.sha256 else None
        if not same:
            self.say("info", c.name, "Its client certificate is another one: copied from its server certificate")
            with self._asking(server):
                async with self.clients.expressway(server) as client:
                    await client.copy_server_as_client()
        elif served.sha256 == installed.sha256:
            if ours is not None and ours.state == INSTALLED:
                self.inventory.set_issued_state(ours.id, IN_SERVICE)
            self._valid(c, installed)
            return
        self._restart_later(c, server, installed, ours.id if ours else None)

    def _restart_later(self, c: Certificate, server: Server, leaf: CertInfo, issued: int | None) -> None:
        if c.restart:
            self._restarting.append((c, server, leaf, issued))
            self.history.result(self.id, c.name, history.STAGED, "restarts at the end of the run")
            return
        text = "installed, and in service once this Expressway restarts"
        self.say("warning", c.name, f"{text[0].upper()}{text[1:]}")
        self.history.result(self.id, c.name, history.STAGED, text)

    async def _restart_expressways(self) -> None:
        asked = []
        for c, server, leaf, issued in self._restarting:
            self.say("info", c.name, f"Restarting {server.name}")
            try:
                with self._asking(server):
                    async with self.clients.expressway(server) as client:
                        await client.restart()
            except DeviceUnreachable:
                pass  # it may be restarting already: what it presents tells
            except _EXPECTED as exc:
                self.fail(c.name, EngineError(f"installed, but {server.name} did not restart: {_sentence(exc)}"))
                continue
            asked.append((c, server, leaf, issued))
        await asyncio.gather(*(self._expressway_back(*each) for each in asked))

    async def _expressway_back(self, c: Certificate, server: Server, leaf: CertInfo, issued: int | None) -> None:
        async def presented() -> CertInfo:
            async with self.clients.expressway(server) as client:
                return await client.served_certificate()

        try:
            other = await self._until(presented, leaf, EXPRESSWAY_BACK_SECONDS)
            if other is not None:
                raise EngineError(f"{server.name} still presents the certificate that expires on "
                                  f"{local_day(other.not_after, self.zone)}")
        except (*_EXPECTED, EngineError) as exc:
            self.fail(c.name, EngineError(f"installed, but not in service: {_sentence(exc)}"))
            return
        if issued is not None:
            self.inventory.set_issued_state(issued, IN_SERVICE)
        self.inventory.save_state(c.id, leaf, leaf)
        until = f"valid until {local_day(leaf.not_after, self.zone)}"
        self.say("ok", c.name, f"{server.name} is back, with its new certificate in service, {until}")
        self.history.result(self.id, c.name, history.RENEWED, until)

    # ----- Cisco Meeting Server ----------------------------------------------------------------------------

    async def _cms(self, c: Certificate, server: Server) -> None:
        client = self.clients.cms(server)

        async def ask(step: Callable, *args, **kwargs):
            """One operation of the (blocking) client, in a thread."""
            with self._asking(server):
                return await asyncio.to_thread(step, *args, **kwargs)

        services = ordered(c.cms_services)
        live = await self._reading(c, self._read_cms(ask, client, c, services))
        if self._only_tested(c):
            self.say("info", c.name, "Test: everything but the certificate's installation")
            await self._try_cms(ask, client, c)
            return
        why = "asked for on its page" if self.mode == FORCE else next(
            (f"{s}: {w}" for s in services if (w := self._due(c, live[s]))), "")
        if not why and len({cert.sha256 for cert in live.values()}) == 1:
            self._valid(c, live[services[0]])
            return
        if await ask(client.clustered):
            raise EngineError("this Meeting Server is part of a database cluster: its certificates must be changed on all its "
                              "nodes together, by hand")
        self.say("info", c.name, f"To renew: {why or 'its services do not all use the same certificate'}")
        files = await ask(client.files)
        ready = self._reusable(c)
        slot = await self._slot_holding(ask, client, c, files, ready[1].leaf) if ready else ""
        if ready and slot:
            self.say("info", c.name, "The certificate signed by an earlier run is on the server already: used now")
            issued, signed = ready[0].id, ready[1]
        else:
            slot = await self._free_slot(ask, client, c, files)
            csr = await ask(client.generate_csr, slot, c.common_name, c.names, country=c.country.upper(), province=c.province,
                            locality=c.locality, organization=c.organization, organizational_unit=c.organizational_unit)
            issued, signed = await self._sign(c, csr)
            names = slot_files(slot)
            await ask(client.put, names.crt, signed.leaf.pem.encode("ascii"))
            await ask(client.put, names.fullchain, signed.full_chain.encode("ascii"))
        names = slot_files(slot)
        if not await ask(client.matches, names.key, names.fullchain):
            raise EngineError(f"{names.key} and {names.fullchain} do not match on the server: nothing was changed")
        await self._spread(c, server, signed)
        if not c.restart:
            text = f"copied to the server as {names.fullchain}, not used yet: its services restart when they take it"
            self.say("warning", c.name, f"{text[0].upper()}{text[1:]}")
            self.history.result(self.id, c.name, history.STAGED, text)
            return
        bundle = await self._c2w(ask, client, c, slot, services, signed)
        for service in services:
            self.say("info", c.name, f"{service} takes the new certificate and restarts")
            await ask(client.apply, service, names.key, names.fullchain, bundle)
        for service in services:
            if (await ask(client.served_certificate, service)).sha256 != signed.leaf.sha256:
                raise EngineError(f"{service} does not use the new certificate")
        self._installed(c, server, issued, signed.leaf)
        self.inventory.set_issued_state(issued, IN_SERVICE)
        self.inventory.save_state(c.id, signed.leaf, signed.leaf)
        until = f"valid until {local_day(signed.leaf.not_after, self.zone)}"
        self.say("ok", c.name, f"In service on {', '.join(services)}, {until}")
        self.history.result(self.id, c.name, history.RENEWED, until)

    async def _read_cms(self, ask, client, c: Certificate, services: Sequence[str]) -> dict[str, CertInfo]:
        live = {s: await ask(client.served_certificate, s) for s in services}
        first = min(live.values(), key=lambda cert: cert.not_after)  # the one that ends first tells the state
        self.inventory.save_state(c.id, first, first)
        return live

    async def _try_cms(self, ask, client, c: Certificate) -> None:
        """A test makes its request in a slot of its own, removed at the end: the two others hold the
        certificate in use and the one before it."""
        slot = f"{c.slot}test"
        csr = await ask(client.generate_csr, slot, c.common_name, c.names, country=c.country.upper(), province=c.province,
                        locality=c.locality, organization=c.organization, organizational_unit=c.organizational_unit)
        try:
            await self._try_sign(c, csr)
        finally:
            names = slot_files(slot)
            await ask(client.remove, names.key, names.csr, names.crt, names.fullchain)

    async def _slot_holding(self, ask, client, c: Certificate, files: set[str], leaf: CertInfo) -> str:
        """The slot where an earlier run left this certificate, "" if none."""
        for slot in (f"{c.slot}a", f"{c.slot}b"):
            names = slot_files(slot)
            if names.key in files and names.fullchain in files:
                found = pki.split_chain((await ask(client.get, names.fullchain)).decode("ascii", "replace"))
                if found.leaf.sha256 == leaf.sha256:
                    return slot
        return ""

    async def _free_slot(self, ask, client, c: Certificate, files: set[str]) -> str:
        """The slot whose files no service uses."""
        used = {(await ask(client.live_files, s))[0].casefold() for s in ordered(("webadmin", "callbridge", "webbridge3"))
                if s in c.cms_services}
        mine = [key for key in (f"{c.slot}a.key", f"{c.slot}b.key") if key in used]
        if len(mine) == 2:
            raise EngineError(f"its services use both {mine[0]} and {mine[1]}: give them the same certificate by hand once, then "
                              "renew again")
        return choose_slot(c.slot, mine[0] if mine else "", files)[0]

    async def _c2w(self, ask, client, c: Certificate, slot: str, services: Sequence[str], signed: Signed) -> str:
        """Call Bridge and Web Bridge 3 check each other's certificate with a bundle: the new authorities and
        those it has, so that neither refuses the other while they restart one after the other."""
        if not {"callbridge", "webbridge3"} & set(services):
            return ""
        retired = {cert.sha256 for cert, action, *_more in self.inventory.trusted_cas() if action == "remove"}
        bundle = {cert.sha256: cert for cert in signed.chain}
        if c.authority_id is None:
            bundle |= {a.cert.sha256: a.cert for a in trust.lets_encrypt() if a.cert.self_signed}
        for service in ("callbridge", "webbridge3"):
            if service in services:
                bundle |= {cert.sha256: cert for cert in await ask(client.c2w_trust, service)
                           if cert.sha256 not in retired and not cert.expired}
        name = f"{slot}-c2w.pem"
        await ask(client.put, name, "".join(cert.pem for cert in bundle.values()).encode("ascii"))
        return name

    # ----- a check ---------------------------------------------------------------------------------------------

    async def _check(self) -> None:
        """Read everything and change nothing."""
        for c in self.certificates:
            server = self.servers[c.server_id]
            try:
                if server.expressway:
                    installed, served, _same = await self._reading(c, self._read_expressway(c, server))
                elif server.cms:
                    client = self.clients.cms(server)

                    async def ask(step: Callable, *args, server: Server = server):
                        with self._asking(server):
                            return await asyncio.to_thread(step, *args)

                    live = await self._reading(c, self._read_cms(ask, client, c, ordered(c.cms_services)))
                    installed = served = min(live.values(), key=lambda cert: cert.not_after)
                else:
                    installed, served = await self._reading(c, self._read_vos(c, server))
                why = self._due(c, installed)
                if why:
                    self.say("warning", c.name, f"To renew: {why}")
                    self.history.result(self.id, c.name, history.DUE if installed and not installed.expired
                                        else history.FAILED, why)
                    continue
                if served is not None and served.sha256 != installed.sha256:
                    self.say("warning", c.name, f"{server.name} still presents another certificate than the one installed")
                self._valid(c, installed)
            except (*_EXPECTED, EngineError) as exc:
                self.fail(c.name, exc)
        if not self.whole:
            return
        for id, store in sorted(wanted_authorities(self.inventory)):
            server = self.servers[id]
            try:
                await self._store(server, store)
            except _EXPECTED as exc:
                self._trust_failed(server, store, exc)


class _Providers(Mapping):
    """The DNS accounts' clients, each made when a record needs it."""

    def __init__(self, clients: Clients, accounts: Mapping[int, object]) -> None:
        self._clients, self._accounts = clients, accounts
        self.made: dict[int, object] = {}

    def __getitem__(self, id: int):
        if id not in self.made:
            self.made[id] = self._clients.provider(self._accounts[id])
        return self.made[id]

    def __iter__(self) -> Iterator[int]:
        return iter(self._accounts)

    def __len__(self) -> int:
        return len(self._accounts)


class _Solver(DnsSolver):
    def __init__(self, lookup, domains, providers: _Providers, say, **more) -> None:
        super().__init__(lookup, domains, providers, say, **more)
        self.providers = providers


async def _close_all(providers: _Providers) -> None:
    for provider in providers.made.values():
        await provider.aclose()


async def open_account(inventory: Inventory, clients: Clients, cfg: Config, by: str | None = None) -> acme.AcmeClient:
    """A client of the Let's Encrypt service in use, with its account: the one in the database, or a new one
    (then kept). Its caller closes it."""
    directory = cfg.acme.directory
    if not cfg.acme.terms_agreed:
        raise AcmeError("Let's Encrypt's subscriber agreement is not accepted: read and accept it on System > Let's Encrypt "
                        "Settings")
    url, key = inventory.acme_account(directory) or ("", "")
    new = not key
    key = key or acme.new_key()
    client = clients.acme(directory, key, url)
    try:
        if not url:
            await client.register(cfg.acme.contact, agreed=True, existing=not new)
            inventory.save_acme_account(directory, client.account, key, by)
    except BaseException:
        await client.aclose()
        raise
    return client


def _sentence(exc: Exception) -> str:
    text = str(exc) or type(exc).__name__
    return text.rstrip(".")
