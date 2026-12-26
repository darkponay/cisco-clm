"""The running service: the renewals, and the pages over HTTP.

Background jobs:
- schedule: the daily renewal run (engine.py), whether CUCM and cisco-apps answer or not
- settings: what cisco-apps shares with the applications of this host (Cisco CLM needs the time zone, and CUCM's
            address for the pages' menu). The last ones are kept in the database, for a start without cisco-apps
- certificates: a new tomcat certificate of CUCM is given to cisco-apps, so that the login and the applications that
            read CUCM go on when CUCM presents it. Tried again until cisco-apps answers

Everything the pages set is read again from the database by each run (State.current): nothing needs a restart.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping
from contextlib import asynccontextmanager, suppress
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from ciscoapps_client import CiscoApps, Refused, Settings, Unavailable
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from ciscoclm.certinfo import CertInfo, from_pem
from ciscoclm.clients import Clients
from ciscoclm.config import PAGE_SECTIONS, Config, ConfigError, NotifyConfig
from ciscoclm.config import parse as parse_settings
from ciscoclm.engine import Engine
from ciscoclm.history import OUTCOMES
from ciscoclm.inventory import CUCM, IN_SERVICE, INSTALLED, Certificate, Inventory, Server
from ciscoclm.notify import SMTP_PASSWORD, NotifyError
from ciscoclm.store import Store

if TYPE_CHECKING:
    from ciscoclm.web.views import AdminViews

log = logging.getLogger(__name__)

APP = "cisco-clm"  # its name for cisco-apps: its product file, system user and service
RETRY_SECONDS = 30


def kept_settings(store: Store) -> Settings:
    """What cisco-apps last gave; before its first answer, or not readable any more: nothing."""
    text = store.shared_settings()
    try:
        return Settings.load(text) if text else Settings()
    except (ValueError, TypeError, AttributeError) as exc:
        log.warning("cisco-apps' settings kept in the database are not readable (%s): asked again", exc)
        return Settings()


class State:
    def __init__(self, cfg: Config, *, store: Store, apps: CiscoApps, clients: Callable[..., Clients] = Clients) -> None:
        self.cfg = cfg  # the bootstrap file's settings; the pages' ones as they were at the start: see current()
        self.store = store
        self.apps = apps
        self.shared = kept_settings(store)
        self.engine = Engine(store, self.current, clients=clients, installed=self._installed, mail=self.mail)
        self._new_certificate = asyncio.Event()
        self._given: set[str] = set()  # the certificates (SHA-256) cisco-apps took, or refused for good

    # ----- what is in force ---------------------------------------------------

    def current(self) -> Config:
        """The configuration in force for a run that starts now: the settings of the pages as saved, and cisco-apps' time
        zone. A section that cannot be used (the pages never save one: the database was changed by hand) stays as it was at
        the start, without the others."""
        stored, sections = self.store.settings(), {}
        for name in PAGE_SECTIONS:
            try:
                sections[name] = getattr(self._section(name, stored), name)
            except ConfigError as exc:
                log.error("the settings saved are not usable (%s): those of the start are kept", exc)
                sections[name] = getattr(self.cfg, name)
        return replace(self.cfg, timezone=self.shared.timezone, **sections)

    def _section(self, name: str, stored: Mapping[str, Any]) -> Config:
        """This section as saved, checked alone: no rule goes from one section to another. Raises ConfigError."""
        return parse_settings({}, self.cfg.path, {key: v for key, v in stored.items() if key.startswith(f"{name}.")})

    def mail(self) -> tuple[NotifyConfig, str]:
        """The mail settings as saved now, and the mail account's password: it was typed for these server and account, and
        goes to no other. Raises NotifyError when they cannot be used."""
        try:
            cfg = self._section("notify", self.store.settings()).notify
        except ConfigError as exc:
            raise NotifyError(f"the settings saved cannot be used ({exc}): save System > Email Notifications again") from None
        return cfg, self.store.secret(SMTP_PASSWORD) or ""

    async def take_settings(self, settings: Settings) -> None:
        """cisco-apps' settings, at the start and each time they change."""
        old = self.shared
        if (settings.publisher, settings.ca_pem) != (old.publisher, old.ca_pem) or not settings.renewed_pem:
            # A certificate refused for another publisher may be this one's; and cisco-apps forgets the renewed ones when
            # another certificate is saved there. One it still has is given again for nothing.
            self._given.clear()
        self.shared = settings
        self._new_certificate.set()
        await asyncio.to_thread(self.store.keep_shared_settings, settings.dump())
        log.info("cisco-apps' settings: CUCM publisher %s, time zone %s", settings.publisher or "not set yet",
                 settings.timezone or "the server's")

    # ----- CUCM's own certificate -------------------------------------------------

    def _installed(self, server: Server, certificate: Certificate, leaf: CertInfo) -> None:
        """A new certificate on a server: if it is CUCM's own web certificate, cisco-apps must hear of it before CUCM
        presents it (its Tomcat restarts a little later)."""
        if server.kind == CUCM and certificate.service.startswith("tomcat"):
            self._new_certificate.set()

    def _cucm_certificates(self) -> list[tuple[str, CertInfo]]:
        """The web certificates Cisco CLM last installed on Unified CM: (the server's name, the certificate)."""
        inventory = Inventory(self.store)
        servers = {s.id: s for s in inventory.servers() if s.kind == CUCM}
        found = []
        for certificate in inventory.certificates():
            if certificate.server_id not in servers or not certificate.service.startswith("tomcat"):
                continue
            last = next((i for i in inventory.issued(certificate.id, 5) if i.state in (INSTALLED, IN_SERVICE)), None)
            if last is not None:
                found.append((servers[certificate.server_id].name, from_pem(last.pem)[0]))
        return found

    async def give_certificates(self) -> bool:
        """Give cisco-apps the web certificates installed on CUCM that it was not given yet. False: to do again."""
        if not self.shared.ready:
            return True  # cisco-apps' settings wake this job once CUCM is set up there
        for name, leaf in await asyncio.to_thread(self._cucm_certificates):
            if leaf.sha256 in self._given:
                continue
            try:
                await self.apps.cucm_certificate_renewed(leaf.pem)
                log.info("cisco-apps trusts the certificate installed on %s", name)
            except Refused as exc:  # e.g. another server of the cluster's: cisco-apps only talks to the publisher
                log.info("cisco-apps does not need the certificate installed on %s: %s", name, exc)
            except Unavailable:
                return False
            self._given.add(leaf.sha256)
        return True

    async def _certificates(self) -> None:
        while True:
            self._new_certificate.clear()
            try:
                done = await self.give_certificates()
            except Exception:  # the certificates and the login go on; said, and tried again
                log.exception("CUCM's new certificate could not be given to cisco-apps")
                done = False
            with suppress(TimeoutError):
                await asyncio.wait_for(self._new_certificate.wait(), None if done else RETRY_SECONDS)

    # ----- background jobs ----------------------------------------------

    async def run(self) -> None:
        """Run the jobs until cancelled."""
        cut = await asyncio.to_thread(self.engine.history.interrupt)
        if cut:
            log.warning("%d run(s) were interrupted when the service stopped", cut)
        async with asyncio.TaskGroup() as group:
            group.create_task(self.engine.schedule())
            group.create_task(self.apps.watch(self.take_settings, self.shared if self.shared.ready else None))
            group.create_task(self._certificates())

    async def aclose(self) -> None:
        await self.engine.stop()
        await self.apps.aclose()
        await asyncio.to_thread(self.store.close)

    def health(self) -> dict[str, object]:
        """Ready: the pages can be opened. The renewals go on without cisco-apps."""
        last = self.engine.history.runs(1)
        answering = self.apps.answering
        return {
            "ready": answering is True,
            "login (cisco-apps)": "not asked yet" if answering is None else "answers" if answering else "does not answer",
            "run in progress": self.engine.busy,
            "last run": OUTCOMES[last[0].outcome] if last else None,
        }


def create_app(state: State, *, run_jobs: bool = True, admin: AdminViews | None = None) -> Starlette:
    """/health and, when `admin` is given, the config page (/ui/)."""
    admin_routes = admin.routes() if admin is not None else []

    async def health(request: Request) -> JSONResponse:
        info = state.health()
        return JSONResponse(info, status_code=200 if info["ready"] else 503)

    @asynccontextmanager
    async def lifespan(app: Starlette):
        task = asyncio.create_task(state.run()) if run_jobs else None
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
            await state.aclose()

    # Starlette's own answers (404, 405, 500...) are the pages' too, with their security headers.
    errors = {HTTPException: admin.http_error, Exception: admin.server_error} if admin is not None else None
    app = Starlette(routes=[*admin_routes, Route("/health", health)], lifespan=lifespan, exception_handlers=errors)
    # No "add/remove the trailing slash" redirects: behind Apache they would point
    # browsers to the backend's own address (http://cisco-clm/..., Apache's name for it).
    app.router.redirect_slashes = False
    return app
