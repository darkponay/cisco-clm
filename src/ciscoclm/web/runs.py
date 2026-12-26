"""Runs > Run History: what each run did, line by line, and the buttons that start one.

    GET  /ui/runs         Find and List Runs, the latest first
    GET  /ui/runs/<id>    one run: how it ended for each certificate, and everything it did
    POST /ui/runs/start   Check, Test Renewal, Renew Now... of the other pages

One run at a time (engine.py): it goes on whatever the browser does. While it lasts, its page follows it; that does not keep
the session alive. A run that restarts services, or changes trust stores, asks first.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from datetime import datetime

from ciscoapps_client import Session, lists, texts
from ciscoapps_client.forms import Cell, Fact, Grid, Group
from ciscoapps_client.lists import Column, ListRow
from ciscoapps_client.pages import Button
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm import history
from ciscoclm.engine import Busy
from ciscoclm.history import ACTIONS, KINDS, MODES, OUTCOMES, Event, Run
from ciscoclm.inventory import Certificate
from ciscoclm.web.common import Shared

log = logging.getLogger(__name__)

PATH = "/runs"
LIST_TITLE, TITLE, TOPIC = "Find and List Runs", "Run Details", "runs"
RELATED = [("runs", "Back To Find/List"), ("certificates", "Certificates")]
LIVE_SECONDS = 4
ICONS = {history.SUCCESS: "", history.WARNING: "warning", history.FAILURE: "error", history.INTERRUPTED: "warning",
         history.RUNNING: "info"}
LEVELS = {"warning": "Warning: ", "error": "Error: "}

# What the pages say, besides CUCM's own sentences (ciscoapps_client.texts).
FOLLOWED = "This run is in progress: the page follows it. It goes on if you leave."
ANOTHER = "A run is in progress already: here it is. Start yours once it has ended."
UPDATE_STORES = ("You are about to update the trust stores of every server: the authorities they lack are added, and the ones "
                 "marked “Remove” are deleted from them. No service restarts.")
RENEW_ONE = "You are about to renew this certificate now, whatever time it has left, and put the new one in service."
RENEW_ONE_ONLY = "You are about to renew this certificate now, whatever time it has left, and install the new one."
RENEW_DUE = ("You are about to renew the certificates that are due, and put them in service. For each one renewed, this "
             "restarts:")
NONE_RENEWED = "No certificate has Renew Automatically: nothing will be renewed."

COLUMNS = (Column("started", "Started"), Column("kind", "Run"), Column("scope", "Certificates"), Column("by", "Started By"),
           Column("duration", "Duration", sort=False), Column("outcome", "Result"))


def duration(run: Run) -> str:
    if run.ended_at is None:
        return ""
    seconds = int((datetime.fromisoformat(run.ended_at) - datetime.fromisoformat(run.started_at)).total_seconds())
    return f"{seconds // 60} min {seconds % 60} s" if seconds >= 60 else f"{seconds} s"


def kind_of(run: Run) -> str:
    """"Renewal", "Renewal (test)", "Renewal (renew now)"..."""
    if run.mode == history.NORMAL:
        return KINDS[run.kind]
    return f"{KINDS[run.kind]} ({'renew now' if run.mode == history.FORCE else 'test'})"


def scope_of(run: Run) -> str:
    return run.scope or "All"


def starter(run: Run) -> str:
    return run.started_by or "Schedule"


class RunPages(Shared):
    """(a part of AdminViews)"""

    def run_routes(self) -> list[Route]:
        return [Route(f"/ui{PATH}", self.run_list), Route(f"/ui{PATH}/{{id:int}}", self.run),
                Route(f"/ui{PATH}/start", self.start_run, methods=["POST"])]

    async def run_list(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        listing = lists.listing(request.query_params, session.lists, "runs", path=PATH, columns=COLUMNS,
                                search=("kind", "scope", "by", "outcome"), sort="started", desc=True)
        shown = listing.show(self.state.engine.history.runs(), {
            "kind": kind_of, "scope": scope_of, "by": starter, "outcome": lambda r: OUTCOMES[r.outcome],
        }, {"started": lambda r: r.id})
        rows = [ListRow([Cell(self.when(r.started_at), to=f"{PATH}/{r.id}"), kind_of(r), scope_of(r), starter(r), duration(r),
                         Cell(OUTCOMES[r.outcome], icon=ICONS[r.outcome])]) for r in shown]
        return self.page("ciscoapps/findlist.html", session, title=LIST_TITLE, topic=TOPIC, listing=listing, name="Runs",
                         object="Run", rows=rows, messages=listing.result,
                         empty="No run yet: the first one is at the time of the Renewal Schedule, or “Check All” on Certificates "
                               "> Certificate.")

    async def run(self, request: Request) -> Response:
        """One run. "live=1": nobody asked, the page loads itself again, and the session goes on aging."""
        id, live = request.path_params["id"], request.query_params.get("live") == "1"
        session, refused = await self._guard(request, post=False, refresh=not live)
        if refused is not None:
            return refused
        book = self.state.engine.history
        run = book.run(id)  # before its lines: once it has ended, they are all there
        if run is None:
            return self.missing(session, title=TITLE, key=id, topic=TOPIC, related=RELATED)
        due = run.kind == history.RENEWAL and run.mode == history.NORMAL
        facts = [Fact("Run", kind_of(run)), Fact("Certificates", scope_of(run) + (f" ({MODES[run.mode].lower()})" if due else "")),
                 Fact("Started", f"{self.when(run.started_at)}, by {starter(run)}")]
        facts += [Fact("Duration", duration(run))] if run.ended_at else []
        groups = [Group(TITLE, facts)]
        if run.results:
            groups.append(Group("Results", grid=Grid(("Certificate or Server", "Result", "Details"), [
                (subject, Cell(ACTIONS.get(action, action), icon="error" if action == history.FAILED else ""), detail)
                for subject, action, detail in run.results])))
        groups.append(Group("Everything It Did", log=self._lines(book.events(id))))
        message = ("info", FOLLOWED) if run.running else (ICONS[run.outcome] or "info", f"{OUTCOMES[run.outcome]}.")
        return self.page("ciscoapps/form.html", session, title=TITLE, topic=TOPIC, related=RELATED, messages=[message],
                         groups=groups, live=(LIVE_SECONDS, f"{PATH}/{id}?live=1") if run.running else None)

    def _lines(self, events: Iterable[Event]) -> str:
        """"02:00:07  cucm-pub tomcat: Warning: ...", in the time zone of the pages."""
        zone = self._zone()
        return "\n".join(f"{datetime.fromisoformat(e.at).astimezone(zone):%H:%M:%S}  {f'{e.subject}: ' if e.subject else ''}"
                         f"{LEVELS.get(e.level, '')}{e.text}" for e in events)

    # ----- to start one ---------------------------------------------------------------------------

    async def start_run(self, request: Request) -> Response:
        session, form, refused = await self._posted(request, back="/certificates")
        if refused is not None:
            return refused
        kind, mode = str(form.get("kind") or ""), str(form.get("mode") or history.NORMAL)
        id = str(form.get("certificate") or "")
        if kind not in KINDS or mode not in MODES or (id and not (id.isascii() and id.isdigit())):
            return self.refusal(request, 400, "Unknown run.")
        cert = next((c for c in self.inventory.certificates() if str(c.id) == id), None)
        if id and cert is None:
            session.flash.append(("error", texts.gone(id)))
            return self._redirect("/certificates")
        changes = kind == history.TRUST or (kind == history.RENEWAL and mode != history.TEST)
        if changes and form.get("action") != "yes":  # the button of the question
            return self._ask_run(session, kind, mode, cert)
        try:
            run = self.state.engine.start(kind, mode, (cert.id,) if cert else None, cert.name if cert else "", session.userid)
        except Busy:
            session.flash.append(("warning", ANOTHER))
            running = self.state.engine.running
            return self._redirect(f"{PATH}/{running}" if running else PATH)
        log.info("%s started run %d", session.userid, run)
        return self._redirect(f"{PATH}/{run}")

    def _ask_run(self, session: Session, kind: str, mode: str, cert: Certificate | None) -> Response:
        common = {"path": f"{PATH}/start", "hidden": {"kind": kind, "mode": mode, "certificate": str(cert.id) if cert else ""}}
        if kind == history.TRUST:
            return self.question(session, title="Update Trust Stores", question=UPDATE_STORES, button=Button("Update", "start"),
                                 back="/trust", topic="trusted-authorities", related=[("trust", "Back To Find/List")],
                                 groups=[Group("What Changes", grid=Grid(("Trust Store or Authority", "Change"),
                                                                         self._trust_changes()))], **common)
        servers = {s.id: s for s in self.inventory.servers()}
        rows = []
        for c in [cert] if cert else [c for c in self.inventory.certificates() if c.enabled]:
            server = servers[c.server_id]
            if not c.restart:
                what = "installed only, no restart"
            elif server.expressway:
                what = f"{server.name} restarts: its calls and registrations are cut"
            elif server.cms:
                what = f"{', '.join(c.cms_services)} restart on {server.name}: its meetings end"
            else:
                on = ", ".join([server.name, *(servers[i].name for i in c.restart_servers if i in servers)])
                what = f"{', '.join(c.restart_services) or 'no service'} restart on {on}"
            rows.append((c.name, what))
        question = RENEW_DUE if cert is None else RENEW_ONE if cert.restart else RENEW_ONE_ONLY
        return self.question(session, title="Renew Certificates", question=question,
                             button=Button("Renew", "start"), back=f"/certificates/{cert.id}" if cert else "/certificates",
                             topic="certificates", related=[("certificates", "Back To Find/List")],
                             groups=[Group("What Restarts", grid=Grid(("Certificate", "What Restarts"), rows,
                                                                      empty=NONE_RENEWED))], **common)
