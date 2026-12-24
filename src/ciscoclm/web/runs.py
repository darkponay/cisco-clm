"""Runs > Run History: what each run did, line by line, and the buttons that start one.

    GET  /ui/runs              the runs, the latest first
    GET  /ui/runs/<id>         one run: how it ended for each certificate, and everything it did
    POST /ui/runs/start        “Check”, “Test Renewal”, “Renew Now”... of the other pages

One run at a time (engine.py): it goes on whatever the browser does. While it lasts, its page loads itself
again every few seconds (no script); those loads do not keep the session alive. A run that restarts services
asks for a confirmation first.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ciscoclm import history
from ciscoclm.engine import Busy
from ciscoclm.history import ACTIONS, KINDS, MODES, OUTCOMES, Run
from ciscoclm.web import findlist
from ciscoclm.web.entry import EntryPages
from ciscoclm.web.findlist import SEARCH_OPS, matches, text_key

log = logging.getLogger(__name__)

PATH = "/runs"
LIVE_SECONDS = 4
SMALL = 16 * 1024
SEARCH = {"kind": "Run", "scope": "Certificates", "by": "Started By", "outcome": "Result"}
SORTS = {
    "started": lambda r: r["run"].id,
    "kind": lambda r: text_key(r["kind"]),
    "scope": lambda r: text_key(r["scope"]),
    "by": lambda r: text_key(r["by"]),
    "outcome": lambda r: text_key(r["outcome"]),
}
NOT_FOUND = "This run is not in the database (or no longer is)."
ICONS = {history.SUCCESS: "ok", history.WARNING: "warning", history.FAILURE: "error", history.INTERRUPTED: "warning",
         history.RUNNING: "info"}


def duration(run: Run) -> str:
    if run.ended_at is None:
        return ""
    seconds = int((datetime.fromisoformat(run.ended_at) - datetime.fromisoformat(run.started_at)).total_seconds())
    return f"{seconds // 60} min {seconds % 60} s" if seconds >= 60 else f"{seconds} s"


def described(run: Run) -> dict[str, Any]:
    """A run as the pages show it."""
    kind = KINDS[run.kind]
    if run.mode != history.NORMAL:
        kind = f"{kind} ({'renew now' if run.mode == history.FORCE else 'test'})"
    return {"run": run, "kind": kind, "scope": run.scope or "All", "by": run.started_by or "Schedule",
            "outcome": OUTCOMES[run.outcome], "icon": ICONS[run.outcome], "duration": duration(run)}


class RunPages(EntryPages):
    """(a mixin of AdminViews)"""

    def run_routes(self) -> list[Route]:
        return [Route(f"/ui{PATH}", self.runs), Route(f"/ui{PATH}/{{id:int}}", self.run_page),
                Route(f"/ui{PATH}/start", self.run_start, methods=["POST"], max_body_size=SMALL)]

    async def runs(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        found = findlist.listing(request.query_params, session.lists, "runs", path=PATH, fields=SEARCH,
                                 default_field="kind", sorts=SORTS, default_sort="")
        rows = [described(r) for r in self.state.engine.history.runs()]
        return self._render("runs.html", session, title="Find and List Runs", listing=found, fields=SEARCH, ops=SEARCH_OPS,
                            rows=found.show(rows, lambda r: matches([r[found.field]], found.op, found.query), SORTS))

    async def run_page(self, request: Request) -> Response:
        live = request.query_params.get("live") == "1"
        session, refused = await self._guard(request, post=False, refresh=not live)
        if refused is not None:
            return refused
        log_book = self.state.engine.history
        run = log_book.run(request.path_params["id"])
        if run is None:
            return await self._missing(session, "Run Details", "runs", NOT_FOUND)
        return self._render(
            "run.html", session, title="Run Details", row=described(run), mode=MODES[run.mode],
            results=[(subject, ACTIONS.get(action, action), detail) for subject, action, detail in run.results],
            events=log_book.events(run.id), live_seconds=LIVE_SECONDS if run.running else 0, now=time.time_ns() // 10**6)

    async def run_start(self, request: Request) -> Response:
        session, form, refused = await self._entry_form(request, "/certificates")
        if refused is not None:
            return refused
        kind, mode = str(form.get("kind") or ""), str(form.get("mode") or history.NORMAL)
        id = str(form.get("certificate") or "")
        if kind not in KINDS or mode not in MODES or (id and not (id.isascii() and id.isdigit())):
            return self._refuse(400, "Unknown run.")
        cert = self.inventory.certificate(int(id)) if id else None
        if id and cert is None:
            session.flash.append(("error", "This certificate is not in the database (or no longer is)."))
            return self._redirect("/certificates")
        back = f"/certificates/{cert.id}" if cert else "/trust" if kind == history.TRUST else "/certificates"
        changes = kind == history.TRUST or (kind == history.RENEWAL and mode != history.TEST)
        if changes and form.get("confirm") != "1":
            return self._confirm_run(session, kind, mode, cert, back)
        try:
            run = self.state.engine.start(kind, mode, (cert.id,) if cert else None, cert.name if cert else "",
                                          session.userid)
        except Busy:
            session.flash.append(("warning", "A run is in progress already: here it is. Start yours once it has ended."))
            running = self.state.engine.running
            return self._redirect(f"{PATH}/{running}" if running else PATH)
        log.info("%s started run %d", session.userid, run)
        return self._redirect(f"{PATH}/{run}")

    def _confirm_run(self, session, kind: str, mode: str, cert, back: str) -> Response:
        hidden: Mapping[str, str] = {"confirm": "1", "kind": kind, "mode": mode, "certificate": str(cert.id) if cert else ""}
        if kind == history.TRUST:
            question = ("You are about to update the trust stores of every server: the authorities they lack are added, and "
                        "the ones marked “Remove” are deleted from them. No service restarts.")
            return self._confirm(session, title="Update Trust Stores", path=f"{PATH}/start", button="Update", cancel=back,
                                 question=question, hidden=hidden, facts=self._trust_changes())
        facts = []
        servers = {s.id: s for s in self.inventory.servers()}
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
            facts.append((c.name, what, ""))
        question = ("You are about to renew this certificate now, whatever time it has left, and put the new one in service."
                    if cert else "You are about to renew the certificates that are due, and put them in service. For each "
                                 "one renewed, this restarts:")
        return self._confirm(session, title="Renew Certificates", path=f"{PATH}/start", button="Renew", cancel=back,
                             question=question, hidden=hidden, facts=facts, legend="What Restarts")
