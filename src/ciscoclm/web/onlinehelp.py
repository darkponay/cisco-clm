"""CUCM's Help menu: Contents, This Page and About (a mixin of AdminViews).

    GET /ui/about          “About”: the page after login (CUCM's showHome.do): Cisco CLM's
                           version, server, its certificates, the previous login
    GET /ui/help/          “Contents”: the online help's table of contents, by menu
    GET /ui/help/<topic>   one topic, the table of contents on its left

As CUCM's, the online help opens in a window of its own: the menu's links name the window
"HelpSystem" (no script). “This Page” opens the topic of the page it is on: each page has
one (help_topic, from topic_for() unless the page gives its own). The help pages need a
session, as every other page.

A topic is a template, help/<topic>.html, in English as the whole site. Topic ids come
from the fixed list TOPICS, never from the request's path: no other template can be served.
"""

from __future__ import annotations

import importlib.metadata
import logging
import platform
import socket
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from starlette.requests import Request
from starlette.responses import HTMLResponse, Response

import ciscoclm

if TYPE_CHECKING:
    from ciscoapps_client import Session

log = logging.getLogger(__name__)

HELP_PATH = "/help"  # the menu's links open it in the window "HelpSystem" (CUCM's onlinehelp.js)
HELP_DIR = "help"  # the topics' templates, and only them


@dataclass(frozen=True)
class Topic:
    id: str
    title: str


@dataclass(frozen=True)
class Section:
    title: str
    topics: tuple[Topic, ...]


# The table of contents, as CUCM's help orders it: the guide, the overview, then one part per
# menu with a topic per page. Last, what to do when something is wrong.
SECTIONS = (
    Section("About this Guide", (Topic("about-guide", "About this Guide"),)),
    Section("Cisco CLM Administration Overview", (
        Topic("overview", "Cisco CLM Administration Overview"),
        Topic("login", "Login and Sessions"),
        Topic("about", "About Page"),
    )),
    Section("System Menu", (
        Topic("settings-pages", "How the Settings Pages Work"),
        Topic("renewal-schedule", "Renewal Schedule"),
        Topic("lets-encrypt-settings", "Let's Encrypt Settings"),
        Topic("email-notifications", "Email Notifications"),
    )),
    Section("Servers Menu", (
        Topic("servers", "Server"),
    )),
    Section("Certificates Menu", (
        Topic("certificates", "Certificate"),
        Topic("certificate-authorities", "Certificate Authority"),
        Topic("dns-accounts", "DNS Account"),
        Topic("trusted-authorities", "Trusted Authorities"),
    )),
    Section("Runs Menu", (
        Topic("runs", "Run History"),
    )),
    Section("Troubleshooting", (Topic("troubleshooting", "Troubleshooting"),)),
)
TOPICS = {topic.id: topic for section in SECTIONS for topic in section.topics}

# “This Page”: the topic of each page, by its template (topic_for()).
BY_TEMPLATE = {
    "about.html": "about",
    "servers.html": "servers",
    "certificates.html": "certificates",
    "authorities.html": "certificate-authorities",
    "dns.html": "dns-accounts",
    "trust.html": "trusted-authorities",
    "runs.html": "runs",
    "run.html": "runs",
    "servertest.html": "servers",
}
BY_SETTINGS_PAGE = {"renewal": "renewal-schedule", "acme": "lets-encrypt-settings", "notify": "email-notifications"}
# An entry's page, “Add New”, a confirmation or a 404 page, by the list it leads back to.
BY_LIST = {"servers": "servers", "certificates": "certificates", "authorities": "certificate-authorities",
           "dns": "dns-accounts", "trust": "trusted-authorities", "runs": "runs"}


def topic_for(template: str, context: dict) -> str | None:
    """The help topic of a page (“Help > This Page”), from its template and what it shows;
    None for a page without one: “Contents”."""
    if template == "settings.html":
        page = context.get("page")
        return BY_SETTINGS_PAGE.get(getattr(page, "name", ""))
    if template in ("notfound.html", "entry.html", "choose.html"):
        return BY_LIST.get(str(context.get("list_target") or context.get("back")))
    if template == "confirm.html":  # its address says what it is about
        return BY_LIST.get(str(context.get("path")).split("/")[1])
    return BY_TEMPLATE.get(template)


def version() -> str:
    """Cisco CLM's version, as installed (else the package's own)."""
    try:
        return importlib.metadata.version("cisco-clm")
    except importlib.metadata.PackageNotFoundError:
        return ciscoclm.__version__


def system() -> str:
    """The operating system Cisco CLM runs on ("Debian GNU/Linux 13 (trixie)"), for the About
    page's “Installation”, where CUCM's says what it is installed on."""
    try:
        name = platform.freedesktop_os_release().get("PRETTY_NAME")
    except OSError:
        name = None
    return name or f"{platform.system()} {platform.release()}".strip()


# Java's full date and time in English, as CUCM's “User … last logged in … on”: "Tuesday,
# November 24, 2026 2:10 AM CET" (long_date()).
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December")


def long_date(moment: datetime, zone: str) -> str:
    """`moment` (already in the pages' time zone, named `zone`) as CUCM's home page writes a
    date: "Tuesday, November 24, 2026 2:10 AM CET"."""
    day, month = WEEKDAYS[moment.weekday()], MONTHS[moment.month - 1]
    hour = moment.hour % 12 or 12
    return f"{day}, {month} {moment.day}, {moment.year} {hour}:{moment:%M} {'AM' if moment.hour < 12 else 'PM'} {zone}"


class HelpPages:
    """“About” and the online help (a mixin of AdminViews)."""

    # ----- About (CUCM's home page) -----------------------------------------------------

    async def about(self, request: Request) -> Response:
        """The page after login, as CUCM's showHome.do: the version, what Cisco CLM is installed
        on, its certificates, and the administrator's previous login."""
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        return self._render(
            "about.html",
            session,
            title="Cisco Certificate Lifecycle Manager",
            version=version(),
            system=system(),
            python=platform.python_version(),
            host=socket.gethostname(),
            certificates=self._certificates_summary(),
            previous_login=session.previous_login,
        )

    # ----- the online help ----------------------------------------------------------------

    async def redirect_help(self, request: Request) -> Response:
        return self._redirect(HELP_PATH + "/")

    async def help_contents(self, request: Request) -> Response:
        """“Help > Contents”: the table of contents, by menu."""
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        return self._help_page(session, None)

    async def help_topic(self, request: Request) -> Response:
        """One topic (“Help > This Page” opens the page's own); 404 for an id not in TOPICS."""
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        topic = TOPICS.get(request.path_params["topic"])
        if topic is None:
            return self._help_page(session, None, 404)
        return self._help_page(session, topic)

    def _help_page(self, session: Session, topic: Topic | None, status: int = 200) -> Response:
        """The help window's page: the table of contents, and a topic, or “Contents” (topic
        None)."""
        content = self._env.get_template(f"{HELP_DIR}/{topic.id}.html") if topic is not None else None
        sections = [(s.title, [(t.id, t.title) for t in s.topics]) for s in SECTIONS]
        help_url = self.base + HELP_PATH
        html = self._env.get_template("help.html").render(
            base=self.base,
            css=self._css_url,
            apps_help=f"{self.site}/cisco-apps/help",
            help_url=help_url,
            sections=sections,
            topic=topic.id if topic is not None else None,
            title=topic.title if topic is not None else ("Contents" if status == 200 else "Topic Not Found"),
            content=content,
            missing=status == 404,
            session=session,
        )
        return HTMLResponse(html, status_code=status, headers=self._headers)
