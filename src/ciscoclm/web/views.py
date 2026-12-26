"""The administrators' pages. Apache maps the public address, https://<host>/clm/..., to /ui/... here.

    GET /ui/about                                 the page after the login
    System > Renewal Schedule, Let's Encrypt Settings, Email Notifications   web/settings.py
    Servers > Server                              web/servers.py
    Certificates > Certificate                    web/certificates.py
    Certificates > Certificate Authority, Trusted Authorities   web/authorities.py
    Certificates > DNS Account                    web/dnsaccounts.py
    Runs > Run History; POST /ui/runs/start       web/runs.py

Two classes of Cisco Apps' library do what is the same in every application. CommonPages: the login, Logout, the inactivity
box, the security headers. PageKit: how a page looks and works, as CUCM's. The files of this folder give the data: no HTML,
except the topics of the online help and two pages that need more than the library's (templates/).

Every administrator manages every server and certificate, and sets every setting. The passwords and keys that Cisco CLM uses
(the servers', the DNS accounts', the mail account's) are kept in the database: they are never shown on a page, not even in a
form that is refused for another field, never logged, never in an address.
"""

from __future__ import annotations

import importlib.metadata
import platform
import socket
from typing import TYPE_CHECKING, Any

import jinja2
from ciscoapps_client import Session
from ciscoapps_client.onlinehelp import Help, Section, Topic
from ciscoapps_client.pages import Entry, Menu, PageKit
from ciscoapps_client.web import CommonPages
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

import ciscoclm
from ciscoclm.dns.providers import PROVIDERS
from ciscoclm.inventory import Inventory
from ciscoclm.net import parse_ip
from ciscoclm.web import authorities, certificates, dnsaccounts, servers, settings
from ciscoclm.web.authorities import AuthorityPages
from ciscoclm.web.certificates import CertificatePages
from ciscoclm.web.dnsaccounts import DnsPages
from ciscoclm.web.runs import RunPages
from ciscoclm.web.servers import ServerPages
from ciscoclm.web.settings import SettingsPages

if TYPE_CHECKING:
    from ciscoclm.server import State

NAME = "Cisco Certificate Lifecycle Manager"
# The login page's too.
NOTICE = "Cisco CLM renews the certificates of Cisco Unified Communications servers and puts them in service."
HTTPS_HEADER = "x-cisco-clm-https"  # set by deploy/apache/cisco-clm-ssl.conf, and only there


def version() -> str:
    """The version that is installed, else the one of the code."""
    try:
        return importlib.metadata.version("cisco-clm")
    except importlib.metadata.PackageNotFoundError:
        return ciscoclm.__version__


def system() -> str:
    """The operating system: "Debian GNU/Linux 13 (trixie)"."""
    try:
        return platform.freedesktop_os_release()["PRETTY_NAME"]
    except (OSError, KeyError):
        return f"{platform.system()} {platform.release()}"


class AdminViews(SettingsPages, ServerPages, CertificatePages, AuthorityPages, DnsPages, RunPages, PageKit, CommonPages):
    help = Help("Cisco CLM Administration Online Help", (  # each topic is a template: templates/help/<id>.html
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
        Section("Servers Menu", (Topic("servers", "Server"),)),
        Section("Certificates Menu", (
            Topic("certificates", "Certificate"),
            Topic("certificate-authorities", "Certificate Authority"),
            Topic("dns-accounts", "DNS Account"),
            Topic("trusted-authorities", "Trusted Authorities"),
        )),
        Section("Runs Menu", (Topic("runs", "Run History"),)),
        Section("Troubleshooting", (Topic("troubleshooting", "Troubleshooting"),)),
    ))

    def __init__(self, state: State) -> None:
        self.state = state
        self.inventory = Inventory(state.store)
        self._server_tests = {}
        self.set_up_common(state.apps, state.cfg.web.admin_base_url, name=NAME)
        self.set_up_pages(jinja2.PackageLoader("ciscoclm.web"), calls=["/servers/", "/runs/"])

    def routes(self) -> list[Route]:
        return [*self.common_routes(), *self.page_routes(), Route("/ui/about", self.about), *self.settings_routes(),
                *self.server_routes(), *self.certificate_routes(), *self.authority_routes(), *self.dns_routes(),
                *self.run_routes()]

    def menus(self, session: Session) -> list[Menu]:
        """The menus. PageKit adds Help at the end."""
        return [
            Menu("System", [Entry(page.title, page.path) for page in settings.PAGES.values()]),
            Menu("Servers", [Entry("Server", "/servers")]),
            Menu("Certificates", [Entry("Certificate", "/certificates"), Entry("Certificate Authority", "/authorities"),
                                  Entry("DNS Account", "/dns"), Entry("Trusted Authorities", "/trust")]),
            Menu("Runs", [Entry("Run History", "/runs")]),
        ]

    def targets(self) -> dict[str, str]:
        """What Related Links may open."""
        return {**{f"settings_{page.name}": page.path for page in settings.PAGES.values()},
                **{name: f"/{name}" for name in ("servers", "certificates", "authorities", "dns", "trust", "runs")}}

    def help_context(self, topic: str) -> dict[str, Any]:
        """What the topics use: the fields, which hold their own descriptions."""
        accounts = {f.label: f for groups in servers.ACCOUNTS.values() for _legend, fields in groups for f in fields}
        return {
            "settings": settings.PAGES,
            "server": {"information": servers.INFORMATION[1], "accounts": list(accounts.values()),
                       "identity": (servers.TLS_PEM, servers.SSH_PORT, servers.HOST_KEY)},
            "certificate": certificates.GROUPS,
            "authority": {"information": (authorities.NAME, authorities.DAYS), "passphrase": authorities.PASSPHRASE,
                          "ways": [(way.word, [f for _legend, fields in way.groups[1:] for f in fields])
                                   for way in authorities.WAYS.values()]},
            "dns": {"information": dnsaccounts.INFORMATION,
                    "providers": [(p.title, dnsaccounts.provider_fields(code)) for code, p in PROVIDERS.items()]},
            "trusted": (authorities.CA_PEM, authorities.RULE, authorities.NOTE),
        }

    def _https(self, request: Request) -> bool:
        """CommonPages asks: did the request come over HTTPS? Apache's header says so. Only Apache can open the Unix socket;
        over TCP, only the trusted proxies are believed."""
        if request.headers.get(HTTPS_HEADER) != "1":
            return False
        web = self.state.cfg.web
        return bool(web.listen_socket) or (request.client is not None and parse_ip(request.client.host) in web.trusted_proxies)

    async def about(self, request: Request) -> Response:
        session, refused = await self._guard(request, post=False)
        if refused is not None:
            return refused
        return self.page("ciscoapps/about.html", session, topic="about", about=[NOTICE], short_name="Cisco CLM", facts=[
            f"System version: {version()}",
            f"Installation: {system()}, Python {platform.python_version()}, server {socket.gethostname()}",
            f"Certificates: {self._certificate_summary()}",
        ])
