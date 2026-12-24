"""Load and validate the configuration: the TOML file, and the settings set on the config page.

The file holds only what Cisco CLM needs before its database and pages exist (BOOTSTRAP: the
database, where the service listens, the config page's own address); the installer writes
it. Every other setting (PAGE_SETTINGS) is set on the config page only: it is kept in the
database (store.settings), else it has its default. parse() takes those as `overrides` and
validates everything the same way, and Config.origins says where each value comes from
("database" or "default"). A page setting written in the file is ignored and reported
(Config.notes). Passwords and keys are never in the file (the config page keeps them in the
database). Unknown or misspelled settings are errors, so a typo never falls back to a default
silently.
"""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ciscoclm.cucm.admins import ADMIN_MAX_AGE, MAX_REFRESH_SECONDS, name_problem
from ciscoclm.net import IPAddress, parse_ip

DEFAULT_PATH = Path("/etc/cisco-clm/config.toml")

SECTIONS = ("cucm", "renewal", "acme", "notify", "web", "database")
# Sections of older versions: accepted, ignored, and reported (Config.notes). None yet: this is
# Cisco CLM's first version.
OBSOLETE_SECTIONS: dict[str, str] = {}
DEFAULT_ADMIN_GROUPS = ("Standard CCM Super Users",)

# The settings the config page sets (kept in the database; never read from the file). The
# others (BOOTSTRAP) stay in the file: Cisco CLM needs them before its database and pages exist.
PAGE_SETTINGS = (
    "cucm.publisher", "cucm.api_user", "cucm.axl_version", "cucm.ca_pem",
    "renewal.enabled", "renewal.time", "renewal.days_before",
    "acme.directory", "acme.contact", "acme.terms_agreed", "acme.dns_servers", "acme.propagation_seconds",
    "acme.preferred_chain",
    "notify.when", "notify.recipients", "notify.sender", "notify.smtp_host", "notify.smtp_port", "notify.security",
    "notify.username",
    "web.timezone", "web.admin_groups", "web.admin_users", "web.admin_refresh_seconds",
)
# The sections each renewal run reads again from the database (server.State.current): a change on their
# pages applies to the next run, without a restart. The others apply when Cisco CLM restarts.
LIVE_SECTIONS = ("renewal", "acme", "notify")
BOOTSTRAP = (
    "database.path", "web.listen_socket", "web.listen_host", "web.listen_port", "web.trusted_proxies",
    "web.admin_base_url",
)
# The config page's menu entries that set the settings (PAGE_SETTINGS).
CUCM_MENU = "System > CUCM Settings"
RENEWAL_MENU = "System > Renewal Schedule"
ACME_MENU = "System > Let's Encrypt Settings"
NOTIFY_MENU = "System > Email Notifications"
ACCESS_MENU = "System > Configuration Site Access"
SETTING_MENUS = (CUCM_MENU, RENEWAL_MENU, ACME_MENU, NOTIFY_MENU, ACCESS_MENU)
# Settings older versions read from the file that no page setting takes as they are: accepted,
# ignored, and reported (Config.notes; {value}: what the file sets). None yet: this is Cisco CLM's
# first version. No secret file and no CA file are ever read, and no domain is added to a login name.
OLD_SETTINGS: dict[str, str] = {}
MAX_PEM = 64 * 1024  # a pasted CA certificate (or chain)
# Let's Encrypt's two services (acme.directory). Certificates of the staging one are trusted by nobody:
# they only prove that a renewal would work, without counting against the limits of the real one.
PRODUCTION, STAGING = "production", "staging"
ACME_DIRECTORIES = {
    PRODUCTION: "https://acme-v02.api.letsencrypt.org/directory",
    STAGING: "https://acme-staging-v02.api.letsencrypt.org/directory",
}
MAX_DAYS_BEFORE = 80  # Let's Encrypt's certificates last 90 days: more would renew them at every run
MIN_PROPAGATION, MAX_PROPAGATION = 60, 3600
NEVER, FAILURE, CHANGE, ALWAYS = "never", "failure", "change", "always"
NOTIFY_WHEN = (NEVER, FAILURE, CHANGE, ALWAYS)
STARTTLS, TLS, PLAIN = "starttls", "tls", "none"
SMTP_SECURITY = (STARTTLS, TLS, PLAIN)

_MISSING = object()


class ConfigError(Exception):
    """The configuration file is missing, unreadable or invalid."""


@dataclass(frozen=True)
class CucmConfig:
    publisher: str
    api_user: str
    axl_version: str
    ca_pem: str = ""  # the CA certificate(s) set on the config page (PEM); empty: the system's authorities


@dataclass(frozen=True)
class RenewalConfig:
    """When the certificates are checked, and how long before their end they are renewed."""

    enabled: bool = True  # False: only the runs asked for on the pages
    time: str = "03:30"  # HH:MM in web.timezone, every day
    days_before: int = 30  # a certificate may have its own


@dataclass(frozen=True)
class AcmeConfig:
    directory: str = PRODUCTION  # ACME_DIRECTORIES
    contact: str = ""  # an email address, or empty
    terms_agreed: bool = False  # Let's Encrypt's subscriber agreement; nothing is ordered without it
    # The DNS servers that read the public records (CAA, _acme-challenge). Empty: the system's. A site
    # whose own DNS server answers for its public domain needs public ones here.
    dns_servers: tuple[str, ...] = ()
    propagation_seconds: int = 900  # how long a new record may take to reach the domain's name servers
    preferred_chain: str = ""  # the common name of the root to prefer when several chains are offered

    @property
    def url(self) -> str:
        return ACME_DIRECTORIES[self.directory]


@dataclass(frozen=True)
class NotifyConfig:
    when: str = NEVER
    recipients: tuple[str, ...] = ()
    sender: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    security: str = STARTTLS
    username: str = ""  # empty: the mail server takes messages without a login


@dataclass(frozen=True)
class WebConfig:
    listen_host: str
    listen_port: int
    listen_socket: str  # Unix socket path; when set, it replaces listen_host/listen_port
    trusted_proxies: frozenset[IPAddress]  # only these may tell us the client's IP (X-Forwarded-For)
    # The users' config page, e.g. https://svc.example.net/clm (empty = no config page).
    admin_base_url: str = ""
    # Time zone of the times shown on the config page (IANA name); empty = the server's.
    timezone: str = ""
    # Who may use the config page: members of these CUCM access control groups,
    # plus the CUCM accounts listed in admin_users. Read from CUCM every
    # admin_refresh_seconds with Cisco CLM's own AXL account.
    admin_groups: tuple[str, ...] = DEFAULT_ADMIN_GROUPS
    admin_users: tuple[str, ...] = ()
    admin_refresh_seconds: int = 60


@dataclass(frozen=True)
class DatabaseConfig:
    path: Path


@dataclass(frozen=True)
class Config:
    path: Path
    cucm: CucmConfig
    renewal: RenewalConfig
    acme: AcmeConfig
    notify: NotifyConfig
    web: WebConfig
    database: DatabaseConfig
    notes: tuple[str, ...] = ()  # worth telling an administrator (an obsolete section, a setting ignored...)
    # Where each PAGE_SETTINGS value comes from: "database" (the config page) or "default".
    origins: Mapping[str, str] = field(default_factory=dict)

    @property
    def cucm_set(self) -> bool:
        """CUCM's address and Cisco CLM's account there are set (its password is checked
        apart: it is a secret). Without them the service starts in setup mode."""
        return bool(self.cucm.publisher and self.cucm.api_user)


class _Section:
    """Typed access to one [section] of the file, with clear error messages."""

    def __init__(self, data: dict[str, Any], name: str) -> None:
        raw = data.get(name, {})
        if not isinstance(raw, dict):
            raise ConfigError(f"[{name}] must be a table")
        self._data = raw
        self._name = name
        self._used: set[str] = set()

    def _get(self, key: str, default: Any) -> Any:
        self._used.add(key)
        if key in self._data:
            return self._data[key]
        if default is _MISSING:
            raise ConfigError(f"missing setting {self._name}.{key}")
        return default

    def unknown_keys(self) -> list[str]:
        return sorted(set(self._data) - self._used)

    def str(self, key: str, default: Any = _MISSING) -> str:
        value = self._get(key, default)
        if not isinstance(value, str):
            raise ConfigError(f"{self._name}.{key} must be a string")
        return value.strip()

    def int(self, key: str, default: Any = _MISSING, *, minimum: int = 0) -> int:
        value = self._get(key, default)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{self._name}.{key} must be an integer")
        if value < minimum:
            raise ConfigError(f"{self._name}.{key} must be at least {minimum}")
        return value

    def bool(self, key: str, default: Any = _MISSING) -> bool:
        value = self._get(key, default)
        if not isinstance(value, bool):
            raise ConfigError(f"{self._name}.{key} must be true or false")
        return value

    def str_list(self, key: str, default: Any = _MISSING) -> tuple[str, ...]:
        value = self._get(key, default)
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ConfigError(f"{self._name}.{key} must be a list of strings")
        return tuple(v.strip() for v in value if v.strip())

    def choice(self, key: str, choices: tuple[str, ...], default: Any = _MISSING) -> str:
        value = self.str(key, default)
        if value not in choices:
            raise ConfigError(f"{self._name}.{key} must be one of: {', '.join(choices)}")
        return value


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def _host(value: str, setting: str) -> str:
    """A bare host name or IP address (no scheme, port, path or IPv6 zone)."""
    if value and "%" not in value and parse_ip(value) is not None:
        return value
    if _HOSTNAME_RE.match(value):
        return value
    raise ConfigError(f"{setting}: {value!r} must be a host name or IP address, without scheme, port or path")


def _admin_url(url: str) -> None:
    """https://, an ASCII host name or IP (browsers send IDN hosts in punycode),
    a valid port, no user name, query or fragment."""
    message = (
        "web.admin_base_url must be an https:// address such as https://host.example.net/clm "
        "(users type their password on that page)"
    )
    if not re.match(r"^https://[^/?#\s@]+(/[^?#\s]*)?$", url):
        raise ConfigError(message)
    parts = urlsplit(url)
    try:
        parts.port  # noqa: B018 - raises ValueError for a bad port
    except ValueError:
        raise ConfigError(f"{message}: bad port") from None
    host = parts.hostname or ""
    if not host or not host.isascii():
        raise ConfigError(f"{message}; write an international host name in its xn-- (punycode) form")
    if parse_ip(host) is None and not _HOSTNAME_RE.match(host):
        raise ConfigError(message)


def _web(web: _Section) -> WebConfig:
    host = web.str("listen_host", "127.0.0.1")
    if parse_ip(host) is None:
        raise ConfigError("web.listen_host must be an IP address (normally 127.0.0.1, behind Apache)")
    proxies = []
    for value in web.str_list("trusted_proxies", ["127.0.0.1", "::1"]):
        ip = parse_ip(value)
        if ip is None:
            raise ConfigError(f"web.trusted_proxies: not an IP address: {value!r}")
        proxies.append(ip)
    port = web.int("listen_port", 8088, minimum=1)
    if port > 65535:
        raise ConfigError("web.listen_port must be at most 65535")
    socket_path = web.str("listen_socket", "")
    if socket_path and not socket_path.startswith("/"):
        raise ConfigError("web.listen_socket must be an absolute path, e.g. /run/cisco-clm/http.sock")
    admin_url = web.str("admin_base_url", "").rstrip("/")
    if admin_url:
        _admin_url(admin_url)
    timezone = web.str("timezone", "")
    if timezone:
        try:
            ZoneInfo(timezone)
        except (ZoneInfoNotFoundError, ValueError):
            raise ConfigError(
                f"web.timezone: unknown time zone {timezone!r} (an IANA name such as Europe/Paris; "
                "the system's time zone data must be installed)"
            ) from None
    groups = _names(web.str_list("admin_groups", list(DEFAULT_ADMIN_GROUPS)), "web.admin_groups")
    users = _names(web.str_list("admin_users", []), "web.admin_users")
    if admin_url and not groups and not users:
        raise ConfigError(
            "web.admin_groups and web.admin_users are both empty: nobody could log in to the config page"
        )
    admin_refresh = web.int("admin_refresh_seconds", 60, minimum=30)
    if admin_refresh > MAX_REFRESH_SECONDS:
        raise ConfigError(
            f"web.admin_refresh_seconds must be at most {MAX_REFRESH_SECONDS}: without a read of the admin list "
            f"for {ADMIN_MAX_AGE // 60} minutes, nobody is let in to the config page"
        )
    return WebConfig(
        listen_host=host,
        listen_port=port,
        listen_socket=socket_path,
        trusted_proxies=frozenset(proxies),
        admin_base_url=admin_url,
        timezone=timezone,
        admin_groups=groups,
        admin_users=users,
        admin_refresh_seconds=admin_refresh,
    )


_TIME_RE = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
_EMAIL_RE = re.compile(r'^[^\s@<>,;:"\\()\[\]]{1,64}@[^\s@<>,;:"\\()\[\]]{1,253}$')


def _email(value: str, setting: str) -> str:
    if not value.isascii() or not _EMAIL_RE.match(value) or not _HOSTNAME_RE.match(value.rsplit("@", 1)[1]):
        raise ConfigError(f"{setting}: {value!r} is not an email address")
    return value


def _renewal(renewal: _Section) -> RenewalConfig:
    time = renewal.str("time", "03:30")
    if not _TIME_RE.match(time):
        raise ConfigError("renewal.time must be a time of day like 03:30")
    days = renewal.int("days_before", 30, minimum=1)
    if days > MAX_DAYS_BEFORE:
        raise ConfigError(f"renewal.days_before must be at most {MAX_DAYS_BEFORE}")
    return RenewalConfig(enabled=renewal.bool("enabled", True), time=time, days_before=days)


def _acme(acme: _Section) -> AcmeConfig:
    contact = acme.str("contact", "")
    if contact:
        _email(contact, "acme.contact")
    servers = []
    for value in acme.str_list("dns_servers", []):
        ip = parse_ip(value)
        if ip is None:
            raise ConfigError(f"acme.dns_servers: not an IP address: {value!r}")
        servers.append(str(ip))
    seconds = acme.int("propagation_seconds", 900, minimum=MIN_PROPAGATION)
    if seconds > MAX_PROPAGATION:
        raise ConfigError(f"acme.propagation_seconds must be at most {MAX_PROPAGATION}")
    return AcmeConfig(
        directory=acme.choice("directory", tuple(ACME_DIRECTORIES), PRODUCTION),
        contact=contact,
        terms_agreed=acme.bool("terms_agreed", False),
        dns_servers=tuple(servers),
        propagation_seconds=seconds,
        preferred_chain=acme.str("preferred_chain", ""),
    )


def _notify(notify: _Section) -> NotifyConfig:
    recipients = tuple(_email(v, "notify.recipients") for v in notify.str_list("recipients", []))
    sender = notify.str("sender", "")
    if sender:
        _email(sender, "notify.sender")
    host = notify.str("smtp_host", "")
    if host:
        _host(host, "notify.smtp_host")
    port = notify.int("smtp_port", 587, minimum=1)
    if port > 65535:
        raise ConfigError("notify.smtp_port must be at most 65535")
    when = notify.choice("when", NOTIFY_WHEN, NEVER)
    username = notify.str("username", "")
    security = notify.choice("security", SMTP_SECURITY, STARTTLS)
    if when != NEVER and not (recipients and sender and host):
        raise ConfigError("notify.when needs notify.recipients, notify.sender and notify.smtp_host")
    if username and security == PLAIN:
        raise ConfigError("notify.username needs notify.security: a password is never sent in clear")
    return NotifyConfig(when=when, recipients=recipients, sender=sender, smtp_host=host, smtp_port=port,
                        security=security, username=username)


def _names(values: tuple[str, ...], setting: str) -> tuple[str, ...]:
    """CUCM group names or user IDs, without duplicates (compared ignoring case)."""
    out: list[str] = []
    for value in values:
        problem = name_problem(value)
        if problem is not None:
            raise ConfigError(f"{setting}: {value!r}: {problem}")
        if value.casefold() not in {v.casefold() for v in out}:
            out.append(value)
    return tuple(out)


def setting_menu(key: str) -> str:
    """The config page's menu entry that sets a PAGE_SETTINGS key ("cucm.publisher")."""
    if key.startswith("cucm."):
        return CUCM_MENU
    if key.startswith("renewal."):
        return RENEWAL_MENU
    if key.startswith("acme."):
        return ACME_MENU
    if key.startswith("notify."):
        return NOTIFY_MENU
    return ACCESS_MENU


def default_path() -> Path:
    return Path(os.environ.get("CISCO_CLM_CONFIG", DEFAULT_PATH))


def load(path: str | Path | None = None, overrides: Mapping[str, Any] | None = None) -> Config:
    """Read and validate the configuration file, with the config page's settings
    (`overrides`: {"section.key": value}, store.settings())."""
    path = Path(path) if path else default_path()
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError:
        raise ConfigError(f"configuration file not found: {path}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{path}: not UTF-8 text") from None
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror or exc}") from None
    return parse(data, path, overrides)


def _shown(value: Any) -> str:
    """An ignored value, for a note: as it is if it is printable text, else escaped."""
    return value if isinstance(value, str) and value.isprintable() else repr(value)


def _ignored_note(keys: list[str]) -> str:
    """What to tell an admin whose config.toml still sets page settings (ignored)."""
    menus = [menu for menu in SETTING_MENUS if any(setting_menu(key) == menu for key in keys)]
    them = "it" if len(keys) == 1 else "them"
    return (f"config.toml still sets {', '.join(keys)}: ignored, {'it is' if len(keys) == 1 else 'they are'} set on "
            f"the config page only ({'; '.join(menus)}). Remove {them} from config.toml (set {them} there first if "
            f"{'it is' if len(keys) == 1 else 'they are'} not set yet).")


def _merged(data: dict[str, Any], overrides: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    """The file's settings less the ones it may no longer set (page settings, OLD_SETTINGS),
    plus the config page's; where each page setting comes from; and the notes on what the
    file still sets in vain."""
    unknown = sorted(set(overrides) - set(PAGE_SETTINGS))
    if unknown:
        raise ConfigError(f"settings that the config page may not set: {', '.join(unknown)}")
    merged = {name: dict(value) if isinstance(value, dict) else value for name, value in data.items()}
    ignored = {}  # known keys only, and their values: a misspelled one stays an error
    for key in (*PAGE_SETTINGS, *OLD_SETTINGS):
        section, name = key.split(".", 1)
        if isinstance(merged.get(section), dict) and name in merged[section]:
            ignored[key] = merged[section].pop(name)
    for key, value in overrides.items():
        section, name = key.split(".", 1)
        merged.setdefault(section, {})
        if not isinstance(merged[section], dict):
            raise ConfigError(f"[{section}] must be a table")
        merged[section][name] = value
    origins = {key: "database" if key in overrides else "default" for key in PAGE_SETTINGS}
    pages = [key for key in ignored if key in PAGE_SETTINGS]
    notes = [_ignored_note(pages)] if pages else []
    notes += [OLD_SETTINGS[key].format(value=_shown(value)) for key, value in ignored.items() if key in OLD_SETTINGS]
    return merged, origins, notes


def parse(data: dict[str, Any], path: Path, overrides: Mapping[str, Any] | None = None) -> Config:
    data, origins, ignored = _merged(data, overrides or {})
    unknown = sorted(set(data) - set(SECTIONS) - set(OBSOLETE_SECTIONS))
    if unknown:
        raise ConfigError(f"unknown section or setting at top level: {', '.join(unknown)}")
    cucm = _Section(data, "cucm")
    renewal = _Section(data, "renewal")
    acme = _Section(data, "acme")
    notify = _Section(data, "notify")
    web = _Section(data, "web")
    database = _Section(data, "database")

    # Not set yet on a new install (setup mode: the config page's setup wizard sets them).
    publisher = cucm.str("publisher", "")
    if publisher:
        publisher = _host(publisher, "cucm.publisher")
    ca_pem = cucm.str("ca_pem", "")
    if ca_pem and (len(ca_pem) > MAX_PEM or "-----BEGIN CERTIFICATE-----" not in ca_pem):
        raise ConfigError("cucm.ca_pem must be one or more PEM certificates (-----BEGIN CERTIFICATE-----)")

    cfg = Config(
        path=path,
        cucm=CucmConfig(
            publisher=publisher,
            api_user=cucm.str("api_user", ""),
            axl_version=cucm.str("axl_version", "15.0"),
            ca_pem=ca_pem,
        ),
        renewal=_renewal(renewal),
        acme=_acme(acme),
        notify=_notify(notify),
        web=_web(web),
        database=DatabaseConfig(path=Path(database.str("path", "/var/lib/cisco-clm/cisco-clm.db"))),
        notes=(*(note for name, note in OBSOLETE_SECTIONS.items() if name in data), *ignored),
        origins=origins,
    )

    for section in (cucm, renewal, acme, notify, web, database):
        extra = section.unknown_keys()
        if extra:
            raise ConfigError(f"unknown setting(s) in [{section._name}]: {', '.join(extra)}")
    return cfg
