"""Command line.

    voice-clm settings                   every setting the config page sets: its value, and where it comes from (the
                                         config page or the default); the mail account's password: where only
    voice-clm check                      test the host's common login (voice-apps) and the database
    voice-clm certificates               the certificates managed, as last read on the servers: their end, and what is
                                         wrong; 1 if one needs attention (for a monitoring system)
    voice-clm serve                      the service

Every setting but the bootstrap file's (/etc/voice-clm/config.toml) is set on the config page: no command changes one.
The login, the administrators, CUCM's settings and the time zone are voice-apps' ("voice-apps check" tests them).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sqlite3
import sys
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from voiceapps_client import Unavailable, VoiceApps

from voiceclm import config as config_mod
from voiceclm.config import (
    ACME_MENU,
    BOOTSTRAP,
    NOTIFY_MENU,
    PAGE_SETTINGS,
    SETTING_MENUS,
    Config,
    ConfigError,
    setting_menu,
)
from voiceclm.inventory import Inventory, InventoryError
from voiceclm.notify import SMTP_PASSWORD
from voiceclm.server import APP
from voiceclm.status import status_of
from voiceclm.store import Store, StoreError

log = logging.getLogger("voiceclm")


# ----- the config page's settings ------------------------------------------


def secret_text(store: Store, name: str) -> str:
    """Where another password comes from, for voice-clm settings: never its value."""
    info = store.secret_info(name)
    if info is None:
        return "not set"
    at, by = info
    return f"set on the config page {at}" + (f" by {by}" if by else "")


def origin_text(cfg: Config, key: str, info: Mapping[str, tuple[str, str | None]]) -> str:
    """Where a PAGE_SETTINGS value comes from: database (when, by whom) or default."""
    origin = cfg.origins.get(key, "default")
    if origin == "database" and key in info:
        at, by = info[key]
        return f"database (set on the config page {at}" + (f" by {by})" if by else ")")
    return origin


def _printable(text: str) -> str:
    """A value for the terminal: control characters as escapes, never sent as they are."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def setting_text(cfg: Config, key: str) -> str:
    """A setting's effective value, in TOML syntax."""
    section, name = key.split(".", 1)
    value = getattr(getattr(cfg, section), name)

    def toml(value: Any) -> str:
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, int):
            return str(value)
        if isinstance(value, (tuple, list)):
            return "[" + ", ".join(toml(v) for v in value) + "]"
        if isinstance(value, (set, frozenset)):
            return "[" + ", ".join(toml(v) for v in sorted(value, key=str)) + "]"
        return json.dumps("" if value is None else str(value), ensure_ascii=False)

    return _printable(toml(value))


def settings_summary(cfg: Config) -> str:
    """One line for voice-clm check: where the settings come from."""
    counts = Counter(cfg.origins.get(key, "default") for key in PAGE_SETTINGS)
    return f"{counts['database']} set on the config page, {counts['default']} default (see \"voice-clm settings\")"


def refuse_root(database: Path) -> None:
    """As root, refuse to open a database that belongs to another user (the voice-clm user):
    files root would leave next to it (its -wal and -shm) could stop the service. Run the
    command line as that user: sudo -u voice-clm voice-clm ..."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != 0:
        return
    try:
        owner = database.parent.stat().st_uid
    except OSError:
        return  # not there yet: nothing of the service's to spoil
    if owner != 0:
        raise ConfigError(f"run voice-clm as the owner of {database.parent} (sudo -u voice-clm voice-clm ...), not as "
                          "root")


def effective_config(path: str | Path | None) -> Config:
    """The bootstrap file and the settings set on the config page (kept in the database). A
    new install has no database yet: the bootstrap file and the defaults."""
    cfg = config_mod.load(path)
    database = cfg.database.path
    refuse_root(database)
    if not database.exists():
        return cfg
    store = Store(database)
    try:
        overrides = store.settings()
    finally:
        store.close()
    return config_mod.load(path, overrides) if overrides else cfg


class Context:
    """The storage and voice-apps, opened only when a command needs them."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self._apps: VoiceApps | None = None
        self._store: Store | None = None

    @property
    def apps(self) -> VoiceApps:
        if self._apps is None:
            self._apps = VoiceApps(APP)
        return self._apps

    @property
    def store(self) -> Store:
        if self._store is None:
            self._store = Store(self.cfg.database.path)
        return self._store

    async def aclose(self) -> None:
        if self._apps is not None:
            await self._apps.aclose()
        if self._store is not None:
            self._store.close()


# ----- the commands ---------------------------------------------------------


async def cmd_settings(cfg: Config, args: argparse.Namespace, ctx: Context) -> int:
    """Every setting the config page sets, its value and where it comes from; the mail account's
    password: only where it comes from, never what it is. Nothing is changed: settings are changed on
    the config page only."""
    info = ctx.store.setting_info()
    print(f"Configuration file  {cfg.path}")
    for note in cfg.notes:
        print(f"WARNING: {note}")
    print("Origins: database = set on the config page; default = CLM's own")
    print()
    print("In config.toml only (CLM needs them before its database and pages exist; the installer writes them):")
    for key in BOOTSTRAP:
        print(f"  {key:<38} {setting_text(cfg, key)}")
    for menu in SETTING_MENUS:
        print()
        print(menu)
        for key in PAGE_SETTINGS:
            if setting_menu(key) == menu:
                print(f"  {key:<38} {setting_text(cfg, key):<32} {origin_text(cfg, key, info)}")
        if menu == ACME_MENU:
            for directory, (url, at, _by) in Inventory(ctx.store).acme_accounts().items():
                print(f"  {'Account (' + directory + ')':<38} {url or 'not registered yet'} ({at})")
        if menu == NOTIFY_MENU:
            print(f"  {'Mail account password':<38} {secret_text(ctx.store, SMTP_PASSWORD)}")
    print()
    print("The administrators, CUCM's settings and the time zone: voice-apps (Navigation > Voice Apps Administration).")
    return 0


async def cmd_check(cfg: Config, args: argparse.Namespace, ctx: Context) -> int:
    """Test the host's common login (voice-apps) and the database; 1 when voice-apps does not answer."""
    print(f"Configuration  {cfg.path}")
    for note in cfg.notes:
        print(f"               WARNING: {note}")
    print(f"Settings       {settings_summary(cfg)}")
    problem = None
    try:
        shared = await ctx.apps.settings()
    except Unavailable:
        problem = f"voice-apps does not answer on {ctx.apps.socket}: nobody can log in (systemctl status voice-apps)"
    if problem:
        print(f"Login          {problem}")
    else:
        zone = shared.timezone or "the server's"
        print(f"Login          voice-apps answers on {ctx.apps.socket}: CUCM publisher "
              f"{shared.publisher or 'not set up yet'}, time zone {zone}")
    # Opened by the settings above, or here.
    print(f"Database       {ctx.store.path}: OK")
    return 1 if problem else 0


async def cmd_certificates(cfg: Config, args: argparse.Namespace, ctx: Context) -> int:
    """The certificates, as the last run or check read them. Nothing is asked of a server."""
    inventory = Inventory(ctx.store)
    servers, states = {s.id: s for s in inventory.servers()}, inventory.states()
    days = config_mod.load(cfg.path, ctx.store.settings()).renewal.days_before
    attention = 0
    for cert in inventory.certificates():
        server = servers[cert.server_id]
        status = status_of(cert, states.get(cert.id), days)
        attention += status.attention
        end = status.cert.not_after[:10] if status.cert is not None else "-"
        print(f"{cert.name:<32} {server.name + ' ' + cert.service:<32} {end:<12} {status.text}")
    if not servers:
        print("No server yet: add one on the config page (Servers > Server)")
    return 1 if attention else 0


# ----- serve ----------------------------------------------------------------


def serve(cfg: Config) -> int:
    import uvicorn  # noqa: PLC0415 - not needed by the other commands

    from voiceclm.server import State, create_app  # noqa: PLC0415
    from voiceclm.web.views import AdminViews  # noqa: PLC0415

    for note in cfg.notes:
        log.warning("%s", note)
    state = State(cfg, store=Store(cfg.database.path), apps=VoiceApps(APP))
    admin = None
    if cfg.web.admin_base_url:
        admin = AdminViews(state)
        log.info("config page enabled at %s", cfg.web.admin_base_url)
    where = (
        {"uds": cfg.web.listen_socket}
        if cfg.web.listen_socket
        else {"host": cfg.web.listen_host, "port": cfg.web.listen_port}
    )
    uvicorn.Server(
        uvicorn.Config(
            create_app(state, admin=admin),
            **where,
            proxy_headers=False,  # nothing here uses the client's address
            server_header=False,
            timeout_keep_alive=75,
            timeout_graceful_shutdown=25,  # a request in progress finishes within the unit's TimeoutStopSec=30
            access_log=False,  # Apache logs requests; CLM logs refusals and errors
            log_config=None,
        )
    ).run()
    return 0


# ----- argument parsing -----------------------------------------------------

COMMAND = "voice-clm"


class _HelpFormatter(argparse.HelpFormatter):
    """argparse's own, except that wrapping a help text never cuts "voice-clm" (the command,
    its user, its paths) at its hyphen: it is wrapped as one word, with a non-breaking hyphen."""

    HELD = COMMAND.replace("-", "‑")

    def _split_lines(self, text: str, width: int) -> list[str]:
        lines = super()._split_lines(text.replace(COMMAND, self.HELD), width)
        return [line.replace(self.HELD, COMMAND) for line in lines]

    def _fill_text(self, text: str, width: int, indent: str) -> str:
        return super()._fill_text(text.replace(COMMAND, self.HELD), width, indent).replace(self.HELD, COMMAND)


class _Parser(argparse.ArgumentParser):
    """An ArgumentParser with _HelpFormatter; add_subparsers makes the subcommands' parsers
    of this class too."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("formatter_class", _HelpFormatter)
        super().__init__(*args, **kwargs)


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="voice-clm", description="CLM (Certificate Lifecycle Manager)")
    parser.add_argument("-c", "--config", help="the bootstrap file (default: $VOICE_CLM_CONFIG or /etc/voice-clm/config.toml)")
    parser.add_argument("-v", "--verbose", action="store_true", help="show progress messages")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser(
        "settings", help="every setting the config page sets: its value and where it comes from (never a password)"
    ).set_defaults(func=cmd_settings)
    sub.add_parser("check", help="test the host's common login and the database").set_defaults(func=cmd_check)
    sub.add_parser(
        "certificates", help="the certificates managed, as last read: exit status 1 if one needs attention"
    ).set_defaults(func=cmd_certificates)
    sub.add_parser("serve", help="run the service").set_defaults(func=None)
    return parser


async def _run(cfg: Config, args: argparse.Namespace) -> int:
    ctx = Context(cfg)
    try:
        return await args.func(cfg, args, ctx)
    finally:
        await ctx.aclose()


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose or args.command == "serve" else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s" if args.command == "serve" else "%(levelname)s %(message)s",
    )
    # httpx logs every request URL at INFO; keep that out of normal output.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        cfg = effective_config(args.config)
        if args.command == "serve":
            return serve(cfg)
        return asyncio.run(_run(cfg, args))
    except (ConfigError, StoreError, InventoryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except sqlite3.Error as exc:
        print(f"error: database {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
