"""The command line: cisco-clm settings (every setting and where it comes from, never a password), cisco-clm check (the
common login and the database), and the service's start. ("cisco-clm certificates": test_status.py.)"""

import argparse
import asyncio
import contextlib
import dataclasses
import logging
import re
from pathlib import Path

import pytest
import uvicorn
from ciscoapps_client.testing import PUBLISHER, FakeCiscoApps

from ciscoclm import cli, config
from ciscoclm import server as server_module
from ciscoclm.config import BOOTSTRAP, PAGE_SETTINGS
from ciscoclm.store import Store

EXAMPLE = Path(__file__).resolve().parents[1] / "config.example.toml"
URL = "https://svc.example.test/clm"
MAIL_SECRET = "Mail-Secret-4f9a!"


class FakeContext(cli.Context):
    """The commands' context, with a stand-in for cisco-apps (`fake`)."""

    def __init__(self, cfg, fake=None):
        super().__init__(cfg)
        self.fake = fake or FakeCiscoApps("cisco-clm")
        self._apps = self.fake.client()


def make(tmp_path):
    cfg = config.load(EXAMPLE)
    cfg = dataclasses.replace(cfg, database=config.DatabaseConfig(tmp_path / "db"))
    return cfg, FakeContext(cfg)


def run(func, cfg, ctx, **kw):
    async def go():
        try:
            return await func(cfg, argparse.Namespace(**kw), ctx)
        finally:
            await ctx.aclose()

    return asyncio.run(go())


def config_file(tmp_path, extra=""):
    path = tmp_path / "config.toml"
    path.write_text(f"""[database]
path = "{(tmp_path / 'cisco-clm.db').as_posix()}"
[web]
listen_socket = ""
admin_base_url = "{URL}"
{extra}""", encoding="utf-8")
    return path


@contextlib.contextmanager
def db(tmp_path):
    store = Store(tmp_path / "cisco-clm.db")
    try:
        yield store
    finally:
        store.close()


def main(capsys, *argv):
    status = cli.main(list(argv))
    out, err = capsys.readouterr()
    return status, out, err


def test_main_reports_config_errors(tmp_path, capsys):
    bad = tmp_path / "c.toml"
    bad.write_text('[web]\nadmin_base_url = "http://svc.example.net/clm"\n', encoding="utf-8")
    assert cli.main(["-c", str(bad), "check"]) == 2
    assert "web.admin_base_url must be an https:// address" in capsys.readouterr().err


def test_the_commands_are_the_ones_the_help_lists():
    parser = cli._parser()
    for name, func in (("settings", cli.cmd_settings), ("check", cli.cmd_check), ("certificates", cli.cmd_certificates)):
        assert f"cisco-clm {name}" in cli.__doc__ and parser.parse_args([name]).func is func
    for gone in ("setup-code", "admins"):  # the login, the setup and the administrators are cisco-apps'
        assert gone not in cli.__doc__
        with pytest.raises(SystemExit):
            parser.parse_args([gone])


# ----- cisco-clm settings ------------------------------------------------------------------


def setting_lines(out):
    """cisco-clm settings: {key: its line}."""
    found = {}
    for line in out.splitlines():
        match = re.match(r"  ([a-z_]+\.[a-z_]+) ", line)
        if match:
            assert match.group(1) not in found, f"{match.group(1)} listed twice"
            found[match.group(1)] = line
    return found


def test_settings_lists_every_setting_with_its_value_and_origin(tmp_path, capsys):
    path = config_file(tmp_path, extra='[renewal]\ntime = "12:05"\n')  # ignored: a page setting
    with db(tmp_path) as store:
        store.set_settings({"renewal.time": "22:05", "notify.recipients": ["admin@example.net"]}, by="axluser")
        store.set_settings({"renewal.days_before": 20})  # no one named
    status, out, err = main(capsys, "-c", str(path), "settings")
    assert status == 0 and not err
    lines = setting_lines(out)
    assert set(lines) == set(PAGE_SETTINGS) | set(BOOTSTRAP)
    assert re.search(r'"22:05"\s+database \(set on the config page \d{4}-\d\d-\d\dT[^ ]+ by axluser\)$',
                     lines["renewal.time"])  # never the file's "12:05"
    assert re.search(r'\["admin@example\.net"\]\s+database \(set on the config page', lines["notify.recipients"])
    assert re.search(r"20\s+database \(set on the config page [^ ]+\)$", lines["renewal.days_before"])
    assert re.search(r'""\s+default$', lines["notify.smtp_host"]) and re.search(r"\[\]\s+default$", lines["acme.dns_servers"])
    assert f'"{URL}"' in lines["web.admin_base_url"]
    # Grouped by the config page's menu entry that sets them, the bootstrap ones first.
    menus = [out.index(f"\n{menu}\n") for menu in cli.SETTING_MENUS]
    assert menus == sorted(menus) and len(menus) == 3
    assert out.index("  database.path") < menus[0] < out.index("  renewal.time") < menus[1]
    assert re.search(r"\n  Mail account password\s+not set\n", out)
    assert "WARNING: config.toml still sets renewal.time: ignored, it is set on the config page only" in out
    assert "Origins: database = set on the config page; default = Cisco CLM's own" in out
    assert out.rstrip().endswith("the time zone: cisco-apps (Navigation > Cisco Apps Administration).")


def test_settings_never_prints_a_password(tmp_path, capsys, caplog):
    path = config_file(tmp_path)
    with db(tmp_path) as store:
        store.set_secret("smtp_password", MAIL_SECRET, by="axluser")
    with caplog.at_level(logging.DEBUG):
        status, out, err = main(capsys, "-c", str(path), "settings")
    assert status == 0 and re.search(r"Mail account password\s+set on the config page [^ ]+ by axluser\n", out)
    assert MAIL_SECRET not in out + err + caplog.text


def test_settings_values_never_reach_the_terminal_as_control_characters(tmp_path):
    cfg = config.load(config_file(tmp_path))
    odd = dataclasses.replace(cfg, acme=dataclasses.replace(cfg.acme, contact="x\x1b]0;title\x07\x9b2J"))
    text = cli.setting_text(odd, "acme.contact")
    assert not any(c in text for c in "\x1b\x07\x9b") and "\\u001b" in text and "\\x9b" in text


def test_the_settings_are_grouped_as_the_config_pages_group_them():
    """cisco-clm settings and the error texts name the page that sets each setting, as the config page has them
    (web/settings.py)."""
    from ciscoclm.web.settings import PAGES

    for page in PAGES.values():
        for key in page.keys:
            assert cli.setting_menu(key) == f"System > {page.title}", key
    assert {cli.setting_menu(k) for k in PAGE_SETTINGS} == set(cli.SETTING_MENUS)


# ----- cisco-clm check -----------------------------------------------------


def test_check_says_whether_the_common_login_answers(tmp_path, capsys):
    cfg, ctx = make(tmp_path)
    ctx.fake.timezone = "Europe/Paris"
    assert run(cli.cmd_check, cfg, ctx) == 0
    out = capsys.readouterr().out
    assert (f"Login          cisco-apps answers on /run/cisco-apps.d/cisco-clm/apps.sock: CUCM publisher {PUBLISHER}, time zone "
            "Europe/Paris\n") in out
    assert "Settings       0 set on the config page," in out and f"Database       {tmp_path / 'db'}: OK\n" in out

    cfg, ctx = make(tmp_path)
    ctx.fake.set_cucm(publisher="")  # cisco-apps' own setup is not done yet
    assert run(cli.cmd_check, cfg, ctx) == 0
    assert "CUCM publisher not set up yet, time zone the server's" in capsys.readouterr().out


def test_check_fails_when_cisco_apps_does_not_answer(tmp_path, capsys):
    cfg, ctx = make(tmp_path)
    ctx.fake.down = True
    assert run(cli.cmd_check, cfg, ctx) == 1
    out = capsys.readouterr().out
    assert "does not answer on /run/cisco-apps.d/cisco-clm/apps.sock: nobody can log in (systemctl status cisco-apps)" in out
    assert "Database " in out  # the rest is checked all the same


# ----- cisco-clm serve -----------------------------------------------------


def test_serve_builds_the_pages_and_says_what_the_file_still_sets(tmp_path, monkeypatch, caplog):
    built = {}

    class Server:
        def __init__(self, uvicorn_config):
            pass

        def run(self):
            pass

    def create_app(state, *, admin=None):
        built["state"], built["admin"] = state, admin
        return object()

    monkeypatch.setattr(server_module, "create_app", create_app)
    monkeypatch.setattr(uvicorn, "Server", Server)
    path = config_file(tmp_path, extra='[cucm]\npublisher = "old-pub.example.test"\n')  # an earlier version's
    try:
        with caplog.at_level(logging.WARNING):
            assert cli.serve(cli.effective_config(path)) == 0
    finally:
        asyncio.run(built["state"].aclose())
    assert built["state"].apps.key == "cisco-clm" and built["admin"].base == URL
    assert "config.toml still has a [cucm] section: ignored" in caplog.text


def test_refuse_root_only_for_a_database_of_another_user(tmp_path, monkeypatch):
    import os

    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    owned = tmp_path / "db"
    owned.mkdir()

    class Stat:
        st_uid = 1001

    real_stat = Path.stat
    monkeypatch.setattr(Path, "stat", lambda self, *a, **k: Stat() if self == owned else real_stat(self, *a, **k))
    with pytest.raises(config.ConfigError, match="not as root"):
        cli.refuse_root(owned / "cisco-clm.db")
    cli.refuse_root(tmp_path / "missing" / "cisco-clm.db")  # not there yet: nothing to spoil
