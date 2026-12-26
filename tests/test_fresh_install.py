"""A fresh install's whole life, from the installer's bootstrap file to an administrator on the config page.

1. deploy/install.sh writes the bootstrap file (config.example.toml, for the host); there is no database yet;
2. serve() starts: the time zone and CUCM come from voice-apps (a stand-in here), nobody typed anything for CLM;
3. a page sends to the host's login page; logged in there, the administrator lands on "About", adds a server and changes a
   setting;
4. "voice-clm check", the installer's last step, says the login answers; "voice-clm settings" where each setting comes from;
5. started again while voice-apps does not run: ready for the renewals, with the settings voice-apps last gave.

serve() itself builds the service (uvicorn.Server is replaced by one that serves the app through a TestClient, as Apache
would send it: /clm/ to /ui/, with X-Voice-Clm-Https). Nothing reaches the network."""

from __future__ import annotations

import logging
import os
import stat
import time
from datetime import date
from pathlib import Path

import uvicorn
import voiceapps_client
from starlette.testclient import TestClient
from voiceapps_client import COOKIE
from voiceapps_client.reading import read
from voiceapps_client.testing import PUBLISHER, FakeVoiceApps

from voiceclm import cli
from voiceclm import server as server_module
from voiceclm.config import PAGE_SETTINGS

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "deploy" / "install.sh"
EXAMPLE = ROOT / "config.example.toml"
HOST = "svc.example.test"  # install.sh --host svc.example.test
SITE = f"https://{HOST}"  # what the browser opens
BASE = f"{SITE}/clm"  # web.admin_base_url, as the installer writes it
SOCKET = "/run/voice-clm/http.sock"
ORIGIN = {"Origin": SITE}
APACHE = {"X-Voice-Clm-Https": "1", "X-Forwarded-For": "192.0.2.10"}  # what Apache's HTTPS site adds
OS_PASSWORD = "Os-Pa55word!"  # the server's, typed on its page: never shown


def installers_bootstrap(tmp_path: Path) -> tuple[Path, Path]:
    """The bootstrap file as install.sh's bootstrap_file() writes it for HOST: its first line, then config.example.toml,
    with svc.example.net replaced by the host. Only the database's path is moved, from /var/lib/voice-clm (the folder
    state_dir() makes, 0700) to one here. Returns the file and the database's path (not created)."""
    script = INSTALL.read_text(encoding="utf-8")
    # What this function does is what these lines of install.sh do.
    assert r'''printf '# Written by deploy/install.sh on %s for %s.\n' "$(date +%Y-%m-%d)" "$HOST"''' in script
    assert r'''sed "s/svc\.example\.net/$HOST/g" "$CODE/config.example.toml"''' in script
    assert 'install -d -m 700 -o voice-clm -g voice-clm "$STATE"' in script and "STATE=/var/lib/voice-clm" in script
    text = f"# Written by deploy/install.sh on {date.today():%Y-%m-%d} for {HOST}.\n"
    text += EXAMPLE.read_text(encoding="utf-8").replace("svc.example.net", HOST)
    state = tmp_path / "var-lib-voice-clm"
    state.mkdir()
    if os.name == "posix":
        state.chmod(0o700)
    database = state / "voice-clm.db"
    written = 'path = "/var/lib/voice-clm/voice-clm.db"'
    assert text.count(written) == 1
    text = text.replace(written, f'path = "{database.as_posix()}"')
    assert f'admin_base_url = "{BASE}"' in text and f'listen_socket = "{SOCKET}"' in text
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    return path, database


def served(monkeypatch, during):
    """uvicorn.Server as serve() uses it, without a socket: run() calls during(the browser), the service's jobs running."""
    class Server:
        def __init__(self, config):
            self.config = config
            self.should_exit = False

        def run(self):
            assert self.config.uds == SOCKET  # where Apache's ProxyPass sends
            with TestClient(self.config.app, base_url=SITE, headers=APACHE, follow_redirects=False) as client:
                during(client)

    monkeypatch.setattr(uvicorn, "Server", Server)


def press(client, page, **typed):
    """“Save”, through Apache: the public address of the form, /clm/..., is the service's /ui/..."""
    client.path = lambda url: url.replace(BASE, "/ui")
    return page.press(client, "Save", headers=ORIGIN, **typed)


def ready(client) -> dict:
    """/health, once the service has asked voice-apps for its settings (its first job)."""
    for _ in range(500):
        response = client.get("/health")
        if response.json()["login (voice-apps)"] != "not asked yet":
            break
        time.sleep(0.01)
    return response.json()


def test_a_fresh_install_from_the_installers_file_to_an_administrator_on_the_config_page(tmp_path, monkeypatch, capsys,
                                                                                         caplog):
    monkeypatch.delenv("VOICE_CLM_CONFIG", raising=False)
    caplog.set_level(logging.DEBUG)
    fake = FakeVoiceApps("voice-clm", timezone="Europe/Paris")
    for module in (cli, server_module, voiceapps_client):  # wherever serve() and the commands make their client
        if hasattr(module, "VoiceApps"):
            monkeypatch.setattr(module, "VoiceApps", lambda key, *a, **k: fake.client())
    seen = []

    # ----- 1. the bootstrap file, and no database ----------------------------------------------
    config, database = installers_bootstrap(tmp_path)
    cfg = cli.effective_config(config)
    assert not database.exists()  # effective_config reads the file alone, creates nothing
    assert cfg.web.admin_base_url == BASE and cfg.web.listen_socket == SOCKET and cfg.database.path == database
    assert all(cfg.origins[key] == "default" for key in PAGE_SETTINGS) and cfg.notes == ()  # the file sets none

    # ----- 2 and 3. the service, and its pages ----------------------------------------------------
    def first_day(client):
        assert ready(client) == {"ready": True, "login (voice-apps)": "answers", "run in progress": False, "last run": None}
        if os.name == "posix":  # it keeps passwords: CLM's own user only
            assert stat.S_IMODE(database.stat().st_mode) == 0o600
        assert client.get("/ui/").headers["location"] == f"{BASE}/about"
        assert client.get("/ui/about").headers["location"] == f"{SITE}/?app=voice-clm"  # the host's login page
        client.cookies.set(COOKIE, fake.log_in("jdupont", "Jeanne Dupont"), domain=HOST, path="/")
        about = client.get("/ui/about")
        assert about.status_code == 200 and "jdupont" in read(about).root.text
        assert "Certificates: none managed yet" in read(about).root.text
        page = read(client.get("/ui/servers/new", params={"kind": "cucm"}))
        saved = press(client, page, name="cucm-pub", host=PUBLISHER, username="admin", password=OS_PASSWORD,
                      password_confirm=OS_PASSWORD)
        assert saved.status_code == 303, saved.status
        saved = press(client, read(client.get("/ui/settings/renewal")), renewal_time="22:05")
        assert saved.status_code == 303, saved.status
        for path in ("/ui/servers", "/ui/servers/1", "/ui/settings/renewal"):
            page = client.get(path)
            assert page.status_code == 200, path
            seen.append(page.text)
        assert "cucm-pub" in seen[0]

    served(monkeypatch, first_day)
    assert cli.serve(cfg) == 0

    # ----- 4. the commands --------------------------------------------------------------------
    assert cli.main(["-c", str(config), "check"]) == 0
    out = capsys.readouterr().out
    assert f"CUCM publisher {PUBLISHER}, time zone Europe/Paris" in out and "Settings       1 set on the config page" in out
    seen.append(out)
    assert cli.main(["-c", str(config), "settings"]) == 0
    out = capsys.readouterr().out
    assert '"22:05"' in out and "by jdupont)" in out
    seen.append(out)

    # ----- 5. started again, without voice-apps --------------------------------------------------
    fake.down = True

    def without_voice_apps(client):
        health = ready(client)
        assert health["ready"] is False and health["login (voice-apps)"] == "does not answer"
        state = states[-1]
        now = state.current()  # it renews all the same
        assert now.timezone == "Europe/Paris" and now.renewal.time == "22:05"

    states = []
    real_create_app = server_module.create_app
    monkeypatch.setattr(server_module, "create_app", lambda state, **k: states.append(state) or real_create_app(state, **k))
    served(monkeypatch, without_voice_apps)
    assert cli.serve(cli.effective_config(config)) == 0
    assert states

    for text in (*seen, caplog.text):
        assert OS_PASSWORD not in text
