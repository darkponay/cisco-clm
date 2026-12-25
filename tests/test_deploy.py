"""What deploy/ writes on the server: the bootstrap file, the Apache snippets and the systemd unit. (The installer's steps
themselves: tests/test_cisco_apps.py.)"""

from __future__ import annotations

import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

from ciscoclm import config as config_mod
from ciscoclm.config import BOOTSTRAP, PAGE_SETTINGS
from tests.test_cli import EXAMPLE

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "deploy" / "install.sh"


def bootstrap_part(host: str = "svc.example.net") -> str:
    """What deploy/install.sh writes: config.example.toml, for this host."""
    return EXAMPLE.read_text(encoding="utf-8").replace("svc.example.net", host)


def test_the_installers_bootstrap_file_has_only_bootstrap_settings(tmp_path):
    data = tomllib.loads(bootstrap_part())
    keys = {f"{section}.{name}" for section, values in data.items() for name in values}
    assert keys == {"database.path", "web.listen_socket", "web.listen_host", "web.listen_port", "web.trusted_proxies",
                    "web.admin_base_url"}
    assert keys <= set(BOOTSTRAP)
    path = tmp_path / "config.toml"
    path.write_text(bootstrap_part("svc.example.net"), encoding="utf-8")
    cfg = config_mod.load(path)
    assert cfg.web.admin_base_url == "https://svc.example.net/clm"
    assert cfg.database.path.as_posix() == "/var/lib/cisco-clm/cisco-clm.db"
    assert all(cfg.origins[k] == "default" for k in PAGE_SETTINGS) and cfg.notes == ()


def test_the_example_holds_the_bootstrap_settings_only():
    data = tomllib.loads(EXAMPLE.read_text(encoding="utf-8"))
    assert {f"{s}.{n}" for s, values in data.items() for n in values} == set(BOOTSTRAP)
    assert "Fallbacks" not in EXAMPLE.read_text(encoding="utf-8")


def test_the_installer_writes_the_whole_example():
    script = INSTALL.read_text(encoding="utf-8")
    assert 'sed "s/svc\\.example\\.net/$HOST/g" "$CODE/config.example.toml"' in script
    assert "MARKER" not in script and "Fallbacks" not in script
    assert "\r\n" not in script and script.startswith("#!/usr/bin/env bash\n")
    assert "set -euo pipefail" in script and "--dry-run" in script
    assert "setup-code" not in script and "runuser -u cisco-clm" in script
    # No secret file at any point: nothing creates a secrets folder or writes a password.
    # (the only mentions: the local files a test checkout may hold, never copied, and the note telling to delete an
    # older version's folder, which is never read)
    cleanup = '''        if [ -e "$ETC/secrets" ]; then
            note "$ETC/secrets (an older version's secrets folder) is never read: delete it (rm -r $ETC/secrets)"
        fi
'''
    assert script.count(cleanup) == 1
    copied = (script.replace(cleanup, "").replace("--exclude=./secrets", "")
              .replace("config.toml, secrets/, a cisco-clm.db", ""))
    assert "secrets" not in copied and "ask-password" not in script and "cucm_password" not in script


APACHE_FILES = ("cisco-clm.conf", "cisco-clm-ssl.conf")  # Cisco CLM's snippets: the sites are cisco-apps'


def placed(text: str, host: str, site: str | None = None) -> str:
    """What install.sh's place() writes from a file of deploy/apache for this host: the example host
    svc.example.net becomes the host, and the sites' name svc (a word: svc.d/, svc-ssl.d...) the name
    of cisco-apps' sites (cisco-apps-update --site: the host's first label). The host is held aside
    meanwhile, since it holds the sites' name."""
    held = text.replace("svc.example.net", "\0")
    return re.sub(r"\bsvc\b", site or host.split(".", 1)[0], held).replace("\0", host)


def test_the_installer_writes_its_snippets_in_the_folders_of_cisco_apps_sites():
    script = INSTALL.read_text(encoding="utf-8")
    # What placed() does is what these lines of install.sh do.
    assert "\nEXAMPLE_HOST_RE='svc\\.example\\.net' " in script and "\nEXAMPLE_SITE_RE='\\bsvc\\b' " in script
    assert ('    sed -e "s/$EXAMPLE_HOST_RE/\\n/g" -e "s/$EXAMPLE_SITE_RE/$SITE/g" -e "s/\\n/$HOST/g" "$file" > "$new"\n'
            in script)
    assert '    SITE=$("$CISCO_APPS" --site 2>/dev/null || true)\n' in script  # cisco-apps names its sites
    for template, written in (("cisco-clm.conf", "$APACHE/$SITE.d/cisco-clm.conf"),
                              ("cisco-clm-ssl.conf", "$APACHE/$SITE-ssl.d/cisco-clm-ssl.conf")):
        assert f'    place {template} "{written}"\n' in script
    assert script.count("\n    place ") == 2
    # Apache's packages, modules and sites are cisco-apps': none of them here, nor a certificate.
    for absent in ("a2enmod", "a2ensite", "a2dissite", "000-default", "sites-available", "sites-enabled",
                   "apache2 ssl-cert)", "ssl-cert-snakeoil", "openssl", "certificate()", "svc.conf"):
        assert absent not in script, absent
    assert sorted(p.name for p in (ROOT / "deploy" / "apache").iterdir()) == sorted(APACHE_FILES)

    files = {name: (ROOT / "deploy" / "apache" / name).read_text(encoding="utf-8") for name in APACHE_FILES}
    for name, text in files.items():
        assert "svc.example.net" in text and placed(text, "svc.example.net") == text, name  # the example: as is
        assert "svc" not in placed(text, "clm.example.org"), name
    site = placed(files["cisco-clm.conf"], "clm.example.org")
    ssl = placed(files["cisco-clm-ssl.conf"], "clm.example.org")
    assert '"https://clm.example.org/clm$1"' in site
    assert "/etc/apache2/clm.d/cisco-clm.conf, in the folder of cisco-apps'\n# site clm " in site
    assert "/etc/apache2/clm-ssl.d/cisco-clm-ssl.conf, in the folder of cisco-apps'\n# site clm-ssl," in ssl
    assert "web.admin_base_url must be\n# https://clm.example.org/clm\n" in ssl
    # A first label that holds the sites' example name: the host is written once, as it is.
    other = placed(files["cisco-clm.conf"], "voice-svc.example.org")
    assert '"https://voice-svc.example.org/clm$1"' in other and "/etc/apache2/voice-svc.d/cisco-clm.conf" in other
    # Cisco CLM's name for the host may be a ServerAlias of cisco-apps' sites, named after another one.
    alias = placed(files["cisco-clm.conf"], "directories.example.org", site="svc2")
    assert '"https://directories.example.org/clm$1"' in alias and "/etc/apache2/svc2.d/cisco-clm.conf" in alias


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash here")
def test_the_installers_sed_writes_what_placed_says(tmp_path):
    """The same, with install.sh's own lines run by bash (GNU sed: Debian's). SITE is the host's first
    label, as cisco-apps names its sites (and as find_host() takes it in a dry run without cisco-apps)."""
    script = INSTALL.read_text(encoding="utf-8").splitlines()
    lines = [line for line in script if line.startswith(("EXAMPLE_HOST_RE=", "EXAMPLE_SITE_RE="))]
    lines += [line.strip() for line in script if line.strip().startswith("SITE=${HOST")]  # find_host(), then place()
    lines += [line.strip() for line in script if line.strip().startswith('sed -e "s/$EXAMPLE_HOST_RE')]
    assert len(lines) == 4
    version = subprocess.run([shutil.which("bash"), "-c", "sed --version"], capture_output=True, text=True, timeout=60)
    if "GNU" not in version.stdout:
        pytest.skip("no GNU sed here")
    for name in APACHE_FILES:
        text = (ROOT / "deploy" / "apache" / name).read_text(encoding="utf-8")
        (tmp_path / "in.conf").write_bytes(text.encode("utf-8"))
        for host in ("svc.example.net", "clm.example.org", "voice-svc.example.org"):
            run = "\n".join([f"HOST={host}", "file=in.conf", "new=out.conf", *lines])
            result = subprocess.run([shutil.which("bash"), "-c", run], cwd=tmp_path, capture_output=True, text=True,
                                    timeout=60)
            assert result.returncode == 0, result.stderr
            assert (tmp_path / "out.conf").read_bytes().decode("utf-8") == placed(text, host), (name, host)


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash here")
def test_the_installer_is_valid_bash():
    result = subprocess.run([shutil.which("bash"), "-n", INSTALL.name], cwd=INSTALL.parent, capture_output=True,
                            text=True, timeout=60)
    assert result.returncode == 0, result.stderr


def test_the_systemd_unit():
    unit = (ROOT / "deploy" / "systemd" / "cisco-clm.service").read_text(encoding="utf-8")
    assert "StateDirectoryMode=0700" in unit and "LoadCredential" not in unit  # no secret given to the service
    after = re.search(r"^After=(.*)$", unit, re.M).group(1).split()
    assert "cisco-apps.service" in after and "Requires=cisco-apps" not in unit  # it starts without it, and renews
    assert "RestartForceExitStatus" not in unit  # no setting needs a restart


def test_the_login_cookie_is_let_through_to_cisco_clm_only_over_https():
    """cisco-apps' site takes the login's cookie away from every request, except where an application says it uses it."""
    ssl = (ROOT / "deploy" / "apache" / "cisco-clm-ssl.conf").read_text(encoding="utf-8")
    block = re.search(r"\n<Location /clm/>\n(.*?)\n</Location>\n", ssl, re.S).group(1)
    assert 'SetEnvIf Request_URI "^" cisco_apps_login' in block and ssl.count("cisco_apps_login") == 1
    assert "cisco_apps_login" not in (ROOT / "deploy" / "apache" / "cisco-clm.conf").read_text(encoding="utf-8")
    assert "__Host-" not in ssl  # Cisco CLM has no cookie of its own
