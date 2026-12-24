from pathlib import Path

import pytest

from ciscoclm import config

EXAMPLE = Path(__file__).resolve().parents[1] / "config.example.toml"


def test_example_config_loads():
    """The example is the bootstrap file only: every other setting has its default until it is
    set on the config page (the setup wizard sets CUCM)."""
    cfg = config.load(EXAMPLE)
    assert cfg.notes == ()
    assert set(cfg.origins.values()) == {"default"}
    assert not cfg.cucm_set and cfg.cucm.axl_version == "15.0" and cfg.cucm.ca_pem == ""
    assert cfg.web.admin_groups == ("Standard CCM Super Users",) and cfg.web.admin_refresh_seconds == 60
    assert cfg.web.admin_base_url == "https://svc.example.net/clm"
    assert cfg.web.listen_socket == "/run/cisco-clm/http.sock" and cfg.web.listen_port == 8088
    assert str(cfg.database.path).replace("\\", "/") == "/var/lib/cisco-clm/cisco-clm.db"
    set_up = config.load(EXAMPLE, {"cucm.publisher": "cucm-pub.example.net", "cucm.api_user": "x"})
    assert set_up.cucm_set and set_up.cucm.publisher == "cucm-pub.example.net"


MINIMAL = {"cucm.publisher": "p", "cucm.api_user": "x"}  # as set on the config page


def _load(tmp_path, text="", settings=None):
    """The bootstrap file `text`, with the config page's `settings` (the database's)."""
    path = tmp_path / "c.toml"
    path.write_text(text, encoding="utf-8")
    return config.load(path, {**MINIMAL, **(settings or {})})


def test_bad_values(tmp_path):
    def load(settings=None, text=""):
        return _load(tmp_path, text, settings)

    # Not set yet (a new install): setup mode, the config page's wizard sets it.
    path = tmp_path / "c.toml"
    path.write_text("", encoding="utf-8")
    unset = config.load(path, {"cucm.api_user": "x"})
    assert unset.cucm.publisher == "" and not unset.cucm_set
    with pytest.raises(config.ConfigError, match="unknown setting.*api_usr"):
        load(text='[cucm]\napi_usr = "x"\n')  # typo must not fall back to the default
    with pytest.raises(config.ConfigError, match="unknown section.*stalwart"):
        load(text='[stalwart]\nurl = "x"\n')
    with pytest.raises(config.ConfigError, match=r"unknown setting\(s\) in \[renewal\]: hour"):
        load(text='[renewal]\nhour = "3"\n')
    with pytest.raises(config.ConfigError, match="the config page may not set: database.path"):
        load({"database.path": "/tmp/x.db"})
    with pytest.raises(config.ConfigError, match="not found"):
        config.load(tmp_path / "missing.toml")
    bad = tmp_path / "latin1.toml"
    bad.write_bytes(b'[database]\npath = "/tmp/x.db"\n' + "# caf\xe9\n".encode("latin-1"))
    with pytest.raises(config.ConfigError, match="not UTF-8"):
        config.load(bad)


def test_trusted_proxies_are_normalized(tmp_path):
    cfg = _load(tmp_path, '[web]\ntrusted_proxies = ["::ffff:127.0.0.1", "fe80::1%eth0"]\n')
    assert {str(ip) for ip in cfg.web.trusted_proxies} == {"127.0.0.1", "fe80::1"}
    with pytest.raises(config.ConfigError, match="not an IP address"):
        _load(tmp_path, '[web]\ntrusted_proxies = ["apache"]\n')


def test_host_names_are_checked(tmp_path):
    def load(publisher):
        return _load(tmp_path, settings={"cucm.publisher": publisher})

    assert load("cucm-pub.example.net").cucm.publisher == "cucm-pub.example.net"
    assert load("fd00::10").cucm.publisher == "fd00::10"
    assert not load("").cucm_set  # empty: not set (setup mode)
    for bad in ("cucm.example.net:8443", "https://cucm.example.net", "cucm/axl"):
        with pytest.raises(config.ConfigError, match="host name or IP address"):
            load(bad)


def test_ipv6_publisher_url_is_bracketed():
    from ciscoclm.cucm.axl import AxlClient

    assert AxlClient("fd00::10", "u", "p").url == "https://[fd00::10]:8443/axl/"


def test_web_checks(tmp_path):
    cfg = _load(tmp_path, '[web]\nlisten_socket = "/run/cisco-clm/http.sock"\n')
    assert cfg.web.listen_socket == "/run/cisco-clm/http.sock"
    with pytest.raises(config.ConfigError, match="absolute path"):
        _load(tmp_path, '[web]\nlisten_socket = "http.sock"\n')


def test_no_section_or_setting_is_obsolete_yet(tmp_path):
    """Cisco CLM's first version: no section or setting of an older version to accept and
    ignore (the mechanism is Cisco PDM's), so Cisco PDM's own sections are unknown ones."""
    assert config.OBSOLETE_SECTIONS == {} and config.OLD_SETTINGS == {}
    assert _load(tmp_path).notes == ()
    for text in ("[ad]\n", "[general]\n", "[[stalwart]]\n", "[adx]\n"):
        with pytest.raises(config.ConfigError, match="unknown section"):
            _load(tmp_path, text)
    with pytest.raises(config.ConfigError, match="unknown setting.*ca_file"):
        _load(tmp_path, '[cucm]\nca_file = "/etc/cisco-clm/cucm-ca.pem"\n')


# A bootstrap file as the installer writes it on a real host (every page setting is in its database).
INSTALLED = """[database]
path = "/var/lib/cisco-clm/cisco-clm.db"

[web]
listen_socket = "/run/cisco-clm/http.sock"
listen_host = "127.0.0.1"
listen_port = 8088
trusted_proxies = ["127.0.0.1", "::1"]
admin_base_url = "https://svc.example.net/clm"
"""

# A file that also sets page settings (written by hand).
PAGES = """[cucm]
publisher = "old-pub.example.net"
api_user = "old-api"
axl_version = "12.5"

[web]
admin_base_url = "https://svc.example.net/clm"
timezone = "Europe/Paris"
admin_users = ["bjones"]
"""


def test_the_installers_bootstrap_file_loads_with_no_note(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(INSTALLED, encoding="utf-8")
    cfg = config.load(path)
    assert cfg.notes == () and set(cfg.origins.values()) == {"default"}
    assert cfg.web.listen_socket == "/run/cisco-clm/http.sock"
    assert cfg.web.admin_base_url == "https://svc.example.net/clm"
    assert str(cfg.database.path).replace("\\", "/") == "/var/lib/cisco-clm/cisco-clm.db"
    settings = {"cucm.publisher": "cucm-pub.example.net", "cucm.api_user": "axluser"}
    cfg = config.load(path, settings)
    assert cfg.notes == () and cfg.cucm_set and cfg.cucm.publisher == "cucm-pub.example.net"
    assert {k for k, v in cfg.origins.items() if v == "database"} == set(settings)


def test_page_settings_in_the_file_are_ignored_and_reported(tmp_path):
    """A page setting written in the file does not stop the service: it is ignored (the
    database's value, else the default, is used) and named in a note. A misspelled key is
    still refused."""
    path = tmp_path / "config.toml"
    path.write_text(PAGES, encoding="utf-8")
    cfg = config.load(path)
    assert not cfg.cucm_set and cfg.cucm.publisher == "" and cfg.cucm.api_user == ""
    assert cfg.cucm.axl_version == "15.0" and cfg.web.timezone == "" and cfg.web.admin_users == ()
    assert set(cfg.origins.values()) == {"default"}
    assert cfg.web.admin_base_url == "https://svc.example.net/clm"  # a bootstrap setting: read
    assert cfg.notes == (
        "config.toml still sets cucm.publisher, cucm.api_user, cucm.axl_version, web.timezone, web.admin_users: "
        "ignored, they are set on the config page only (System > CUCM Settings; System > Configuration Site "
        "Access). Remove them from config.toml (set them there first if they are not set yet).",)

    # The database's values are used, the file's never.
    cfg = config.load(path, {"cucm.publisher": "pub.example.net", "cucm.api_user": "api", "web.timezone": "UTC"})
    assert cfg.cucm.publisher == "pub.example.net" and cfg.cucm.api_user == "api" and cfg.web.timezone == "UTC"
    assert cfg.origins["cucm.publisher"] == "database" and cfg.origins["web.admin_users"] == "default"
    assert cfg.cucm.axl_version == "15.0" and cfg.web.admin_users == () and len(cfg.notes) == 1

    # Ignored values are not checked either; one page setting alone gets its own wording.
    path.write_text('[cucm]\npublisher = "bad:8443"\n', encoding="utf-8")
    assert config.load(path).notes == (
        "config.toml still sets cucm.publisher: ignored, it is set on the config page only (System > CUCM "
        "Settings). Remove it from config.toml (set it there first if it is not set yet).",)

    # A misspelled or unknown key is still refused.
    for typo in (PAGES.replace("timezone =", "time_zone ="), PAGES.replace("api_user =", "api_users =")):
        path.write_text(typo, encoding="utf-8")
        with pytest.raises(config.ConfigError, match="unknown setting"):
            config.load(path)


def test_the_renewal_settings(tmp_path):
    base = {"cucm.publisher": "cucm-pub.example.net", "cucm.api_user": "cisco-clm-api"}
    plain = _load(tmp_path, settings=base)
    assert plain.renewal.enabled and plain.renewal.time == "03:30" and plain.renewal.days_before == 30
    assert not plain.acme.terms_agreed and plain.notify.when == "never"
    other = _load(tmp_path, settings={**base, "renewal.time": "22:05", "renewal.days_before": 20})
    assert other.renewal.time == "22:05" and other.origins["renewal.time"] == "database"
    assert config.setting_menu("renewal.time") == "System > Renewal Schedule"
    for bad in ({"renewal.time": "24:00"}, {"renewal.time": "3h30"}, {"renewal.days_before": 0},
                {"acme.dns_servers": ["dns.example.net"]}, {"acme.contact": "nobody"}, {"notify.when": "sometimes"}):
        with pytest.raises(config.ConfigError, match=next(iter(bad))):
            _load(tmp_path, settings={**base, **bad})
