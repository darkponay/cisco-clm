from pathlib import Path

import pytest

from voiceclm import config

EXAMPLE = Path(__file__).resolve().parents[1] / "config.example.toml"


def test_example_config_loads():
    """The example is the bootstrap file only: every other setting has its default until it is
    set on the config page."""
    cfg = config.load(EXAMPLE)
    assert cfg.notes == ()
    assert set(cfg.origins.values()) == {"default"}
    assert cfg.web.admin_base_url == "https://svc.example.net/clm"
    assert cfg.web.listen_socket == "/run/voice-clm/http.sock" and cfg.web.listen_port == 8088
    assert str(cfg.database.path).replace("\\", "/") == "/var/lib/voice-clm/voice-clm.db"


def _load(tmp_path, text="", settings=None):
    """The bootstrap file `text`, with the config page's `settings` (the database's)."""
    path = tmp_path / "c.toml"
    path.write_text(text, encoding="utf-8")
    return config.load(path, settings or {})


def test_bad_values(tmp_path):
    def load(settings=None, text=""):
        return _load(tmp_path, text, settings)

    with pytest.raises(config.ConfigError, match="unknown setting.*listen_prt"):
        load(text='[web]\nlisten_prt = 1\n')  # typo must not fall back to the default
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
    def load(host):
        return _load(tmp_path, settings={"notify.smtp_host": host})

    assert load("mail.example.net").notify.smtp_host == "mail.example.net"
    assert load("fd00::10").notify.smtp_host == "fd00::10"
    for bad in ("mail.example.net:25", "https://mail.example.net", "mail/x"):
        with pytest.raises(config.ConfigError, match="host name or IP address"):
            load(bad)


def test_an_ipv6_server_is_bracketed_in_a_url_and_a_password_is_latin1_when_possible():
    import base64

    from voiceclm.devices.soap import basic_auth_header, url_host

    assert url_host("fd00::10") == "[fd00::10]" and url_host("cucm.example.net") == "cucm.example.net"
    assert base64.b64decode(basic_auth_header("léa", "été")[6:]) == "léa:été".encode("iso-8859-1")
    assert base64.b64decode(basic_auth_header("léa", "€uro")[6:]) == "léa:€uro".encode()


def test_web_checks(tmp_path):
    cfg = _load(tmp_path, '[web]\nlisten_socket = "/run/voice-clm/http.sock"\n')
    assert cfg.web.listen_socket == "/run/voice-clm/http.sock"
    with pytest.raises(config.ConfigError, match="absolute path"):
        _load(tmp_path, '[web]\nlisten_socket = "http.sock"\n')


def test_what_voice_apps_sets_now_is_ignored_in_the_file_and_said(tmp_path):
    """The settings of version 0.1 that every application shares now: the file does not stop the service."""
    cfg = _load(tmp_path, """[cucm]
publisher = "bad:8443"
anything = 1

[web]
admin_base_url = "https://svc.example.net/clm"
timezone = "Mars/Olympus"
admin_users = ["bjones"]
""")
    assert cfg.timezone == "" and cfg.web.admin_base_url == "https://svc.example.net/clm"
    where = "set on Voice Apps Administration, for every application of this server"
    assert len(cfg.notes) == 3 and all(where in note and "Remove it from config.toml." in note for note in cfg.notes)
    assert any("[cucm] section: ignored" in note for note in cfg.notes)
    assert any("web.timezone = " in note for note in cfg.notes) and any("web.admin_users = " in note for note in cfg.notes)
    for text in ("[ad]\n", "[general]\n", "[[stalwart]]\n", "[adx]\n"):
        with pytest.raises(config.ConfigError, match="unknown section"):
            _load(tmp_path, text)
    with pytest.raises(config.ConfigError, match="may not set: cucm.publisher"):  # nor from the database
        _load(tmp_path, settings={"cucm.publisher": "x"})


# A bootstrap file as the installer writes it on a real host (every page setting is in its database).
INSTALLED = """[database]
path = "/var/lib/voice-clm/voice-clm.db"

[web]
listen_socket = "/run/voice-clm/http.sock"
listen_host = "127.0.0.1"
listen_port = 8088
trusted_proxies = ["127.0.0.1", "::1"]
admin_base_url = "https://svc.example.net/clm"
"""

# A file that also sets page settings (written by hand).
PAGES = """[renewal]
time = "12:05"
days_before = 12

[notify]
smtp_host = "old-mail.example.net"

[web]
admin_base_url = "https://svc.example.net/clm"
"""


def test_the_installers_bootstrap_file_loads_with_no_note(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(INSTALLED, encoding="utf-8")
    cfg = config.load(path)
    assert cfg.notes == () and set(cfg.origins.values()) == {"default"}
    assert cfg.web.listen_socket == "/run/voice-clm/http.sock"
    assert cfg.web.admin_base_url == "https://svc.example.net/clm"
    assert str(cfg.database.path).replace("\\", "/") == "/var/lib/voice-clm/voice-clm.db"
    settings = {"renewal.time": "22:05", "notify.smtp_host": "mail.example.net"}
    cfg = config.load(path, settings)
    assert cfg.notes == () and cfg.notify.smtp_host == "mail.example.net"
    assert {k for k, v in cfg.origins.items() if v == "database"} == set(settings)


def test_page_settings_in_the_file_are_ignored_and_reported(tmp_path):
    """A page setting written in the file does not stop the service: it is ignored (the
    database's value, else the default, is used) and named in a note. A misspelled key is
    still refused."""
    path = tmp_path / "config.toml"
    path.write_text(PAGES, encoding="utf-8")
    cfg = config.load(path)
    assert (cfg.renewal.time, cfg.renewal.days_before, cfg.notify.smtp_host) == ("03:30", 30, "")
    assert set(cfg.origins.values()) == {"default"}
    assert cfg.web.admin_base_url == "https://svc.example.net/clm"  # a bootstrap setting: read
    assert cfg.notes == (
        "config.toml still sets renewal.time, renewal.days_before, notify.smtp_host: ignored, they are set on the config page "
        "only (System > Renewal Schedule; System > Email Notifications). Remove them from config.toml (set them there first "
        "if they are not set yet).",)

    # The database's values are used, the file's never.
    cfg = config.load(path, {"renewal.time": "22:05"})
    assert cfg.renewal.time == "22:05" and cfg.renewal.days_before == 30 and len(cfg.notes) == 1
    assert cfg.origins["renewal.time"] == "database" and cfg.origins["renewal.days_before"] == "default"

    # Ignored values are not checked either; one page setting alone gets its own wording.
    path.write_text('[renewal]\ntime = "25:99"\n', encoding="utf-8")
    assert config.load(path).notes == (
        "config.toml still sets renewal.time: ignored, it is set on the config page only (System > Renewal Schedule). Remove "
        "it from config.toml (set it there first if it is not set yet).",)

    # A misspelled or unknown key is still refused.
    for typo in (PAGES.replace("time =", "hour ="), PAGES.replace("smtp_host =", "smtp_hots =")):
        path.write_text(typo, encoding="utf-8")
        with pytest.raises(config.ConfigError, match="unknown setting"):
            config.load(path)


def test_the_renewal_settings(tmp_path):
    plain = _load(tmp_path)
    assert plain.renewal.enabled and plain.renewal.time == "03:30" and plain.renewal.days_before == 30
    assert not plain.acme.terms_agreed and plain.notify.when == "never"
    other = _load(tmp_path, settings={"renewal.time": "22:05", "renewal.days_before": 20})
    assert other.renewal.time == "22:05" and other.origins["renewal.time"] == "database"
    assert config.setting_menu("renewal.time") == "System > Renewal Schedule"
    for bad in ({"renewal.time": "24:00"}, {"renewal.time": "3h30"}, {"renewal.days_before": 0},
                {"acme.dns_servers": ["dns.example.net"]}, {"acme.contact": "nobody"}, {"notify.when": "sometimes"}):
        with pytest.raises(config.ConfigError, match=next(iter(bad))):
            _load(tmp_path, settings=bad)
