"""The settings pages (System > Renewal Schedule, Let's Encrypt Settings, Email Notifications): every setting of
config.PAGE_SETTINGS with its value and its origin (“database” or “default”), checked as at start, only what changed
written, “Revert to the Default Value”, a page saved over newer settings refused (409). The mail account's password is
write-only: every response and log record is searched for it."""

from __future__ import annotations

import html
import logging
import re
import threading
import time
from types import SimpleNamespace

import pytest
from ciscoapps_client.testing import FakeCiscoApps

from ciscoclm import cli
from ciscoclm.config import PAGE_SETTINGS
from ciscoclm.server import State, create_app
from ciscoclm.store import Store
from ciscoclm.web import settings
from ciscoclm.web.views import AdminViews
from tests.test_web import BASE, LOGIN, ORIGIN, browser, login, menu_of

PASSWORD = "Mail-Pa55word!"
SET = {"renewal.days_before": 25}  # set some time ago; the other settings have their default
SET_BY = "jdoe"


def words(response):
    """A page as it reads: no tags, one space."""
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", response.text)))


def status_box(response):
    page = response.text
    start = page.index('<fieldset class="status">')
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page[start:page.index("</fieldset>", start)])))


def under_a_field(response, message):
    """The message is under a field, not only in the Status box."""
    page = response.text
    return message in html.unescape(page[page.index('id="pageform"'):])


def config_file(tmp_path):
    """The bootstrap file, as the installer writes it."""
    path = tmp_path / "config.toml"
    path.write_text(f"""
[web]
admin_base_url = "{BASE}"
listen_socket = "/run/cisco-clm/http.sock"
[database]
path = "{(tmp_path / 'cisco-clm.db').as_posix()}"
""", encoding="utf-8")
    return path


@pytest.fixture
def site(tmp_path, monkeypatch, caplog):
    """Cisco CLM, and bjones logged in. Every response is kept, and searched for the password at the end."""
    caplog.set_level(logging.DEBUG)
    path = config_file(tmp_path)
    store = Store(tmp_path / "cisco-clm.db")
    store.set_settings(SET, by=SET_BY)
    fake = FakeCiscoApps("cisco-clm")
    state = State(cli.effective_config(path), store=store, apps=fake.client())
    admin = AdminViews(state)
    client = browser(create_app(state, run_jobs=False, admin=admin), fake)
    seen = []
    real = client.request

    def request(*args, **kwargs):
        response = real(*args, **kwargs)
        seen.append(response)
        return response

    monkeypatch.setattr(client, "request", request)
    login(client)
    yield SimpleNamespace(client=client, state=state, store=store, admin=admin, path=path)
    assert seen
    for response in seen:
        shown = response.text + "".join(f"{k}: {v}\n" for k, v in response.headers.items())
        assert PASSWORD not in shown, response.request.url
    records = [r for when in ("setup", "call", "teardown") for r in caplog.get_records(when)]
    for record in records:
        assert PASSWORD not in record.getMessage() + repr(record.args) + (record.exc_text or ""), record.name
    store.close()


def form_of(response):
    """What a browser would send with “Save”: the page form's fields as shown."""
    page = response.text
    start = page.index('<form method="post" action="')
    start = page.index('id="pageform"', start)
    inner = page[start:page.index("</form>", start)]
    data: dict[str, object] = {}
    for tag in re.findall(r"<input [^>]*>", inner) + re.findall(r'<input [^>]*form="pageform"[^>]*>', page):
        name = re.search(r'name="([^"]+)"', tag)
        if name is None or 'type="checkbox"' in tag and " checked" not in tag:
            continue
        value = re.search(r'value="([^"]*)"', tag)
        data[name.group(1)] = html.unescape(value.group(1)) if value else ""
    for name, options in re.findall(r'<select id="[^"]+" name="([^"]+)" form="pageform"[^>]*>(.*?)</select>', page,
                                    re.S):
        chosen = re.search(r'<option value="([^"]*)" selected>', options)
        data[name] = chosen.group(1) if chosen else re.search(r'<option value="([^"]*)"', options).group(1)
    for name, text in re.findall(r'<textarea id="[^"]+" name="([^"]+)"[^>]*form="pageform"[^>]*>(.*?)</textarea>',
                                 page, re.S):
        data[name] = html.unescape(text)
    data.pop("action", None)
    return data


def save(t, page, **changes):
    """“Save” on a settings page, as shown now, with `changes`."""
    shown = t.client.get(f"/ui/settings/{page}")
    assert shown.status_code == 200
    return t.client.post(f"/ui/settings/{page}/save", data={**form_of(shown), **changes}, headers=ORIGIN)


# ----- the menu and the pages ----------------------------------------------------------------------


def test_the_system_menu_offers_the_settings_pages(site):
    menu = menu_of(site.client.get("/ui/about").text)
    system = menu[menu.index(">System<"):menu.index(">Servers<")]
    for page in settings.PAGES.values():
        assert f'<a href="{BASE}{page.path}">{page.title}</a>' in system, page.title
    assert system.count("<a href=") == len(settings.PAGES) == 3


def test_every_setting_is_on_one_page():
    keys = [k for page in settings.PAGES.values() for k in page.keys]
    assert sorted(keys) == sorted(PAGE_SETTINGS) and len(keys) == len(set(keys))


def test_only_the_mail_page_has_a_password():
    mail = settings.PAGES["notify"]
    assert (mail.password, mail.password_label, mail.account_key) == (
        "smtp_password", "Mail Account Password", "notify.username")
    assert mail.connection_keys == ("notify.smtp_host", "notify.username")
    assert settings.PASSWORDS == ("smtp_password",)


def test_what_cisco_apps_sets_has_no_page_here(site):
    """CUCM, the administrators, the time zone: on Cisco Apps Administration."""
    for path in ("/ui/settings/cucm", "/ui/settings/access", "/ui/admins", "/ui/setup"):
        assert site.client.get(path).status_code == 404, path


def test_each_page_shows_its_settings_values_and_origins(site):
    renewal = site.client.get("/ui/settings/renewal")
    text = words(renewal)
    assert renewal.status_code == 200 and 'value="25"' in renewal.text
    assert re.search(r"Renew Before the End \(days\) .*?Value: database \(set \S+ \S+ \S+ by jdoe\)", text)
    assert "Revert to the Default Value (the default: 30)" in text
    assert re.search(r"Time of Day .*?Value: default", text) and 'value="03:30"' in renewal.text
    assert "A change applies to the next run, without a restart." in text
    assert 'type="password"' not in renewal.text and "restart: " not in text
    mail = site.client.get("/ui/settings/notify")
    assert '<label for="password">Mail Account Password</label>' in mail.text
    assert "Password: not set" in words(mail) and "Send a Test Message" in words(mail)


# ----- “Save” ---------------------------------------------------------------------------


def test_only_what_changed_is_saved_and_applies_to_the_next_run(site, caplog):
    unchanged = save(site, "renewal")
    assert unchanged.status_code == 303 and site.store.settings() == SET
    box = status_box(site.client.get("/ui/settings/renewal"))
    assert "Update successful" in box and "Nothing changed." in box
    saved = save(site, "renewal", **{"renewal-days-before": "35"})
    assert saved.status_code == 303 and saved.headers["location"] == BASE + "/settings/renewal"
    assert site.store.settings() == {"renewal.days_before": 35}
    assert site.store.setting_info()["renewal.days_before"][1] == "bjones"
    assert "Settings saved (1): they apply to the next run." in status_box(site.client.get("/ui/settings/renewal"))
    assert any("bjones saved “Renewal Schedule”: renewal.days_before = 35" in r.getMessage() for r in caplog.records)
    assert site.state.current().renewal.days_before == 35  # the next run's


def test_values_are_checked_as_at_start_with_a_message_under_the_field(site):
    for page, changes, message in (
        ("renewal", {"renewal-time": "24:10"}, "A time of day like 03:30."),
        ("renewal", {"renewal-days-before": "0"}, "A number of days from 1 to"),
        ("renewal", {"renewal-days-before": "soon"}, "A number of days from 1 to"),
        ("acme", {"acme-contact": "nobody"}, "Type an email address"),
        ("acme", {"acme-dns-servers": "dns.example.net"}, "One IP address per line."),
        ("notify", {"notify-smtp-port": "70000"}, "A port number from 1 to 65535."),
        ("notify", {"notify-recipients": "nobody"}, "One email address per line."),
    ):
        response = save(site, page, **changes)
        assert response.status_code == 400 and under_a_field(response, message), (changes, status_box(response))
        assert "Nothing was saved." in status_box(response)
    assert site.store.settings() == SET


def test_a_setting_goes_back_to_its_default(site):
    site.store.set_settings({"notify.smtp_port": 465}, by="jdoe")
    assert save(site, "renewal", revert="renewal.days_before").status_code == 303
    assert site.store.settings() == {"notify.smtp_port": 465}  # the other page's setting stays
    assert re.search(r"Renew Before the End \(days\) .*?Value: default", words(site.client.get("/ui/settings/renewal")))


def test_a_page_saved_over_newer_settings_is_refused_with_the_fresh_values(site):
    shown = site.client.get("/ui/settings/renewal")
    site.store.set_settings({"renewal.time": "22:05"}, by="jdoe")  # another admin, meanwhile
    response = site.client.post("/ui/settings/renewal/save", data={**form_of(shown), "renewal-days-before": "35"},
                                headers=ORIGIN)
    assert response.status_code == 409
    assert "These settings were changed meanwhile by jdoe: nothing was saved." in status_box(response)
    assert 'value="22:05"' in response.text and site.store.settings() == {**SET, "renewal.time": "22:05"}
    assert save(site, "renewal", **{"renewal-days-before": "35"}).status_code == 303  # from the fresh page
    assert site.store.settings() == {"renewal.days_before": 35, "renewal.time": "22:05"}


def test_forms_need_a_session_their_origin_and_their_tokens(site):
    shown = site.client.get("/ui/settings/renewal")
    data = {**form_of(shown), "renewal-days-before": "35"}
    save_path = "/ui/settings/renewal/save"
    assert site.client.post(save_path, data=data, headers={"Origin": "https://evil.example"}).status_code == 403
    assert site.client.post(save_path, data={**data, "csrf": "nope"}, headers=ORIGIN).status_code == 403
    assert site.store.settings() == SET
    assert site.client.post(save_path, data=data, headers=ORIGIN).status_code == 303
    resent = site.client.post(save_path, data=data, headers=ORIGIN)  # a double click
    assert resent.status_code == 303 and site.store.setting_info()["renewal.days_before"][1] == "bjones"
    assert "This form was already sent" in status_box(site.client.get(resent.headers["location"]))
    site.client.cookies.clear()
    assert site.client.post(save_path, data=data, headers=ORIGIN).headers["location"] == LOGIN


def test_only_pages_with_a_form_use_up_a_form_token(site):
    """Pages without a form, shown many times, never push out the token of a settings page
    still open in another tab."""
    shown = site.client.get("/ui/settings/renewal")
    for _ in range(60):
        assert site.client.get("/ui/about").status_code == 200
    saved = site.client.post("/ui/settings/renewal/save", data={**form_of(shown), "renewal-days-before": "35"},
                             headers=ORIGIN)
    assert saved.status_code == 303 and site.store.settings() == {"renewal.days_before": 35}


def test_the_password_is_write_only(site):
    page = site.client.get("/ui/settings/notify")
    field = re.search(r'<input id="password"[^>]*>', page.text).group(0)
    assert 'type="password"' in field and "value=" not in field and 'autocomplete="new-password"' in field
    refused = save(site, "notify", password=PASSWORD, **{"notify-smtp-port": "x"})  # refused for another field
    assert refused.status_code == 400 and settings.PASSWORD_NOT_KEPT in words(refused)
    needed = save(site, "notify", **MAIL)
    assert needed.status_code == 400 and under_a_field(needed, settings.MAIL_PASSWORD_NEEDED)
    assert save(site, "notify", password=PASSWORD, **MAIL).status_code == 303
    shown = site.client.get("/ui/settings/notify")
    assert "New Mail Account Password saved (it will never be shown)." in status_box(shown)
    assert "Password: set in the database on" in words(shown) and "by bjones" in words(shown)


def test_the_page_says_when_the_saved_settings_cannot_be_read(site):
    with site.store._write(bump=False) as db:  # by hand: no page saves this
        db.execute("INSERT INTO setting (key, value, set_at, set_by) VALUES ('renewal.time', '\"25:99\"', '', NULL)")
    page = site.client.get("/ui/settings/renewal")
    assert page.status_code == 200 and "do not give a valid configuration" in status_box(page)


# ----- “Let's Encrypt Settings” and “Email Notifications”: their buttons --------------------------


MAIL = {"notify-when": "failure", "notify-recipients": "admin@example.net", "notify-sender": "clm@example.net",
        "notify-smtp-host": "mail.example.net", "notify-username": "clm"}


def press(site, page, button):
    """A page's second form (“Send a Test Message”...), then the page it leads to."""
    shown = site.client.get(f"/ui/settings/{page}").text
    form = re.search(r'<form method="post" action="[^"]*" id="extraform">.*?</form>', shown, re.S).group(0)
    data = dict(re.findall(r'name="(\w+)" value="([^"]*)"', form))
    answer = site.client.post(f"/ui/settings/{page}/{button}", data=data, headers=ORIGIN)
    assert answer.status_code == 303 and answer.headers["location"] == f"{BASE}/settings/{page}"
    return status_box(site.client.get(f"/ui/settings/{page}"))


def test_a_test_message_uses_the_password_saved(site):
    assert settings.MAIL_UNSET in press(site, "notify", "test")
    assert save(site, "notify", password=PASSWORD, **MAIL).status_code == 303
    sent = []
    site.state.engine.send = lambda cfg, password, message: sent.append((cfg.smtp_host, password, message["To"]))
    assert "mail.example.net took the test message for admin@example.net." in press(site, "notify", "test")
    assert sent == [("mail.example.net", PASSWORD, "admin@example.net")]

    def refuse(*_args):
        raise settings.notify.NotifyError("mail.example.net refuses the message")

    site.state.engine.send = refuse
    assert "Mail.example.net refuses the message." in press(site, "notify", "test")


def test_the_result_of_a_slow_test_message_shows_on_a_later_page(site, monkeypatch):
    assert save(site, "notify", password=PASSWORD, **MAIL).status_code == 303
    monkeypatch.setattr("ciscoclm.web.views.REFRESH_WAIT_SECONDS", 0.1)
    gate = threading.Event()
    site.state.engine.send = lambda cfg, password, message: gate.wait(20)
    with site.client:  # one event loop, as the service's: the work outlives its page
        try:
            assert settings.CHECK_SLOW in press(site, "notify", "test")
            assert "took the test message" not in status_box(site.client.get("/ui/settings/notify"))
        finally:
            gate.set()
        for _ in range(100):
            page = html.unescape(site.client.get("/ui/settings/notify").text)
            if "took the test message" in page:
                break
            time.sleep(0.05)
    assert "mail.example.net took the test message for admin@example.net." in page


def test_the_mail_password_does_not_follow_a_change_of_server(site):
    assert save(site, "notify", password=PASSWORD, **MAIL).status_code == 303
    moved = save(site, "notify", **{"notify-smtp-host": "mail.example.org"})
    assert moved.status_code == 400 and settings.MAIL_PASSWORD_AGAIN in words(moved)
    assert site.store.settings()["notify.smtp_host"] == "mail.example.net"
    assert save(site, "notify", **{"notify-smtp-port": "465", "notify-security": "tls"}).status_code == 303
    assert site.store.secret("smtp_password") == PASSWORD


def test_the_account_check_opens_it_and_reads_the_caa_records(site, tmp_path):
    from ciscoclm.dns.lookup import Caa
    from tests.fakenet import ACCOUNT, FakeClients, Site

    lab = Site(tmp_path / "lab.db")
    lab.store.close()
    lab.store, lab.inventory = site.store, type(lab.inventory)(site.store)
    lab.certificate(lab.server("cucm-pub", "cucm"))
    site.state.engine.clients = FakeClients(lab.net)
    page = words(site.client.get("/ui/settings/acme"))
    assert "Account: none yet" in page and "Let's Encrypt's Subscriber Agreement" in page
    assert "accept" in press(site, "acme", "account").lower() and lab.net.log == []  # not agreed yet: nothing asked
    assert save(site, "acme", **{"acme-terms-agreed": "1"}).status_code == 303
    box = press(site, "acme", "account")
    assert ACCOUNT in box and settings.CAA_FINE in box
    assert f'issue "letsencrypt.org; accounturi={ACCOUNT}"' in words(site.client.get("/ui/settings/acme"))
    lab.net.caa = [Caa(0, "issue", "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/2")]
    assert "CAA" in press(site, "acme", "account") and settings.CAA_FINE not in press(site, "acme", "account")
