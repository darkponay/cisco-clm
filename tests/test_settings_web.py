"""The settings pages (System > Renewal Schedule, Let's Encrypt Settings, Email Notifications): every setting of
config.PAGE_SETTINGS, checked as at start, only what changed written, a value equal to its default removed, Set to Default that
writes nothing, a page saved over newer settings refused (409). The mail account's password is write-only: every response and
log record is searched for it."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from types import SimpleNamespace

import pytest
from ciscoapps_client import texts
from ciscoapps_client.pages import VIOLATION
from ciscoapps_client.testing import FakeCiscoApps

from ciscoclm import cli
from ciscoclm.config import PAGE_SETTINGS, ConfigError
from ciscoclm.server import State, create_app
from ciscoclm.store import Store
from ciscoclm.web import settings
from ciscoclm.web.views import AdminViews
from tests.test_web import BASE, LOGIN, ORIGIN, browser, login, press, show

PASSWORD = "Mail-Pa55word!"
SET = {"renewal.days_before": 25}  # set some time ago; the other settings have their default
SET_BY = "jdoe"
UPDATED = [("info", texts.UPDATED)]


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
        seen.extend([*response.history, response])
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


def save(site, name, word="Save", **typed):
    """A button of a settings page as shown now, after typing; the page that comes."""
    return press(site.client, show(site.client, f"/settings/{name}"), word, **typed)


# ----- the menu and the pages ----------------------------------------------------------------------


def test_the_system_menu_offers_the_settings_pages(site):
    menu = show(site.client, "/about").menus["System"]
    assert menu == [(page.title, f"{BASE}{page.path}") for page in settings.PAGES.values()] and len(menu) == 3


def test_every_setting_is_on_one_page():
    keys = [k for page in settings.PAGES.values() for k in page.keys]
    assert sorted(keys) == sorted(PAGE_SETTINGS) and len(keys) == len(set(keys))
    assert [p.name for p in settings.PAGES.values() if settings.PASSWORD in p.fields] == ["notify"]


def test_every_setting_has_a_description_and_the_defaults_are_the_program_s():
    for page in settings.PAGES.values():
        for field in page.fields:
            assert field.help and (not field.has_default or field.default == settings.DEFAULTS[field.key]), field.key
    # An address, an account, the agreement and the DNS servers are never touched by Set to Default.
    assert {f.key for p in settings.PAGES.values() for f in p.fields if not f.has_default} == {
        "acme.terms_agreed", "acme.contact", "acme.dns_servers", "notify.recipients", "notify.sender", "notify.smtp_host",
        "notify.username", "password"}


def test_what_cisco_apps_sets_has_no_page_here(site):
    """CUCM, the administrators, the time zone: on Cisco Apps Administration."""
    for path in ("/ui/settings/cucm", "/ui/settings/access", "/ui/admins", "/ui/setup"):
        assert site.client.get(path).status_code == 404, path


def test_the_pages(site):
    renewal = show(site.client, "/settings/renewal")
    assert (renewal.title, renewal.status) == ("Renewal Schedule", [("info", "Status: Ready")])
    assert renewal.toolbar == renewal.bottom == ["Save", "Set to Default"]
    assert list(renewal.groups) == ["Daily Renewal Information", "Certificate Expiration Information"]
    assert renewal.values["Daily Renewal"] == "Enabled" and renewal.values["Time of Day"] == "03:30"
    assert renewal.values["Renew Before the End"] == "25"
    assert "restarts the services of the certificates that it renews" in renewal.root.text  # said before Save
    assert renewal.related == [("settings_acme", "Let's Encrypt Settings"), ("settings_notify", "Email Notifications"),
                               ("certificates", "Certificates")]
    assert 'type="password"' not in renewal.html

    acme = show(site.client, "/settings/acme")
    assert acme.toolbar == acme.bottom == ["Save", "Set to Default", "Check Account and CAA Records"]
    assert acme.values["Subscriber Agreement Accepted"] == "No" and acme.values["Account"] == "None yet"
    link = acme.root.first("a", class_="content-form-button")
    assert (link.text, link.attrs["href"], link.attrs["target"]) == (
        "Read the Agreement", "https://letsencrypt.org/repository/", "_blank")

    mail = show(site.client, "/settings/notify")
    assert mail.toolbar == mail.bottom == ["Save", "Set to Default", "Send a Test Message"]
    assert list(mail.groups) == ["Email Notification Information", "Mail Server Information", "Mail Account Information"]
    assert {"Mail Account Password", "Confirm Mail Account Password"} <= set(mail.values)


# ----- Save ---------------------------------------------------------------------------


def test_only_what_changed_is_saved_and_applies_to_the_next_run(site, caplog):
    assert save(site, "renewal").status == [("info", texts.NO_CHANGE)] and site.store.settings() == SET
    saved = save(site, "renewal", renewal_days_before="35")
    assert saved.status == UPDATED and saved.values["Renew Before the End"] == "35"
    assert site.store.settings() == {"renewal.days_before": 35}
    assert site.store.setting_info()["renewal.days_before"][1] == "bjones"
    assert any("bjones saved “Renewal Schedule”: renewal.days_before = 35" in r.getMessage() for r in caplog.records)
    assert site.state.current().renewal.days_before == 35  # the next run's


def test_values_are_checked_as_at_start_with_a_message_under_the_field(site):
    for page, typed, field, message in (
        ("renewal", {"renewal_time": "24:10"}, "renewal-time",
         "Value entered for Time of Day is not valid. A time of day like 03:30."),
        ("renewal", {"renewal_time": ""}, "renewal-time", texts.required("Time of Day")),
        ("renewal", {"renewal_days_before": "0"}, "renewal-days-before", texts.out_of_range("Renew Before the End", 1, 80)),
        ("renewal", {"renewal_days_before": "soon"}, "renewal-days-before", texts.not_a_number("Renew Before the End")),
        ("acme", {"acme_contact": "nobody"}, "acme-contact", "Type an email address"),
        ("acme", {"acme_dns_servers": "dns.example.net"}, "acme-dns-servers", "One IP address per line."),
        ("acme", {"acme_propagation_seconds": "59"}, "acme-propagation-seconds",
         texts.out_of_range("DNS Propagation", 60, 3600)),
        ("notify", {"notify_smtp_port": "70000"}, "notify-smtp-port", texts.out_of_range("Port", 1, 65535)),
        ("notify", {"notify_recipients": "nobody"}, "notify-recipients", "One email address per line."),
    ):
        refused = save(site, page, **typed)
        assert refused.status_code == 400 and message in refused.problems[field] and refused.focus == field, typed
        ((kind, said),) = refused.status
        assert kind == "error" and said.startswith("Update failed. ") and message in said
        assert refused.values[next(f.label for f in settings.PAGES[page].fields if f.name == field)] == next(iter(typed.values()))
    assert site.store.settings() == SET


def test_the_rules_between_several_settings(site):
    unset = save(site, "notify", notify_when="failure")
    assert unset.status_code == 400 and "To send emails, set the recipients" in unset.problems["notify-when"]
    clear = save(site, "notify", notify_security="none", notify_username="clm", password=PASSWORD, password_confirm=PASSWORD)
    assert clear.status_code == 400 and "never sent without encryption" in clear.problems["notify-security"]
    assert site.store.settings() == SET and site.store.secret("smtp_password") is None


def test_a_value_equal_to_its_default_leaves_the_database(site):
    """A later version's default then applies. The other pages' settings stay."""
    site.store.set_settings({"notify.smtp_port": 465, "renewal.time": "03:30"}, by="jdoe")
    assert save(site, "renewal", renewal_days_before="30").status == UPDATED
    assert site.store.settings() == {"notify.smtp_port": 465}


def test_set_to_default_fills_the_page_and_writes_nothing(site):
    stored = {**SET, "renewal.enabled": False, "renewal.time": "22:05"}
    site.store.set_settings(stored, by="jdoe")
    page = save(site, "renewal", "Set to Default", renewal_time="21:00")
    assert page.status == [("warning", texts.SUGGESTED)] and site.store.settings() == stored
    assert [page.values[k] for k in ("Daily Renewal", "Time of Day", "Renew Before the End")] == ["Enabled", "03:30", "30"]
    assert press(site.client, page, "Save").status == UPDATED and site.store.settings() == {}


def test_set_to_default_leaves_the_agreement_the_addresses_and_the_password(site):
    """Without the agreement or the DNS servers, nothing would be renewed any more."""
    site.store.set_settings({"acme.terms_agreed": True, "acme.contact": "clm@example.net", "acme.dns_servers": ["192.0.2.53"],
                             "acme.directory": "staging", "acme.propagation_seconds": 60})
    assert press(site.client, save(site, "acme", "Set to Default"), "Save").status == UPDATED
    assert site.store.settings() == {**SET, "acme.terms_agreed": True, "acme.contact": "clm@example.net",
                                     "acme.dns_servers": ["192.0.2.53"]}
    assert save(site, "notify", password=PASSWORD, password_confirm=PASSWORD, **MAIL).status == UPDATED
    page = save(site, "notify", "Set to Default", password="typed-too", password_confirm="typed-too")
    assert page.values["Send an Email"] == "Never" and page.values["Mail Account"] == "clm"
    assert texts.NOT_KEPT in page.root.text and "typed-too" not in page.html
    assert press(site.client, page, "Save").status == UPDATED and site.store.secret("smtp_password") == PASSWORD


def test_the_agreement_box_ticked_unticked_and_absent(site):
    """Nothing is asked of Let's Encrypt without it: a form that lost the box changes nothing."""
    assert save(site, "acme", acme_terms_agreed="1").status == UPDATED
    assert site.store.settings()["acme.terms_agreed"] is True
    page = show(site.client, "/settings/acme")
    assert page.values["Subscriber Agreement Accepted"] == "Yes"
    _method, _path, fields = page.form("pageform")
    without = [(k, v) for k, v in fields if k != "acme-terms-agreed"]
    answer = site.client.post("/ui/settings/acme/save", data=dict(without), headers=ORIGIN)
    assert answer.status_code == 303 and site.store.settings()["acme.terms_agreed"] is True
    assert save(site, "acme", acme_terms_agreed=None).status == UPDATED
    assert "acme.terms_agreed" not in site.store.settings()


def test_a_page_saved_over_newer_settings_is_refused_with_the_fresh_values(site):
    shown = show(site.client, "/settings/renewal")
    site.store.set_settings({"renewal.time": "22:05"}, by="jdoe")  # another admin, meanwhile
    refused = press(site.client, shown, "Save", renewal_days_before="35")
    assert refused.status_code == 409 and refused.status == [("error", texts.changed_meanwhile("This configuration"))]
    assert refused.values["Time of Day"] == "22:05" and refused.values["Renew Before the End"] == "25"
    assert site.store.settings() == {**SET, "renewal.time": "22:05"}
    assert press(site.client, refused, "Save", renewal_days_before="35").status == UPDATED  # from the fresh page
    assert site.store.settings() == {"renewal.days_before": 35, "renewal.time": "22:05"}


def test_a_change_of_another_page_is_no_newer_version_of_this_one(site):
    shown = show(site.client, "/settings/renewal")
    site.store.set_settings({"notify.smtp_port": 465}, by="jdoe")
    assert press(site.client, shown, "Save", renewal_days_before="35").status == UPDATED


def test_settings_changed_between_the_check_and_the_write_are_not_overwritten(site, monkeypatch):
    write = AdminViews._write_settings

    def later(self, *args):
        site.store.set_settings({"renewal.time": "22:05"}, by="jdoe")
        return write(self, *args)

    monkeypatch.setattr(AdminViews, "_write_settings", later)
    assert save(site, "renewal", renewal_days_before="35").status_code == 409
    assert site.store.settings() == {**SET, "renewal.time": "22:05"}


def test_forms_need_a_session_their_origin_and_their_tokens(site):
    shown = show(site.client, "/settings/renewal")
    data = {**dict(shown.form("pageform")[2]), "renewal-days-before": "35", "action": "save"}
    path = "/ui/settings/renewal/save"
    assert site.client.post(path, data=data, headers={"Origin": "https://evil.example"}).status_code == 403
    refused = site.client.post(path, data={**data, "csrf": "nope"}, headers=ORIGIN)
    assert refused.status_code == 403 and VIOLATION in refused.text
    assert site.store.settings() == SET
    assert site.client.post(path, data=data, headers=ORIGIN).status_code == 303
    resent = site.client.post(path, data={**data, "renewal-days-before": "36"}, headers=ORIGIN)  # a double click
    assert resent.status_code == 303 and site.store.settings() == {"renewal.days_before": 35}
    assert ("warning", texts.FORM_USED) in show(site.client, "/settings/renewal").status
    site.client.cookies.clear()
    assert site.client.post(path, data=data, headers=ORIGIN).headers["location"] == LOGIN


def test_only_pages_with_a_form_use_up_a_form_token(site):
    """Pages without a form, shown many times, never push out the token of a settings page still open in another tab."""
    shown = show(site.client, "/settings/renewal")
    for _ in range(60):
        assert site.client.get("/ui/about").status_code == 200
    assert press(site.client, shown, "Save", renewal_days_before="35").status == UPDATED


# ----- the mail account's password ----------------------------------------------------------------


MAIL = {"notify_when": "failure", "notify_recipients": "admin@example.net", "notify_sender": "clm@example.net",
        "notify_smtp_host": "mail.example.net", "notify_username": "clm"}


def test_the_password_is_write_only(site):
    for name in ("password", "password-confirm"):
        field = show(site.client, "/settings/notify").root.first("input", name=name)
        assert field.attrs["type"] == "password" and "value" not in field.attrs
        assert field.attrs["autocomplete"] == "new-password"
    refused = save(site, "notify", password=PASSWORD, password_confirm=PASSWORD, notify_smtp_port="x")  # for another field
    assert refused.status_code == 400 and texts.NOT_KEPT in refused.root.text
    needed = save(site, "notify", **MAIL)
    assert needed.status_code == 400 and needed.problems == {"password": texts.required("Mail Account Password")}
    shown = save(site, "notify", password=PASSWORD, password_confirm=PASSWORD, **MAIL)
    assert shown.status == UPDATED and site.store.secret("smtp_password") == PASSWORD
    group = shown.groups["Mail Account Information"].text
    assert "Set on 20" in group and "by bjones. Leave both fields empty to keep it." in group


def test_the_two_fields_of_the_password_must_be_the_same(site):
    for confirm in ("", "Mail-Pa55word?"):
        refused = save(site, "notify", password=PASSWORD, password_confirm=confirm, **MAIL)
        assert refused.status_code == 400
        assert refused.problems == {"password": texts.not_the_same("Mail Account Password")}
    assert site.store.settings() == SET and site.store.secret("smtp_password") is None


def test_set_to_default_keeps_what_is_typed_in_the_other_fields_even_wrong(site):
    site.store.set_settings({**SET, "acme.contact": "clm@example.net"})
    page = save(site, "acme", "Set to Default", acme_contact="not an address", acme_dns_servers="not an IP address")
    assert page.values["Contact Address"] == "not an address" and page.values["DNS Servers"] == "not an IP address"
    refused = press(site.client, page, "Save")
    assert refused.status_code == 400 and set(refused.problems) == {"acme-contact", "acme-dns-servers"}


def test_the_mail_password_does_not_follow_a_change_of_server_or_account(site):
    assert save(site, "notify", password=PASSWORD, password_confirm=PASSWORD, **MAIL).status == UPDATED
    for typed in ({"notify_smtp_host": "mail.example.org"}, {"notify_username": "other"}):
        moved = save(site, "notify", **typed)
        assert moved.status_code == 400 and moved.problems == {"password": settings.PASSWORD_AGAIN}
    assert site.store.settings()["notify.smtp_host"] == "mail.example.net"
    assert save(site, "notify", notify_smtp_port="465", notify_security="tls").status == UPDATED
    assert site.store.secret("smtp_password") == PASSWORD


def test_a_new_password_makes_the_page_newer(site):
    """The page tells when the password was set: a save from an older page is refused."""
    assert save(site, "notify", password=PASSWORD, password_confirm=PASSWORD, **MAIL).status == UPDATED
    shown = show(site.client, "/settings/notify")
    with site.store._write(bump=False) as db:
        db.execute("UPDATE secret SET set_at = '2099-01-01T00:00:00+00:00', set_by = 'jdoe' WHERE name = 'smtp_password'")
    refused = press(site.client, shown, "Save", notify_smtp_port="465", notify_security="tls")
    assert refused.status_code == 409 and refused.status == [("error", texts.changed_meanwhile("This configuration"))]


def test_the_page_says_when_the_saved_settings_cannot_be_read(site):
    with site.store._write(bump=False) as db:  # by hand: no page saves this
        db.execute("INSERT INTO setting (key, value, set_at, set_by) VALUES ('renewal.time', '\"25:99\"', '', NULL)")
    page = show(site.client, "/settings/renewal")
    _ready, (kind, said) = page.status
    assert page.status_code == 200 and kind == "warning" and "cannot be used: the page shows those in service" in said
    assert page.values["Time of Day"] == "03:30" and "25:99" in page.groups[texts.UNUSABLE_LEGEND].text
    # Save puts the values that the page shows in their place.
    saved = press(site.client, page, "Save")
    assert saved.status == UPDATED and texts.UNUSABLE_LEGEND not in saved.groups and "renewal.time" not in site.store.settings()


def test_each_page_repairs_its_own_settings_even_when_another_page_is_wrong_too(site):
    with site.store._write(bump=False) as db:  # by hand: no page saves these
        db.execute("INSERT INTO setting (key, value, set_at, set_by) VALUES ('renewal.time', '\"25:99\"', '', NULL)")
        db.execute("INSERT INTO setting (key, value, set_at, set_by) VALUES ('notify.smtp_port', '99999', '', NULL)")
    assert save(site, "renewal", renewal_time="26:00").status_code == 400  # still wrong
    assert "renewal.time" in site.store.settings()
    one, still = save(site, "renewal", renewal_days_before="35").status
    assert [one] == UPDATED and "for “Email Notifications” cannot be used: correct them there" in still[1]
    # What was repaired applies at once, and the page shows it: its next Save does not put the old value back.
    assert show(site.client, "/settings/renewal").values["Renew Before the End"] == "35"
    assert site.state.current().renewal.days_before == 35 and "renewal.time" not in site.store.settings()
    assert save(site, "notify").status == UPDATED and "notify.smtp_port" not in site.store.settings()
    assert texts.UNUSABLE_LEGEND not in show(site.client, "/settings/renewal").groups


@pytest.mark.parametrize(("key", "text", "page", "typed"), [
    ("renewal.enabled", "0", "renewal", {"renewal_enabled": "0"}), ("renewal.days_before", "25.0", "renewal", {}),
    ("renewal.time", "at night", "renewal", {}), ("notify.recipients", "nobody", "notify", {})])
def test_a_setting_that_cisco_clm_refuses_at_its_start_is_always_replaced(site, key, text, page, typed):
    with site.store._write(bump=False) as db:  # by hand: no page saves this
        db.execute("INSERT INTO setting (key, value, set_at, set_by) VALUES (?, ?, '', NULL) "
                   "ON CONFLICT (key) DO UPDATE SET value = excluded.value", (key, text))
    with pytest.raises(ConfigError):
        cli.effective_config(site.path)
    assert texts.UNUSABLE_LEGEND in show(site.client, f"/settings/{page}").groups
    saved = save(site, page, **typed)
    assert saved.status == UPDATED and texts.UNUSABLE_LEGEND not in saved.groups and cli.effective_config(site.path)


# ----- the mail account's password goes only where it was typed for --------------------------------


def moved_to_another_server(site):
    """The service started with one mail server; another one is saved since, with its own password."""
    assert save(site, "notify", password="Old-1", password_confirm="Old-1", **MAIL).status == UPDATED
    site.state.cfg = cli.effective_config(site.path)
    assert save(site, "notify", notify_smtp_host="new.example.net", password=PASSWORD,
                password_confirm=PASSWORD).status == UPDATED


def test_a_repaired_page_does_not_send_the_password_to_the_server_of_the_start(site):
    moved_to_another_server(site)
    with site.store._write(bump=False) as db:
        db.execute("INSERT INTO setting (key, value, set_at, set_by) VALUES ('notify.smtp_port', '99999', '', NULL) "
                   "ON CONFLICT (key) DO UPDATE SET value = excluded.value")
    sent = []
    site.state.engine.send = lambda cfg, password, message: sent.append((cfg.smtp_host, password))
    page = show(site.client, "/settings/notify")
    assert page.values["Mail Server"] == "mail.example.net"  # the one of the start
    refused = press(site.client, page, "Save")
    assert refused.status_code == 400 and settings.PASSWORD_AGAIN in refused.root.text
    assert "settings saved cannot be used" in save(site, "notify", "Send a Test Message").status[0][1] and sent == []


def test_another_wrong_page_does_not_change_the_mail_server(site):
    moved_to_another_server(site)
    with site.store._write(bump=False) as db:
        db.execute("INSERT INTO setting (key, value, set_at, set_by) VALUES ('renewal.time', '\"25:99\"', '', NULL)")
    sent = []
    site.state.engine.send = lambda cfg, password, message: sent.append((cfg.smtp_host, password))
    save(site, "notify", "Send a Test Message")
    assert sent == [("new.example.net", PASSWORD)]


def test_a_run_in_progress_sends_its_report_to_the_server_saved_meanwhile(site):
    assert save(site, "notify", password="Old-1", password_confirm="Old-1", **{**MAIL, "notify_when": "always"}).status == UPDATED
    engine, sent = site.state.engine, []
    id = engine.history.start("renewal", "normal", "", None)
    work = SimpleNamespace(cfg=engine.current(), id=id)
    assert save(site, "notify", notify_smtp_host="new.example.net", password=PASSWORD,
                password_confirm=PASSWORD).status == UPDATED
    engine.history.end(id, "success")
    engine.send = lambda cfg, password, message: sent.append((cfg.smtp_host, password))
    asyncio.run(engine._tell(work))
    assert sent == [("new.example.net", PASSWORD)]


# ----- Check Account and CAA Records, Send a Test Message ------------------------------------------


def test_a_test_message_uses_the_password_saved(site):
    assert save(site, "notify", "Send a Test Message").status == [("error", settings.MAIL_UNSET)]
    assert save(site, "notify", password=PASSWORD, password_confirm=PASSWORD, **MAIL).status == UPDATED
    sent = []
    site.state.engine.send = lambda cfg, password, message: sent.append((cfg.smtp_host, password, message["To"]))
    assert save(site, "notify", "Send a Test Message").status == [
        ("info", "mail.example.net took the test message for admin@example.net.")]
    assert sent == [("mail.example.net", PASSWORD, "admin@example.net")]

    def refuse(*_args):
        raise settings.notify.NotifyError("mail.example.net refuses the message")

    site.state.engine.send = refuse
    assert save(site, "notify", "Send a Test Message").status == [("error", "Mail.example.net refuses the message.")]


def test_the_result_of_a_slow_test_message_shows_on_a_later_page(site, monkeypatch):
    assert save(site, "notify", password=PASSWORD, password_confirm=PASSWORD, **MAIL).status == UPDATED
    monkeypatch.setattr("ciscoapps_client.pages.WAIT_SECONDS", 0.1)
    gate = threading.Event()
    site.state.engine.send = lambda cfg, password, message: gate.wait(20)
    said = ("info", "mail.example.net took the test message for admin@example.net.")
    with site.client:  # one event loop, as the service's: the work outlives its page
        try:
            assert save(site, "notify", "Send a Test Message").status == [("warning", settings.CHECK_SLOW)]
            assert said not in show(site.client, "/settings/notify").status
        finally:
            gate.set()
        for _ in range(100):
            status = show(site.client, "/settings/notify").status
            if said in status:
                break
            time.sleep(0.05)
    assert said in status


def test_the_account_check_opens_it_and_reads_the_caa_records(site, tmp_path):
    from ciscoclm.dns.lookup import Caa
    from tests.fakenet import ACCOUNT, FakeClients, Site

    lab = Site(tmp_path / "lab.db")
    lab.store.close()
    lab.store, lab.inventory = site.store, type(lab.inventory)(site.store)
    lab.certificate(lab.server("cucm-pub", "cucm"))
    site.state.engine.clients = FakeClients(lab.net)
    word = "Check Account and CAA Records"
    ((kind, said),) = save(site, "acme", word).status
    assert kind == "error" and "accept" in said.lower() and lab.net.log == []  # not agreed yet: nothing asked
    assert save(site, "acme", acme_terms_agreed="1").status == UPDATED
    checked = save(site, "acme", word)
    assert checked.status == [("info", settings.ACCOUNT_OPEN.format(url=ACCOUNT)), ("info", settings.CAA_FINE)]
    assert checked.values["Account"] == ACCOUNT
    assert checked.values["CAA Record"] == f'CAA 0 issue "letsencrypt.org; accounturi={ACCOUNT}"'
    lab.net.caa = [Caa(0, "issue", "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/2")]
    status = save(site, "acme", word).status
    assert any(kind == "error" and "CAA" in said for kind, said in status) and ("info", settings.CAA_FINE) not in status
