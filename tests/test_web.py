"""The config page (administrators only): the host's common login, CSRF, the header, the menus. What every application does
alike (who may see a page, Logout, the inactivity box) is tested with the library, in voice-apps; here, that CLM uses
it."""

import dataclasses
import re

import pytest
from starlette.testclient import TestClient
from voiceapps_client import COOKIE
from voiceapps_client.pages import FORM_SIZE, VIOLATION
from voiceapps_client.reading import Page, read
from voiceapps_client.testing import APPS, PUBLISHER, FakeVoiceApps

from tests.fakenet import authority
from tests.test_cli import EXAMPLE
from voiceclm import config
from voiceclm.certinfo import from_pem
from voiceclm.history import CHECK, NORMAL
from voiceclm.inventory import Authority, DnsAccount, Inventory, Server
from voiceclm.server import State, create_app
from voiceclm.store import Store
from voiceclm.web.certificates import new_certificate
from voiceclm.web.views import AdminViews

SITE = "https://testserver"
BASE = f"{SITE}/ui"
ORIGIN = {"Origin": SITE}
LOGIN = f"{SITE}/?app=voice-clm"  # the host's login page, CLM chosen


def make_state(tmp_path, socket=True, fake=None, **more):
    """CLM's state, from the example file: its database in `tmp_path`, listening on the socket (Apache's way in) or on
    TCP; its config page at BASE."""
    cfg = config.load(EXAMPLE)
    cfg = dataclasses.replace(cfg, web=dataclasses.replace(
        cfg.web, listen_socket="/run/voice-clm/http.sock" if socket else "", admin_base_url=BASE))
    fake = fake or FakeVoiceApps("voice-clm")
    return State(cfg, store=more.pop("store", None) or Store(tmp_path / "db"), apps=fake.client(), **more)


def browser(app, fake):
    """A browser behind Apache's HTTPS site; login() gives it a session of `fake`."""
    client = TestClient(app, base_url=SITE, headers={"X-Voice-Clm-Https": "1"}, follow_redirects=False)
    client.fake = fake
    return client


@pytest.fixture
def web(tmp_path):
    """(the browser, the state, the stand-in for voice-apps, the views)"""
    fake = FakeVoiceApps("voice-clm")
    state = make_state(tmp_path, fake=fake)
    admin = AdminViews(state)
    yield browser(create_app(state, run_jobs=False, admin=admin), fake), state, fake, admin
    state.store.close()


def login(client, user="bjones", name="Bob Jones", **more):
    """Somebody logs in on the host's login page, and lands on CLM's home page."""
    if COOKIE in client.cookies:
        client.cookies.delete(COOKIE)
    client.cookies.set(COOKIE, client.fake.log_in(user, name, **more), domain="testserver.local", path="/")
    return client.get("/ui/about")


def session_of(admin):
    (session,) = admin.apps._sessions.values()
    return session


def csrf_of(admin):
    return session_of(admin).csrf


def new_form(admin):
    """A single-use form token, as a rendered page would carry."""
    return session_of(admin).new_form()


def post(client, admin, path, token=None, **data):
    """A form that no page of ours made."""
    fields = {"csrf": csrf_of(admin), "form": token or new_form(admin), **data}
    return client.post(path, data=fields, headers=ORIGIN)


def show(client, path, **params) -> Page:
    """A page, as its reader sees it: show(client, "/servers", q="cucm")."""
    return read(client.get(f"/ui{path}", params=params or None))


def press(client, page, word, tick=(), **typed) -> Page:
    """Presses a button, as a browser: every field of the page is sent with it, and a redirection is followed."""
    client.follow_redirects = True
    try:
        return page.press(client, word, headers=ORIGIN, tick=tick, **typed)
    finally:
        client.follow_redirects = False


# ----- who gets in -----------------------------------------------------------------------------


def test_plain_http_is_refused(web):
    client, *_ = web
    login(client)
    for path in ("/ui/", "/ui/about", "/ui/go?to=servers", "/ui/session"):
        assert client.get(path, headers={"X-Voice-Clm-Https": ""}).status_code == 403, path


def test_https_header_is_trusted_only_from_the_socket_or_a_proxy(tmp_path):
    state = make_state(tmp_path, socket=False)
    app = create_app(state, run_jobs=False, admin=AdminViews(state))
    headers = {"X-Voice-Clm-Https": "1"}
    outsider = TestClient(app, base_url=SITE, client=("192.0.2.9", 5000), follow_redirects=False)
    assert outsider.get("/ui/about", headers=headers).status_code == 403
    proxy = TestClient(app, base_url=SITE, client=("127.0.0.1", 5000), follow_redirects=False)
    assert proxy.get("/ui/about", headers=headers).headers["location"] == LOGIN
    state.store.close()


def test_the_login_is_the_hosts(web):
    client, state, fake, admin = web
    assert client.get("/ui/").headers["location"] == f"{BASE}/about"
    assert client.get("/ui/login").headers["location"] == f"{BASE}/about"  # a bookmark of the login page of version 0.1
    for path in ("/ui/about", "/ui/servers", "/ui/settings/renewal", "/ui/help/"):
        response = client.get(path)
        assert response.status_code == 303 and response.headers["location"] == LOGIN, path
    home = login(client)
    assert home.status_code == 200 and read(home).root.first(class_="cuesHeaderTextBold").text == "bjones"
    assert "frame-ancestors 'none'" in home.headers["content-security-policy"]
    assert home.headers["cache-control"] == "no-store"
    # No page asks for a password of CUCM, and nothing of the login is CLM's.
    assert 'type="password"' not in home.text and client.post("/ui/login", headers=ORIGIN).status_code == 405
    # Logged out in another application of the host: here too, at the next click.
    fake.logins.clear()
    assert client.get("/ui/servers").headers["location"] == f"{LOGIN}&expired=1"


def test_an_administrator_no_more_loses_access_at_the_next_click(web):
    client, _, fake, _ = web
    login(client)
    fake.not_admin.add("bjones")
    assert client.get("/ui/servers").headers["location"] == f"{LOGIN}&ended=1"


def test_while_voice_apps_does_not_answer_the_pages_say_so(web):
    client, _, fake, _ = web
    login(client)
    fake.down = True
    response = client.get("/ui/servers")
    assert response.status_code == 503 and "common login of this server does not answer" in response.text
    assert client.get("/health").json()["ready"] is False
    fake.down = False
    assert client.get("/ui/servers").status_code == 200 and client.get("/health").status_code == 200


def test_forms_need_csrf_and_same_origin(web):
    client, state, _, admin = web
    login(client)
    csrf = csrf_of(admin)
    paths = [route.path.replace("{id:int}", "1").replace("{sha256}", "AA").replace("{name}", "renewal") for route in admin.routes()
             if "POST" in (route.methods or ()) and not route.path.startswith("/ui/session")]
    assert {"/ui/settings/renewal/save", "/ui/servers/new", "/ui/runs/start", "/ui/authorities/1/rootkey"} <= set(paths)
    for path in paths:
        for data, headers in (({}, ORIGIN), ({"csrf": "nope"}, ORIGIN), ({"csrf": "é"}, ORIGIN),
                              ({"csrf": csrf}, {"Origin": "https://evil.example"}), ({"csrf": csrf}, {}),
                              ({"csrf": csrf}, {**ORIGIN, "Sec-Fetch-Site": "cross-site"})):
            assert client.post(path, data=data, headers=headers).status_code == 403, (path, data, headers)
    refused = client.post("/ui/servers/new", data={"csrf": "nope"}, headers={**ORIGIN, "Accept": "text/html"})
    assert refused.status_code == 403 and VIOLATION in read(refused).root.text  # a page, for a person
    assert state.store.settings() == {} and not state.engine.busy


def test_too_large_forms_are_refused(web):
    client, *_ = web
    login(client)
    for path in ("/ui/settings/renewal/save", "/ui/servers/new"):
        response = client.post(path, content=b"x", headers={
            **ORIGIN, "Content-Length": str(FORM_SIZE + 1), "Content-Type": "multipart/form-data; boundary=x"})
        assert response.status_code == 413


def test_logout_ends_the_session_everywhere(web):
    client, _, fake, admin = web
    login(client)
    assert client.post("/ui/logout", data={"csrf": "nope"}, headers=ORIGIN).status_code == 403 and fake.logins
    response = client.post("/ui/logout", data={"csrf": csrf_of(admin)}, headers=ORIGIN)
    assert response.status_code == 303 and response.headers["location"] == LOGIN and not fake.logins
    assert client.get("/ui/servers").headers["location"].startswith(LOGIN)


def test_admin_url_must_be_https(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text('[web]\nadmin_base_url = "http://h/clm"\n', encoding="utf-8")
    with pytest.raises(config.ConfigError, match="https"):
        config.load(path)
    assert config.load(EXAMPLE).web.admin_base_url == "https://svc.example.net/clm"


def test_admin_url_checks():
    config._admin_url("https://svc.example.net/clm")
    config._admin_url("https://svc.example.net:8443")
    for bad in ("https://host:99999/x", "https://host:abc", "https://exemple-é.fr", "https://user@host/x"):
        with pytest.raises(config.ConfigError):
            config._admin_url(bad)


def test_what_starlette_answers_itself_has_the_security_headers_too(web):
    client, *_ = web
    login(client)
    # Never a redirect to the backend's address.
    for path in ("/ui/nothing", "/ui/about/", "/ui/static/other.css", "/nothing"):
        response = client.get(path)
        assert response.status_code == 404 and response.text == "Not Found", path
        assert response.headers["x-content-type-options"] == "nosniff", path
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"], path
        assert response.headers["cache-control"] == "no-store", path
    response = client.get("/ui/session/keepalive")
    assert response.status_code == 405 and response.headers["allow"] == "POST"
    assert response.headers["x-frame-options"] == "DENY"
    # A person gets a page.
    response = client.get("/ui/nothing", headers={"Accept": "text/html"})
    assert response.status_code == 404 and "The requested page does not exist." in read(response).root.text


def test_a_failure_shows_a_page_without_its_details(web, monkeypatch):
    client, _, _, admin = web
    login(client)
    monkeypatch.setattr(admin.inventory, "servers", lambda: 1 / 0)
    with pytest.raises(ZeroDivisionError):  # the service's log has it
        client.get("/ui/servers")
    other = TestClient(client.app, base_url=SITE, headers=client.headers, cookies=client.cookies, raise_server_exceptions=False)
    response = other.get("/ui/servers", headers={"Accept": "text/html"})
    assert response.status_code == 500 and "An error has occurred" in read(response).root.text
    assert "ZeroDivisionError" not in response.text and "frame-ancestors 'none'" in response.headers["content-security-policy"]


# ----- the header, the menus, the files ---------------------------------------------------------


def test_the_header_names_voice_clm_and_its_menu_leads_to_the_other_applications(web):
    """The applications of the host, Voice Apps Administration, then CUCM's; "Go" asks voice-apps."""
    client, *_ = web
    home = login(client)
    page = read(home).root
    assert "Certificate Lifecycle Manager For Cisco Unified Communications Solutions" in page.text
    menu = page.first("select", id="appNav")
    assert [(o.attrs["value"], o.text) for o in menu.all("option")] == [(a["key"], a["name"]) for a in APPS]
    assert menu.first("option", selected=True).attrs["value"] == "voice-clm"
    # Browsers check the menu's form redirect against form-action: CUCM's origin, and only it, is allowed.
    assert f"form-action 'self' https://{PUBLISHER}:8443;" in home.headers["content-security-policy"]


def test_related_links_go_has_fixed_targets(web):
    client, *_ = web
    for target in ("servers", "certificates", "authorities", "dns", "trust", "runs"):
        assert client.get(f"/ui/go?to={target}").headers["location"] == f"{BASE}/{target}"
    for name in ("renewal", "acme", "notify"):
        assert client.get(f"/ui/go?to=settings_{name}").headers["location"] == f"{BASE}/settings/{name}"
    for target in ("home", "ccmadmin", "admins", "settings_cucm", "settings_", "https://evil.example", "//evil.example", "²",
                   ""):
        assert client.get("/ui/go", params={"to": target}).headers["location"] == f"{BASE}/about", target


def test_the_menus_are_system_then_help(web):
    """CUCM's order: System first, Help last; each entry a noun that opens its page."""
    client, *_ = web
    login(client)
    assert show(client, "/servers").menus == {
        "System": [("Renewal Schedule", f"{BASE}/settings/renewal"), ("Let's Encrypt Settings", f"{BASE}/settings/acme"),
                   ("Email Notifications", f"{BASE}/settings/notify")],
        "Servers": [("Server", f"{BASE}/servers")],
        "Certificates": [("Certificate", f"{BASE}/certificates"), ("Certificate Authority", f"{BASE}/authorities"),
                         ("DNS Account", f"{BASE}/dns"), ("Trusted Authorities", f"{BASE}/trust")],
        "Runs": [("Run History", f"{BASE}/runs")],
        "Help": [("Contents", f"{BASE}/help/"), ("This Page", f"{BASE}/help/servers"), ("About", f"{BASE}/about")],
    }


def every_page(client, state):
    """(the path, the response) of each kind of page, with a server, a certificate, an authority and a DNS account saved."""
    login(client)
    inventory = Inventory(state.store)
    server = inventory.save_server(Server("cucm-pub", "cucm", "cucm-pub.example.net", "admin"), "test", {"password": "Example-1"})
    inventory.save_certificate(new_certificate(inventory.server(server), "tomcat"), "test")
    root, issuing, key, root_key = authority("Example Issuing", "Example")
    inventory.add_authority(Authority("Internal", root, issuing, 825), key, root_key, "test")
    inventory.save_dns_account(DnsAccount("Cloudflare", "cloudflare", {}, ("example.net",)), "test", {"token": "t"})
    trusted = from_pem(root)[0]
    inventory.set_trusted_ca(trusted, "keep", "", "test")
    run = state.engine.history.start(CHECK, NORMAL, "", "test")
    records = [f"/{name}/1{more}" for name in ("servers", "certificates", "authorities", "dns") for more in ("", "/delete")]
    for path in ("/about", "/servers", "/certificates", "/authorities", "/dns", "/trust", "/runs", "/servers/new",
                 "/servers/new?kind=cucm", "/certificates/new", "/certificates/new?what=1:CallManager", "/authorities/new",
                 "/authorities/new?how=create", "/authorities/new?how=import", "/dns/new", "/dns/new?provider=rfc2136",
                 *records, "/servers/99", "/authorities/1/rootkey/delete", "/trust/new", f"/trust/{trusted.sha256}",
                 f"/trust/{trusted.sha256}/delete", f"/runs/{run}", "/settings/renewal", "/settings/acme", "/settings/notify",
                 "/help/", "/help/servers", "/help/settings-pages"):
        yield path, client.get(f"/ui{path}")


def test_the_pages_have_no_inline_style_and_no_inline_script(web):
    """The Content-Security-Policy would block them. The files that the pages name are there."""
    client, state, *_ = web
    files = set()
    for path, response in every_page(client, state):
        assert response.status_code == (404 if path == "/servers/99" else 200), path
        page = read(response).root
        assert not page.all(style=True) and not page.all("style"), path
        assert all("src" in script.attrs and not script.text for script in page.all("script")), path
        assert not [a for tag in page.all() for a in tag.attrs if a.startswith("on")], path
        files |= {script.attrs["src"] for script in page.all("script")}
        files |= {link.attrs["href"] for link in page.all("link", rel="stylesheet")}
    assert len(files) == 3  # the style sheet, the script of the pages, the one of the inactivity box
    assert all(client.get(url.removeprefix(SITE)).status_code == 200 for url in files)


def test_the_pages_work_without_cucms_images(web):
    """They are Voice Apps': Apache serves them (deploy/apache), CLM has none."""
    client, *_ = web
    assert client.get("/ui/static/cucm/Save24.gif").status_code == 404


def test_the_inactivity_box_is_on_every_page(web):
    client, _, fake, admin = web
    text = login(client).text
    assert "timeoutWarningDialog" in text
    (session,) = fake.logins.values()
    session.idle_left = 100
    uses = session.uses
    assert client.get("/ui/session").json() == {"idle_left": 100, "max_left": 28800} and session.uses == uses  # only asks
    kept = client.post("/ui/session/keepalive", headers={**ORIGIN, "X-CSRF-Token": csrf_of(admin)})
    assert kept.json()["idle_left"] == 1800 and session.uses == uses + 1


def test_times_are_shown_in_the_time_zone_of_voice_apps(web):
    client, state, fake, _ = web
    login(client)
    Inventory(state.store).save_server(Server("cucm-pub", "cucm", "cucm-pub.example.net", "admin"), "bjones", {})
    with state.store._write(bump=False) as db:
        db.execute("UPDATE server SET set_at = '2026-11-19T16:30:05+00:00'")
    for zone, shown in (("Europe/Paris", "2026-11-19 17:30 CET by bjones"), ("Asia/Tokyo", "2026-11-20 01:30 JST by bjones")):
        fake.timezone = zone  # changed there: no restart
        assert show(client, "/servers/1").values["Modified"] == shown


def test_far_dates_never_break_a_page(web):
    _, _, _, admin = web
    admin._timezone = "Europe/Paris"  # past year 9999 there, east of UTC
    never = "9999-12-31T23:59:59+00:00"  # a certificate "valid until" with no end (RFC 5280)
    assert admin.when(never) == never  # shown as stored, no 500


def test_the_pages_carry_voice_clms_names_only(web):
    """Outside "Navigation", no page names another application, its paths or its marker."""
    client, state, *_ = web
    for path, response in every_page(client, state):
        text = re.sub(r'<select id="appNav".*?</select>', "", response.text, flags=re.S)
        for other in ("Phone Directories", "voice-pdm", "/pdm", "Pdm-Https", "Unified Messaging Bridge", "voice-umb",
                      "/umb", "Umb-Https", "Stalwart", "voicemail", "Phone Remote Control", "voice-prc", "/prc",
                      "Prc-Https", "SIP Trunk Manager", "voice-stm", "/stm", "Stm-Https"):
            assert other not in text, (path, other)
        # Whole words: three letters may be in a token or a certificate by chance.
        assert not re.search(r"\b(PDM|UMB|PRC|STM)\b", text), path
