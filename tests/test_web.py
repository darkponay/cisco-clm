"""The config page (administrators only): the host's common login, CSRF, the header, the menus. What every application does
alike (who may see a page, Logout, the inactivity box) is tested with the library, in cisco-apps; here, that Cisco CLM uses
it."""

import dataclasses
import datetime as dt
import html
import re

import pytest
from ciscoapps_client import COOKIE
from ciscoapps_client.testing import APPS, PUBLISHER, FakeCiscoApps
from starlette.testclient import TestClient

from ciscoclm import config
from ciscoclm.server import State, create_app
from ciscoclm.store import Store
from ciscoclm.web.views import MAX_UPLOAD, AdminViews
from tests.test_cli import EXAMPLE

SITE = "https://testserver"
BASE = f"{SITE}/ui"
ORIGIN = {"Origin": SITE}
LOGIN = f"{SITE}/?app=cisco-clm"  # the host's login page, Cisco CLM chosen


def make_state(tmp_path, socket=True, fake=None, **more):
    """Cisco CLM's state, from the example file: its database in `tmp_path`, listening on the socket (Apache's way in) or on
    TCP; its config page at BASE."""
    cfg = config.load(EXAMPLE)
    cfg = dataclasses.replace(cfg, web=dataclasses.replace(
        cfg.web, listen_socket="/run/cisco-clm/http.sock" if socket else "", admin_base_url=BASE))
    fake = fake or FakeCiscoApps("cisco-clm")
    return State(cfg, store=more.pop("store", None) or Store(tmp_path / "db"), apps=fake.client(), **more)


def browser(app, fake):
    """A browser behind Apache's HTTPS site; login() gives it a session of `fake`."""
    client = TestClient(app, base_url=SITE, headers={"X-Cisco-Clm-Https": "1"}, follow_redirects=False)
    client.fake = fake
    return client


@pytest.fixture
def web(tmp_path):
    """(the browser, the state, the stand-in for cisco-apps, the views)"""
    fake = FakeCiscoApps("cisco-clm")
    state = make_state(tmp_path, fake=fake)
    admin = AdminViews(state)
    yield browser(create_app(state, run_jobs=False, admin=admin), fake), state, fake, admin
    state.store.close()


def login(client, user="bjones", name="Bob Jones", **more):
    """Somebody logs in on the host's login page, and lands on Cisco CLM's home page."""
    if COOKIE in client.cookies:
        client.cookies.delete(COOKIE)
    client.cookies.set(COOKIE, client.fake.log_in(user, name, **more), domain="testserver.local", path="/")
    return client.get("/ui/about")


def session_of(admin):
    (session,) = admin.apps._sessions.values()
    return session


def csrf_of(admin):
    return session_of(admin).csrf


IDLE_SCRIPT_TAG = re.compile(r'<script src="https://testserver/ui/static/idle\.js\?v=[0-9a-f]{12}" defer></script>')


def no_inline_script(text):
    """The CSP allows one script, the inactivity box's, by its address: a page holds no other script, and nothing inline."""
    return "<script" not in IDLE_SCRIPT_TAG.sub("", text, count=1)


def new_form(admin):
    """A single-use form token, as a rendered page would carry."""
    return session_of(admin).new_form()


def post(client, admin, path, token=None, **data):
    fields = {"csrf": csrf_of(admin), "form": token or new_form(admin), **data}
    return client.post(path, data=fields, headers=ORIGIN)


def page(client, path):
    """A page's status and text, unescaped, with its white space as one space (as it reads)."""
    response = client.get(path)
    return response.status_code, re.sub(r"\s+", " ", html.unescape(response.text))


def menu_of(text):
    return text[text.index('<nav class="menubar"'): text.index("</nav>")]


# ----- who gets in -----------------------------------------------------------------------------


def test_plain_http_is_refused(web):
    client, *_ = web
    login(client)
    for path in ("/ui/", "/ui/about", "/ui/go?to=servers", "/ui/session"):
        assert client.get(path, headers={"X-Cisco-Clm-Https": ""}).status_code == 403, path


def test_https_header_is_trusted_only_from_the_socket_or_a_proxy(tmp_path):
    state = make_state(tmp_path, socket=False)
    app = create_app(state, run_jobs=False, admin=AdminViews(state))
    headers = {"X-Cisco-Clm-Https": "1"}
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
    assert home.status_code == 200 and "<b>Bob Jones</b>" in home.text
    assert "frame-ancestors 'none'" in home.headers["content-security-policy"]
    assert home.headers["cache-control"] == "no-store"
    # No page asks for a password of CUCM, and nothing of the login is Cisco CLM's.
    assert 'type="password"' not in home.text and client.post("/ui/login", headers=ORIGIN).status_code == 405
    # Logged out in another application of the host: here too, at the next click.
    fake.logins.clear()
    assert client.get("/ui/servers").headers["location"] == f"{LOGIN}&expired=1"


def test_an_administrator_no_more_loses_access_at_the_next_click(web):
    client, _, fake, _ = web
    login(client)
    fake.not_admin.add("bjones")
    assert client.get("/ui/servers").headers["location"] == f"{LOGIN}&ended=1"


def test_while_cisco_apps_does_not_answer_the_pages_say_so(web):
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
    for path in ("/ui/settings/renewal/save", "/ui/servers/new", "/ui/runs/start"):
        for data, headers in (({}, ORIGIN), ({"csrf": "nope"}, ORIGIN), ({"csrf": "é"}, ORIGIN),
                              ({"csrf": csrf}, {"Origin": "https://evil.example"}), ({"csrf": csrf}, {}),
                              ({"csrf": csrf}, {**ORIGIN, "Sec-Fetch-Site": "cross-site"})):
            assert client.post(path, data=data, headers=headers).status_code == 403, (path, data, headers)
    assert state.store.settings() == {} and not state.engine.busy


def test_too_large_forms_are_refused(web):
    client, *_ = web
    login(client)
    for path in ("/ui/settings/renewal/save", "/ui/servers/new"):
        response = client.post(path, content=b"x", headers={
            **ORIGIN, "Content-Length": str(MAX_UPLOAD + 1), "Content-Type": "multipart/form-data; boundary=x"})
        assert response.status_code == 413


def test_logout_ends_the_session_everywhere(web):
    client, _, fake, admin = web
    login(client)
    assert client.post("/ui/logout", data={"csrf": "nope"}, headers=ORIGIN).status_code == 403 and fake.logins
    response = client.post("/ui/logout", data={"csrf": csrf_of(admin)}, headers=ORIGIN)
    assert response.status_code == 303 and response.headers["location"] == LOGIN and not fake.logins
    assert client.get("/ui/servers").headers["location"].startswith(LOGIN)


def test_css_is_served(web):
    client, *_ = web
    response = client.get("/ui/static/cisco-clm.css")
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/css")
    # Pages name the stylesheet with its version: a new one is not hidden by the browser's copy.
    text = login(client).text
    href = text.split('rel="stylesheet" href="', 1)[1].split('"', 1)[0]
    assert href.startswith(f"{BASE}/static/cisco-clm.css?v=") and len(href.rsplit("=", 1)[1]) == 12
    assert client.get(href.removeprefix(SITE)).content == response.content
    # CUCM's favicon, at Cisco CLM's address like its other images.
    assert f'<link rel="icon" href="{BASE}/static/cucm/favicon.ico">' in text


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


# ----- CUCM look: theme images, navigation, header, menus, toolbar ------------------------------


def test_without_theme_the_images_are_simply_missing(web):
    client, *_ = web
    assert client.get("/ui/static/cucm/Save24.gif").status_code == 404


def test_the_navigation_menu_is_the_one_of_every_application(web):
    """The applications of the host, Cisco Apps Administration, then CUCM's; "Go" asks cisco-apps."""
    client, *_ = web
    home = login(client)
    _, text = page(client, "/ui/servers")
    assert '<div class="hdr-title" role="heading" aria-level="1">Cisco Certificate Lifecycle Manager</div>' in text
    assert '<div class="hdr-subtitle">For Cisco Unified Communications Solutions</div>' in text
    assert f'<form method="get" action="{SITE}/cisco-apps/go" class="hdr-jump">' in text
    jump = text[text.index('<select id="appNav" name="to">'):]
    jump = jump[:jump.index("</select>")]
    assert re.findall(r'<option value="([\w-]+)"[^>]*>([^<]+)</option>', jump) == [(a["key"], a["name"]) for a in APPS]
    assert re.findall(r'<option value="([\w-]+)" selected>', jump) == ["cisco-clm"]
    # Browsers check the menu's form redirect against form-action: CUCM's origin, and only it, is allowed.
    assert f"form-action 'self' https://{PUBLISHER}:8443;" in home.headers["content-security-policy"]
    user = text[text.index('<div class="hdr-user">'):text.index("</header>")]
    assert re.findall(r"<b>([^<]+)</b>|>(About|Logout)<", user) == [("Bob Jones", ""), ("", "About"), ("", "Logout")]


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
    """CUCM's order: System first, Help last; each item a noun that opens its page."""
    client, *_ = web
    login(client)
    _, text = page(client, "/ui/servers")
    menu = menu_of(text)
    assert re.findall(r'<span class="navbutton"[^>]*>(\w+)<', menu) == ["System", "Servers", "Certificates", "Runs", "Help"]
    assert re.findall(r'<a href="([^"]+)"[^>]*>([^<]+)</a>', menu) == [
        (f"{BASE}/settings/renewal", "Renewal Schedule"),
        (f"{BASE}/settings/acme", "Let's Encrypt Settings"),
        (f"{BASE}/settings/notify", "Email Notifications"),
        (f"{BASE}/servers", "Server"),
        (f"{BASE}/certificates", "Certificate"),
        (f"{BASE}/authorities", "Certificate Authority"),
        (f"{BASE}/dns", "DNS Account"),
        (f"{BASE}/trust", "Trusted Authorities"),
        (f"{BASE}/runs", "Run History"),
        (f"{BASE}/help/", "Contents"),
        (f"{BASE}/help/servers", "This Page"),
        (f"{BASE}/about", "About"),
    ]
    assert menu.count('target="HelpSystem"') == 2


def test_pages_have_no_inline_style(web):
    """The Content-Security-Policy (style-src 'self') would block inline styles, and allows one
    script only, the inactivity box's, by its address."""
    client, *_ = web
    login(client)
    for path in ("/ui/servers", "/ui/about", "/ui/settings/acme"):
        response = client.get(path)
        assert " style=" not in response.text and no_inline_script(response.text) and IDLE_SCRIPT_TAG.search(response.text)
        assert f"script-src {BASE}/static/idle.js;" in response.headers["content-security-policy"]
    assert client.get("/ui/static/idle.js").headers["content-type"].startswith("text/javascript")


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


def test_times_are_shown_with_the_time_zone_of_cisco_apps(web):
    _, state, _, admin = web
    state.shared = dataclasses.replace(state.shared, timezone="Europe/Paris")
    assert admin._when("2026-11-19T16:30:05+00:00") == "2026-11-19 17:30 CET"
    assert admin._when("2026-11-19T16:30:05") == "2026-11-19 17:30 CET"  # stored without zone = UTC
    assert admin._when(None) == "" and admin._when("garbage") == "garbage"
    state.shared = dataclasses.replace(state.shared, timezone="Asia/Tokyo")  # changed there: no restart
    assert admin._when("2026-11-19T16:30:05+00:00") == "2026-11-20 01:30 JST"
    state.shared = dataclasses.replace(state.shared, timezone="")  # the server's own
    assert admin._tz is None and admin._when("2026-11-19T16:30:05+00:00").startswith(
        f"{dt.datetime(2026, 11, 19, 16, 30, tzinfo=dt.UTC).astimezone():%Y-%m-%d %H:%M}")


def test_the_grey_toolbar_is_shown_only_with_items(web):
    """As CUCM's: no empty toolbar under the title bar."""
    client, *_ = web
    login(client)
    assert 'class="toolbar"' not in client.get("/ui/about").text
    for path in ("/ui/settings/renewal", "/ui/settings/notify", "/ui/servers"):
        text = client.get(path).text
        assert text.count('class="toolbar"') == 1 and 'class="tb-item"' in text, path


def test_menu_titles_only_open_their_menu(web):
    """As in CUCM: clicking “System” or “Help” goes nowhere; the items do."""
    client, *_ = web
    text = login(client).text
    titles = re.findall(r'<(\w+) class="navbutton"([^>]*)>', text)
    assert [t[0] for t in titles] == ["span"] * 5
    assert all("href" not in attrs and 'tabindex="0"' in attrs for _, attrs in titles)  # keyboard and taps still open it


def test_a_click_cannot_leave_a_menu_open(web):
    """Menus open while the mouse is over them, or for the keyboard (Tab): never just because a
    title was clicked or its text selected, which would leave two menus open."""
    client, *_ = web
    css = client.get("/ui/static/cisco-clm.css").text
    assert ":focus-within" not in re.sub(r"/\*.*?\*/", "", css, flags=re.S)  # in rules, not comments
    assert ".udm > li:hover > ul, .udm > li:has(:focus-visible) > ul { display: block; }" in css
    rule = css[css.index(".udm > li > .navbutton {") :]
    assert "user-select: none" in rule[: rule.index("}")]


def test_the_pages_carry_cisco_clms_names_only(web):
    """The names of Cisco CLM: outside "Navigation", no page names another application, its paths or its marker."""
    client, *_ = web
    login(client)
    for path in ("/ui/about", "/ui/servers", "/ui/certificates", "/ui/settings/acme"):
        text = re.sub(r'<select id="appNav".*?</select>', "", client.get(path).text, flags=re.S)
        for old in ("Cisco PDM", "Phone Directories", "cisco-pdm", "/pdm", "Pdm-Https", "Cisco UMB", "cisco-umb",
                    "/umb", "Umb-Https", "Unity Connection", "Stalwart", "voicemail", "Cisco PRC",
                    "cisco-prc", "/prc", "Phone Remote Control", "Cisco STM", "/stm"):
            assert old not in text, (path, old)
