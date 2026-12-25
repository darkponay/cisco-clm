"""CUCM's menu bar, header, About page (the page after login) and online help (web/onlinehelp.py):
Help > Contents, This Page (each page's own topic) and About."""

from __future__ import annotations

import dataclasses
import html
import re
from pathlib import Path

import jinja2
import pytest

from ciscoclm.web import onlinehelp
from ciscoclm.web.onlinehelp import SECTIONS, TOPICS, long_date
from tests.test_web import BASE, LOGIN, login, web  # noqa: F401 - pytest fixture

TEMPLATES = Path(onlinehelp.__file__).parent / "templates"
HELP = TEMPLATES / "help"
THIS_PAGE = re.compile(r'<a href="' + re.escape(BASE) + r'/help/([^"]*)" target="HelpSystem" class="help-this-page">')


def text(response):
    return re.sub(r"\s+", " ", html.unescape(response.text))


def menu_of(page):
    return page[page.index('<nav class="menubar"'): page.index("</nav>")]


def menus(page):
    """[(menu title, [(href, item text)])] of the menu bar, in order."""
    found = []
    menu = r'class="navbutton"[^>]*>([^<]+)<span class="udm-arrow"></span></span>\s*<ul>(.*?)</ul>'
    for title, items in re.findall(menu, menu_of(page), flags=re.S):
        found.append((title, re.findall(r'<a href="([^"]*)"[^>]*>([^<]*)</a>', items)))
    return found


# ----- the menu bar and the header ------------------------------------------------------------


def test_the_menus_are_cucms_system_first_help_last_with_nouns(web):  # noqa: F811
    client, *_ = web
    login(client)
    english = client.get("/ui/servers").text
    assert menus(english) == [
        ("System", [(f"{BASE}/settings/renewal", "Renewal Schedule"),
                    (f"{BASE}/settings/acme", "Let's Encrypt Settings"),
                    (f"{BASE}/settings/notify", "Email Notifications")]),
        ("Servers", [(f"{BASE}/servers", "Server")]),
        ("Certificates", [(f"{BASE}/certificates", "Certificate"), (f"{BASE}/authorities", "Certificate Authority"),
                          (f"{BASE}/dns", "DNS Account"), (f"{BASE}/trust", "Trusted Authorities")]),
        ("Runs", [(f"{BASE}/runs", "Run History")]),
        ("Help", [(f"{BASE}/help/", "Contents"), (f"{BASE}/help/servers", "This Page"),
                  (f"{BASE}/about", "About")]),
    ]
    menu = menu_of(english)
    assert menu.count('target="HelpSystem"') == 2  # Contents and This Page open the help's own window
    assert "/new" not in menu


def test_the_header_shows_the_user_then_about_then_logout(web):  # noqa: F811
    client, *_ = web
    login(client)
    page = client.get("/ui/servers").text
    user = page[page.index('<div class="hdr-user">'):page.index("</header>")]
    assert user.index("Bob Jones") < user.index(f'<a class="hdr-link" href="{BASE}/about">About</a>') \
        < user.index("Logout")
    # As CUCM's header: the logo and the title are not links, the user row is the user alone, and
    # "Skip to Content" shows in the Navigation row.
    assert '<div class="hdr-home">' in page and 'class="hdr-home" href' not in page
    assert user.split("<b>", 1)[1].startswith("Bob Jones</b>\n")  # nothing after the name
    assert '<a class="hdr-link hdr-skip" href="#navskip">Skip to Content</a>' in page
    css = client.get("/ui/static/cisco-clm.css").text
    assert ".hdr-skip:not(:focus)" not in css and "a.hdr-home" not in css


# ----- About: the page after login --------------------------------------------------------------


def home(page: str) -> dict[str, object]:
    """The parts of the About page CUCM's home page has, in its order."""
    content = page[page.index('<main id="navskip"'):page.index("</main>")]
    band = content[content.index('<div class="homeband">'):content.index('<div class="home-login">')]
    return {
        "titlebar": re.search(r'<div class="titlebar">(.*?)</div>', page, re.S).group(1),
        "facts": [f.strip() for f in re.findall(r'<div class="home-(?:product|fact)">(.*?)</div>', band, re.S)],
        "band": band,
        "login": re.search(r'<div class="home-login">(.*?)</div>', content, re.S).group(1).strip(),
        "notice": re.findall(r"<p>(.*?)</p>", content[content.index('<div class="home-notice">'):], re.S),
        # The band's cells in the grid's order (facts, nothing, picture; then the two stripes), then
        # what follows it.
        "order": [content.index(part) for part in ('class="homeband"', 'class="home-facts"', 'class="home-gap"',
                                                   'class="band-picture"', 'class="band-stripe-a"',
                                                   'class="band-stripe-b"', 'class="home-login"',
                                                   'class="home-notice"')],
    }


def test_login_lands_on_about_as_cucms_home_page(web, monkeypatch):  # noqa: F811
    client, *_ = web
    monkeypatch.setattr(onlinehelp, "version", lambda: "9.8.7")
    monkeypatch.setattr(onlinehelp, "system", lambda: "Debian GNU/Linux 13 (trixie)")
    monkeypatch.setattr(onlinehelp.socket, "gethostname", lambda: "svc1")
    monkeypatch.setattr(onlinehelp.platform, "python_version", lambda: "3.13.5")
    about = login(client)
    assert client.get("/ui/").headers["location"] == f"{BASE}/about"  # Cisco CLM's own address
    page = text(about)
    assert about.status_code == 200 and "<title>Cisco Certificate Lifecycle Manager</title>" in page
    parts = home(page)
    assert parts["titlebar"].strip() == ""  # CUCM's title bar, empty
    assert parts["order"] == sorted(parts["order"])  # the band, its picture, its stripes, the login, the notice
    assert parts["facts"][:3] == [
        "Cisco Certificate Lifecycle Manager", "System version: 9.8.7",
        "Installation: Debian GNU/Linux 13 (trixie), Python 3.13.5, server svc1"]
    assert parts["facts"][3:] == ["Certificates: none managed yet"]
    assert "Unity Connection" not in parts["band"] and "Stalwart" not in parts["band"]
    # CUCM shows the login before this one: there is none yet.
    assert parts["login"] == "User bjones has no earlier login to this server on record."
    assert parts["notice"][:2] == ["Cisco CLM 9.8.7<br>Not a Cisco product.",
                                   "Cisco CLM keeps the certificates of Cisco Unified Communications servers valid: "
                                   "each server makes its own key and certificate request, Let's Encrypt or an internal "
                                   "certificate authority signs it, and Cisco CLM installs the certificate, tells the "
                                   "other servers to trust its authority, and puts it in service. No private key of a "
                                   "server ever leaves it."]
    assert parts["notice"][3] == (f'For information about Cisco CLM please see its <a href="{BASE}/help/" '
                                  'target="HelpSystem">Online Help</a>.')
    login(client, previous_login=("2026-11-20T08:00:00+00:00", "192.0.2.7"))
    # As CUCM writes it: "User axluser last logged in to this cluster on Tuesday, November 24, 2026 2:10 AM CET, ..."
    again = home(text(client.get("/ui/about")))
    assert re.fullmatch(r"User bjones last logged in to this server on Friday, November 20, 2026 \d{1,2}:00 [AP]M "
                        r"\S+, from 192\.0\.2\.7 using HTTPS", again["login"])


def test_a_date_as_cucms_home_page_writes_it():
    from datetime import datetime

    assert long_date(datetime(2026, 11, 24, 2, 10), "CET") == "Tuesday, November 24, 2026 2:10 AM CET"
    assert long_date(datetime(2026, 11, 24, 14, 5), "CET").endswith("2:05 PM CET")
    assert long_date(datetime(2026, 11, 24, 0, 5), "CET").endswith("12:05 AM CET")


def test_far_dates_never_break_a_page(web):  # noqa: F811
    _, state, _, admin = web
    state.shared = dataclasses.replace(state.shared, timezone="Europe/Paris")  # past year 9999 there, east of UTC
    never = "9999-12-31T23:59:59+00:00"  # a certificate "valid until" with no end (RFC 5280)
    assert admin._when(never) == never and admin._long_when(never) == never  # shown as stored, no 500
    assert admin._when("2026-11-24T01:10:00+00:00") == "2026-11-24 02:10 CET"


def test_about_needs_a_session(web):  # noqa: F811
    client, *_ = web
    assert client.get("/ui/about").headers["location"] == LOGIN


# ----- the online help ---------------------------------------------------------------------------


def test_contents_lists_every_topic_by_menu_in_its_own_window(web):  # noqa: F811
    client, *_ = web
    assert client.get("/ui/help/").headers["location"] == LOGIN  # a session, as every page
    login(client)
    assert client.get("/ui/help").headers["location"] == f"{BASE}/help/"
    response = client.get("/ui/help/")
    page = text(response)
    assert response.status_code == 200
    assert "<title>Contents - Cisco CLM Administration Online Help</title>" in page
    assert "<h1>Cisco CLM Administration Online Help</h1>" in page
    assert '<nav class="menubar"' not in page and "<script" not in response.text  # a window of its own
    toc = page[page.index('<nav class="help-toc"'):page.index("</nav>")]
    # CUCM's order: About this Guide, the overview, then one part per menu.
    sections = [s.title for s in SECTIONS]
    assert sections == ["About this Guide", "Cisco CLM Administration Overview", "System Menu", "Servers Menu",
                        "Certificates Menu", "Runs Menu"]
    assert (toc.index("About this Guide") < toc.index("Cisco CLM Administration Overview") < toc.index("System Menu")
            < toc.index("Servers Menu") < toc.index("Certificates Menu") < toc.index("Runs Menu"))
    for topic in TOPICS.values():
        assert f'<a href="{BASE}/help/{topic.id}">{topic.title}</a>' in page, topic.id
    assert [t.id for t in SECTIONS[2].topics] == [
        "settings-pages", "renewal-schedule", "lets-encrypt-settings", "email-notifications"]
    assert [t.id for t in SECTIONS[4].topics] == [
        "certificates", "certificate-authorities", "dns-accounts", "trusted-authorities"]


@pytest.mark.parametrize("topic", sorted(TOPICS))
def test_each_topic_has_its_page_with_the_contents_on_its_left(web, topic):  # noqa: F811
    client, *_ = web
    login(client)
    response = client.get(f"/ui/help/{topic}")
    page = text(response)
    assert response.status_code == 200
    assert f"<title>{TOPICS[topic].title} - Cisco CLM Administration Online Help</title>" in page
    assert f'<a href="{BASE}/help/{topic}" aria-current="page">' in page
    main = page[page.index('<main class="help-topic"'):]
    assert f"<h2>{TOPICS[topic].title}</h2>" in main
    for linked in re.findall(re.escape(BASE) + r"/help/([^\"#]*)", main):
        assert linked in TOPICS, (topic, linked)  # a topic links only to topics that exist
    for linked in re.findall(r'href="https://testserver/cisco-apps/help/([^"#]*)"', main):
        assert linked in ("login", "administrators", "cucm-settings"), (topic, linked)  # topics of cisco-apps' help


def test_every_topic_is_a_template_of_help():
    """help/<topic>.html, one per topic (English only: no folder per language), and nothing else."""
    assert sorted(p.name for p in HELP.iterdir()) == sorted(f"{t}.html" for t in TOPICS)
    env = jinja2.Environment(loader=jinja2.PackageLoader("ciscoclm.web", "templates"))
    for topic in TOPICS:
        assert Path(env.get_template(f"{onlinehelp.HELP_DIR}/{topic}.html").filename) == HELP / f"{topic}.html"


def test_a_topic_named_as_a_page_is_the_topic_never_the_page(web):  # noqa: F811
    topic, page = "about", "about.html"
    client, *_ = web
    login(client)
    response = client.get(f"/ui/help/{topic}")
    assert response.status_code == 200
    main = response.text[response.text.index('<main class="help-topic"'):]
    assert (HELP / f"{topic}.html").read_text(encoding="utf-8").splitlines()[0] in main  # its <h2>
    assert (TEMPLATES / page).exists() and "<form" not in main


@pytest.mark.parametrize("path", [
    "/ui/help/nope", "/ui/help/en", "/ui/help/..%2Fabout.html", "/ui/help/about.html", "/ui/help/%2E%2E",
    "/ui/help/en%2Fabout", "/ui/help/en/about", "/ui/help/en/login", "/ui/help/ABOUT",
    # templates outside help/ (pages, the help window itself, an include) are never topics
    "/ui/help/help", "/ui/help/base", "/ui/help/settings", "/ui/help/notfound", "/ui/help/_status",
    "/ui/help/..%2Fbase", "/ui/help/help%2Fabout", "/ui/help/%2E%2E%2Flogin",
])
def test_an_unknown_topic_is_404_never_a_file(web, path):  # noqa: F811
    client, *_ = web
    login(client)
    response = client.get(path)
    assert response.status_code == 404
    if "/" not in path.removeprefix("/ui/help/").replace("%2F", "/"):  # else no route at all: a plain 404
        assert "Topic Not Found" in text(response) and "<h2>About Page</h2>" not in response.text


# ----- “Help > This Page” on every page --------------------------------------------------------

# GET routes that are not pages with the menu bar.
NOT_PAGES = {"/ui", "/ui/", "/ui/go", "/ui/login", "/ui/session", "/ui/static/cisco-clm.css", "/ui/static/idle.js",
             "/ui/help", "/ui/help/", "/ui/help/{topic}"}


def test_every_page_opens_its_own_help_topic(web):  # noqa: F811
    client, _, _, admin = web
    params = {"id": "1", "issued": "1", "which": "root", "sha256": "AA"}  # none exists: each list's 404 page has its topic
    login(client)
    seen = {}
    for route in admin.routes():
        if "GET" not in (route.methods or ()) or route.path in NOT_PAGES:
            continue
        path = re.sub(r"\{(\w+)(?::int)?\}", lambda m: params[m.group(1)], route.path)
        response = client.get(path)
        assert response.status_code in (200, 404), (path, response.status_code)
        found = THIS_PAGE.search(response.text)
        assert found, path
        topic = found.group(1)
        assert topic in TOPICS, (path, topic)  # the page's own topic, not just the contents
        assert client.get(f"/ui/help/{topic}").status_code == 200, (path, topic)
        seen[route.path] = topic
    assert seen["/ui/about"] == "about" and seen["/ui/settings/acme"] == "lets-encrypt-settings"
    assert seen["/ui/settings/renewal"] == "renewal-schedule" and seen["/ui/settings/notify"] == "email-notifications"
    assert seen["/ui/servers"] == seen["/ui/servers/new"] == seen["/ui/servers/{id:int}"] == "servers"
    assert seen["/ui/trust"] == "trusted-authorities" and seen["/ui/runs/{id:int}"] == "runs"
