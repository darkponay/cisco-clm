"""The pages of the servers, certificates, authorities, DNS accounts, trust stores and runs, on the servers in
memory of fakenet.py."""

from __future__ import annotations

import asyncio
import dataclasses
import html
import re
import threading
import time

import pytest
from starlette.testclient import TestClient

from ciscoclm import ca, config, history
from ciscoclm.certinfo import from_pem
from ciscoclm.engine import Engine
from ciscoclm.inventory import Authority
from ciscoclm.server import State, create_app
from ciscoclm.web import servers
from ciscoclm.web.runs import described
from tests.fakenet import FakeClients, Site, authority, public_certificate
from tests.test_cli import EXAMPLE, EXAMPLE_SETTINGS
from tests.test_web import BASE, FakeUds, csrf_of, login, make_admin, new_form, no_inline_script, post, set_admins

PEM = "-----BEGIN CERTIFICATE-----"


class Provider:
    """A DNS provider's account that holds example.net."""

    def __init__(self, account):
        self.account = account

    async def zone(self, name):
        from ciscoclm.dns.providers import ProviderError

        if not name.endswith("example.net"):
            raise ProviderError("no zone of this account holds it")
        return "example.net"

    async def aclose(self):
        pass


class Clients(FakeClients):
    def provider(self, account):
        return Provider(account)


@pytest.fixture
def pages(tmp_path):
    """(browser of a logged-in admin, the Site, the views)"""
    site = Site(tmp_path / "clm.db")
    site.store._db.execute("PRAGMA synchronous = OFF")
    cfg = config.load(EXAMPLE, EXAMPLE_SETTINGS)
    cfg = dataclasses.replace(cfg, web=dataclasses.replace(cfg.web, admin_base_url=BASE, listen_socket="/run/x.sock"))
    state = State(cfg, store=site.store, clients=Clients(site.net))
    site.settings = {"acme.terms_agreed": True}
    site.sent = []

    async def no_wait(_seconds):
        await asyncio.sleep(0)

    current = lambda: dataclasses.replace(cfg, acme=dataclasses.replace(cfg.acme, terms_agreed=True))  # noqa: E731
    state.current = current
    state.engine = Engine(site.store, current, clients=Clients(site.net), sleep=no_wait,
                          send=lambda cfg, password, message: site.sent.append(message))
    set_admins(state)
    admin = make_admin(state, FakeUds())
    with TestClient(create_app(state, run_jobs=False, admin=admin), base_url="https://testserver",
                    headers={"X-Cisco-Clm-Https": "1"}, follow_redirects=False) as client:
        site.state = state
        assert login(client).status_code == 303
        yield client, site, admin


def text(response) -> str:
    """A page as it reads."""
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", response.text)))


def fields(response) -> dict[str, list[str]]:
    """What the page's main form would send: {field: values}."""
    found: dict[str, list[str]] = {}
    page = response.text
    form = re.search(r'<form method="post"[^>]*id="pageform".*?</form>', page, re.S).group(0)
    for tag in re.findall(r"<input[^>]*>", form) + re.findall(r'<input[^>]*form="pageform"[^>]*>', page, re.S):
        values = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
        if values.get("type") == "checkbox" and not re.search(r"\schecked", tag):
            continue
        if "name" in values:
            found.setdefault(html.unescape(values["name"]), []).append(html.unescape(values.get("value", "")))
    for name, body in re.findall(r'<select id="[^"]*" name="([^"]*)" form="pageform"[^>]*>(.*?)</select>', page, re.S):
        chosen = re.search(r'value="([^"]*)" selected', body) or re.search(r'value="([^"]*)"', body)
        found[html.unescape(name)] = [html.unescape(chosen.group(1))]
    for name, body in re.findall(r'<textarea id="[^"]*" name="([^"]*)"[^>]*form="pageform"[^>]*>(.*?)</textarea>', page, re.S):
        found[html.unescape(name)] = [html.unescape(body)]
    return found


def save(client, path, **changes):
    """Open a page, change fields, “Save”; returns the answer."""
    page = client.get(f"/ui{path}")
    assert page.status_code == 200, page.text[-2000:]
    values = fields(page)
    for name, value in changes.items():
        values[name.replace("_", "-")] = value if isinstance(value, list) else [value]
    values.setdefault("action", ["save"])
    target = re.search(r'<form method="post" action="([^"]*)" id="pageform"', page.text).group(1)
    return client.post(html.unescape(target), data=values, headers={"Origin": "https://testserver"})


def follow(client, response):
    assert response.status_code == 303, text(response)[:1500]
    return client.get(response.headers["location"])


def wait(client, site):
    """The end of the run in progress (it is in the application's own loop)."""
    client.portal.call(site.state.engine.wait)


def lab(site):
    """A publisher, a subscriber, an Expressway and a Meeting Server, a certificate each."""
    ids = {}
    ids["pub"] = site.server("cucm-pub", "cucm")
    ids["sub"] = site.server("cucm-sub", "cucm")
    ids["exp"] = site.server("exp-c", "expressway-c")
    ids["cms"] = site.server("cms", "cms")
    ids["tomcat"] = site.certificate(ids["pub"], "tomcat", restart=True, restart_services=("Cisco Tomcat",))
    ids["server"] = site.certificate(ids["exp"], "server", restart=True)
    ids["meetings"] = site.certificate(ids["cms"], "cms", slot="cmsclm", cms_services=("webadmin",), key_length=2048)
    return ids


# ----- every page opens -----------------------------------------------------------------------


def test_every_page_opens_with_and_without_entries(pages):
    client, site, admin = pages
    lists = ["/servers", "/certificates", "/authorities", "/dns", "/trust", "/runs"]
    for path in lists:
        page = client.get(f"/ui{path}")
        assert page.status_code == 200 and no_inline_script(page.text), path
        assert "No " in text(page) or "None read" in text(page)
    ids = lab(site)
    root, issuing, key, root_key = authority("Example Issuing", "Example")
    site.inventory.add_authority(Authority("Internal", root, issuing, 825), key, root_key, "test")
    for path in [*lists, *(f"{p}/new" for p in lists[:5]), f"/servers/{ids['pub']}", f"/servers/{ids['exp']}",
                 f"/servers/{ids['cms']}", f"/certificates/{ids['tomcat']}", f"/certificates/{ids['server']}",
                 f"/certificates/{ids['meetings']}", "/authorities/1", "/authorities/new?how=create",
                 "/authorities/new?how=import", "/dns/new?provider=cloudflare", "/dns/new?provider=rfc2136",
                 *(f"/servers/new?kind={k}" for k in ("cucm", "imp", "unity", "expressway-c", "expressway-e", "cms")),
                 *(f"/certificates/new?what={ids['sub']}:{s}" for s in ("tomcat", "tomcat-ECDSA", "CallManager"))]:
        page = client.get(f"/ui{path}")
        assert page.status_code == 200, (path, text(page)[-500:])
        assert no_inline_script(page.text) and " style=" not in page.text and " on" + "click" not in page.text, path


def test_the_pages_need_a_session(pages):
    client, site, admin = pages
    ids = lab(site)
    client.cookies.clear()
    for path in ("/servers", "/servers/new", f"/servers/{ids['pub']}", "/certificates", "/authorities", "/dns", "/trust",
                 "/runs", "/runs/1", f"/certificates/{ids['tomcat']}/issued/1.pem"):
        assert client.get(f"/ui{path}").status_code in (303, 401), path
    for path in ("/runs/start", f"/servers/{ids['pub']}/save", f"/servers/{ids['pub']}/delete", "/dns/new"):
        answer = client.post(f"/ui{path}", data={}, headers={"Origin": "https://testserver"})
        assert answer.status_code in (303, 401, 403), path
    assert site.inventory.server(ids["pub"]) and not site.net.log


@pytest.mark.parametrize("path", ["/servers/99", "/certificates/99", "/authorities/99", "/dns/99", "/runs/99",
                                  "/trust/" + ":".join(["AA"] * 32), "/trust/nothing", "/authorities/99/root.pem",
                                  "/certificates/99/issued/1.pem"])
def test_an_unknown_entry_is_a_404_page(pages, path):
    client, *_ = pages
    page = client.get(f"/ui{path}")
    assert page.status_code == 404 and "Back To Find/List" in page.text


def test_a_form_without_its_token_changes_nothing(pages):
    client, site, admin = pages
    ids = lab(site)
    for path in (f"/servers/{ids['pub']}/delete", "/runs/start", "/dns/new"):
        answer = client.post(f"/ui{path}", data={"csrf": csrf_of(admin), "confirm": "1", "kind": "check"},
                             headers={"Origin": "https://testserver"})
        assert answer.status_code in (303, 409, 400, 403), path
        assert client.post(f"/ui{path}", data={"form": new_form(admin), "confirm": "1", "kind": "check"},
                           headers={"Origin": "https://testserver"}).status_code == 403
    assert site.inventory.server(ids["pub"]) and not site.state.engine.history.runs()


# ----- servers ---------------------------------------------------------------------------------


def test_a_server_is_added_and_its_password_never_shown(pages):
    client, site, _ = pages
    answer = save(client, "/servers/new?kind=cucm", name="cucm-pub", host="cucm-pub.example.net", username="admin",
                  password="Example-Secret-1")
    page = follow(client, answer)
    server, = site.inventory.servers()
    assert (server.name, server.host, server.username) == ("cucm-pub", "cucm-pub.example.net", "admin")
    assert site.inventory.server_secret(server.id, "password") == "Example-Secret-1"
    assert "Example-Secret-1" not in page.text and "set on" in text(page) and "by bjones" in text(page)


def test_a_refused_server_form_keeps_what_was_typed_except_the_password(pages):
    client, site, _ = pages
    answer = save(client, "/servers/new?kind=cucm", name="cucm-pub", host="not a host", username="admin",
                  password="Example-Secret-1")
    assert answer.status_code == 400 and 'value="not a host"' in answer.text
    assert "Example-Secret-1" not in answer.text and not site.inventory.servers()


def test_a_saved_password_does_not_follow_a_change_of_address(pages):
    """Or an admin's session could send it to another host."""
    client, site, _ = pages
    ids = lab(site)
    answer = save(client, f"/servers/{ids['pub']}", host="elsewhere.example.org")
    assert answer.status_code == 400
    assert site.inventory.server(ids["pub"]).host == "cucm-pub.example.net"
    assert follow(client, save(client, f"/servers/{ids['pub']}", description="Publisher")).status_code == 200
    assert site.inventory.server(ids["pub"]).description == "Publisher"
    assert site.inventory.server_secret(ids["pub"], "password") == "Example-1"


def test_a_save_over_another_admins_is_refused(pages):
    client, site, _ = pages
    ids = lab(site)
    values = fields(client.get(f"/ui/servers/{ids['pub']}"))
    site.inventory.save_server(dataclasses.replace(site.inventory.server(ids["pub"]), description="Newer"), "carol", {})
    answer = client.post(f"/ui/servers/{ids['pub']}/save", data={**values, "action": "save", "description": "Mine"},
                         headers={"Origin": "https://testserver"})
    assert answer.status_code == 409 and "changed meanwhile by carol" in text(answer)
    assert site.inventory.server(ids["pub"]).description == "Newer"


def test_the_connection_test_says_what_answers(pages):
    client, site, admin = pages
    ids = lab(site)
    for name in ("pub", "exp", "cms"):
        page = follow(client, post(client, admin, f"/ui/servers/{ids[name]}/test"))
        assert "connected" in text(page), name
    site.box("cucm-pub").refuses = True
    page = follow(client, post(client, admin, f"/ui/servers/{ids['pub']}/test"))
    assert "refuses the account" in text(page) and "Command line (SSH)" not in text(page)


def test_a_slow_connection_test_is_followed_and_never_started_twice(pages, monkeypatch):
    client, site, admin = pages
    ids, gate, asked = lab(site), threading.Event(), []

    class Slow:
        def __enter__(self):
            asked.append(1)
            assert gate.wait(20)
            return self

        def __exit__(self, *exc):
            pass

        def service_states(self):
            return {"Cisco Tomcat": "STARTED"}

    monkeypatch.setattr(servers, "TEST_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(FakeClients, "shell", lambda self, server: Slow())
    path = f"/ui/servers/{ids['pub']}/test"
    try:
        first = post(client, admin, path)
        assert first.headers["location"].endswith(path)
        page = follow(client, first)
        assert "In progress..." in text(page) and "connected, tomcat certificate" in text(page)
        assert 'http-equiv="refresh"' in page.text and "live=1" in page.text
        assert post(client, admin, path).headers["location"].endswith(path) and len(asked) == 1
    finally:
        gate.set()
    for _ in range(100):
        page = client.get(f"{path}?live=1", follow_redirects=False)
        if page.status_code == 303:
            break
        time.sleep(0.05)
    assert "cucm-pub, Command line (SSH): connected, 1 service listed." in text(follow(client, page))
    assert follow(client, client.get(path, follow_redirects=False)).status_code == 200  # over: the server's page


def test_a_server_is_deleted_after_a_confirmation_once_nothing_uses_it(pages):
    client, site, admin = pages
    ids = lab(site)
    path = f"/ui/servers/{ids['pub']}/delete"
    asked = post(client, admin, path)
    assert asked.status_code == 200 and "You are about to permanently delete" in text(asked)
    page = follow(client, post(client, admin, path, confirm="1"))
    assert site.inventory.server(ids["pub"]) and "certificate" in text(page)
    follow(client, post(client, admin, f"/ui/certificates/{ids['tomcat']}/delete", confirm="1"))
    follow(client, post(client, admin, path, confirm="1"))
    assert site.inventory.server(ids["pub"]) is None


# ----- certificates ----------------------------------------------------------------------------


def test_a_certificate_is_added_with_the_defaults_of_its_service(pages):
    client, site, _ = pages
    ids = lab(site)
    choose = client.get("/ui/certificates/new")
    assert f'value="{ids["pub"]}:tomcat"' not in choose.text  # managed already
    assert f'value="{ids["pub"]}:CallManager"' in choose.text
    page = follow(client, save(client, f"/certificates/new?what={ids['sub']}:tomcat-ECDSA"))
    cert = next(c for c in site.inventory.certificates() if c.server_id == ids["sub"])
    assert (cert.service, cert.common_name) == ("tomcat-ECDSA", "cucm-sub-EC.example.net")
    assert cert.trust_services == ("tomcat",) and cert.restart and cert.days_before is None
    assert "Test Renewal" in text(page)


def test_a_certificate_page_saves_every_kind_of_field(pages):
    client, site, _ = pages
    ids = lab(site)
    follow(client, save(client, f"/certificates/{ids['tomcat']}", names="cucm-pub.example.net\ncucm-sub.example.net",
                        distribution="multi-server", days_before="20", restart="0", restart_servers=[str(ids["sub"])],
                        trust_servers=[str(ids["sub"])]))
    cert = site.inventory.certificate(ids["tomcat"])
    assert cert.all_names == ("cucm-pub.example.net", "cucm-sub.example.net")
    assert cert.days_before == 20 and not cert.restart and cert.distribution == "multi-server"
    assert cert.restart_servers == cert.trust_servers == (ids["sub"],)
    follow(client, save(client, f"/certificates/{ids['server']}", key="ECDSA-384", organization="Example", country="US",
                        province="CA", locality="San Jose",
                        client_copy="0"))
    cert = site.inventory.certificate(ids["server"])
    assert (cert.key_type, cert.key_length, cert.organization, cert.client_copy) == ("ECDSA", 384, "Example", False)
    follow(client, save(client, f"/certificates/{ids['meetings']}", cms_services=["webadmin", "callbridge"]))
    assert set(site.inventory.certificate(ids["meetings"]).cms_services) == {"webadmin", "callbridge"}


def test_a_bad_certificate_form_says_where(pages):
    client, site, _ = pages
    ids = lab(site)
    answer = save(client, f"/certificates/{ids['tomcat']}", common_name="not a name", days_before="many")
    assert answer.status_code == 400 and answer.text.count('<ul class="problems">') == 2
    assert site.inventory.certificate(ids["tomcat"]).common_name == "cucm-pub.example.net"


def test_the_names_of_the_certificate_installed_can_be_taken(pages):
    client, site, admin = pages
    ids = lab(site)
    site.box("cucm-pub").installed["tomcat"] = public_certificate("cucm.example.net", ("cucm-pub.example.net",), days=80)
    follow(client, post(client, admin, "/ui/runs/start", kind="check"))
    wait(client, site)
    page = save(client, f"/certificates/{ids['tomcat']}", action="names")
    assert page.status_code == 200 and fields(page)["common-name"] == ["cucm.example.net"]
    assert fields(page)["names"] == ["cucm-pub.example.net"]
    assert site.inventory.certificate(ids["tomcat"]).common_name == "cucm-pub.example.net"  # not saved yet


# ----- runs ------------------------------------------------------------------------------------


def test_a_check_shows_the_state_of_every_certificate(pages):
    client, site, admin = pages
    lab(site)
    assert "Not read yet" in text(client.get("/ui/certificates")) or "never" in text(client.get("/ui/certificates")).lower()
    page = follow(client, post(client, admin, "/ui/runs/start", kind="check"))
    assert "Run Details" in text(page)
    wait(client, site)
    page = client.get("/ui/runs/1")
    assert "live=1" not in page.text and "Results" in text(page)
    listing = text(client.get("/ui/certificates"))
    assert "3 certificates to look at" in listing


def test_a_renewal_asks_first_then_runs_and_its_certificate_can_be_downloaded(pages):
    client, site, admin = pages
    ids = lab(site)
    asked = post(client, admin, "/ui/runs/start", kind="renewal", mode="force", certificate=str(ids["tomcat"]))
    assert asked.status_code == 200 and "Cisco Tomcat restart on cucm-pub" in text(asked)
    assert not site.state.engine.history.runs()
    follow(client, post(client, admin, "/ui/runs/start", kind="renewal", mode="force", certificate=str(ids["tomcat"]),
                        confirm="1"))
    wait(client, site)
    run = site.state.engine.history.run(1)
    assert run.outcome == history.SUCCESS, site.state.engine.history.events(1)
    assert run.started_by == "bjones" and described(run)["kind"].endswith("(renew now)")
    page = client.get(f"/ui/certificates/{ids['tomcat']}")
    link = re.search(r'href="[^"]*(/ui/certificates/\d+/issued/\d+\.pem)"', page.text).group(1)
    pem = client.get(link)
    assert "attachment" in pem.headers["content-disposition"]
    assert len(from_pem(pem.text)) == 2 and "PRIVATE KEY" not in pem.text


def test_a_test_renewal_and_a_check_start_at_once(pages):
    client, site, admin = pages
    ids = lab(site)
    assert post(client, admin, "/ui/runs/start", kind="renewal", mode="test",
                certificate=str(ids["tomcat"])).status_code == 303
    wait(client, site)
    assert not any("install" in line for line in site.net.log)


def test_the_page_of_a_run_in_progress_loads_itself_again(pages):
    client, site, admin = pages
    lab(site)
    id = site.state.engine.history.start(history.CHECK, history.NORMAL, "", "bjones")
    page = client.get(f"/ui/runs/{id}")
    again = r'<meta http-equiv="refresh" content="4;url=([^"]*live=1&amp;at=\d+#last)">'
    first = re.search(again, page.text)[1]
    time.sleep(0.01)
    # Another address each time: with a “#”, a browser never loads the one it is on again.
    assert re.search(again, client.get(html.unescape(first)).text)[1] != first
    (session,) = admin.sessions._sessions.values()
    before = session.seen = session.seen - 60
    client.get(f"/ui/runs/{id}?live=1")
    assert session.seen == before  # nobody asked: the session goes on aging
    client.get(f"/ui/runs/{id}")
    assert session.seen > before


@pytest.mark.parametrize("sent", [{"kind": "destroy"}, {"kind": "renewal", "mode": "x"}, {"kind": "check", "certificate": "x"}])
def test_an_unknown_run_is_refused(pages, sent):
    client, site, admin = pages
    assert post(client, admin, "/ui/runs/start", **sent).status_code == 400
    assert not site.state.engine.history.runs()


# ----- certificate authorities -----------------------------------------------------------------


def test_an_authority_is_created_and_its_root_key_leaves_encrypted(pages, monkeypatch):
    client, site, admin = pages
    made = authority("Example Issuing", "Example")
    monkeypatch.setattr(ca, "create", lambda *a, **k: made)
    page = follow(client, save(client, "/authorities/new?how=create", name="Internal", root_name="Example Root",
                               issuing_name="Example Issuing", organization="Example", country="US"))
    a, = site.inventory.authorities()
    assert a.days == ca.DEFAULT_DAYS and "Download the root key now" in text(page)
    assert "PRIVATE KEY" not in page.text
    assert post(client, admin, "/ui/authorities/1/rootkey", passphrase="short", again="short").status_code == 400
    assert post(client, admin, "/ui/authorities/1/rootkey", passphrase="a long passphrase", again="another").status_code == 400
    sent = post(client, admin, "/ui/authorities/1/rootkey", passphrase="a long passphrase", again="a long passphrase")
    assert sent.status_code == 200 and sent.text.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert site.inventory.has_root_key(1)
    assert "Check first" in text(post(client, admin, "/ui/authorities/1/rootkey/delete"))
    follow(client, post(client, admin, "/ui/authorities/1/rootkey/delete", confirm="1"))
    assert not site.inventory.has_root_key(1)
    for which, count in (("root", 1), ("issuing", 1), ("chain", 2)):
        assert client.get(f"/ui/authorities/1/{which}.pem").text.count(PEM) == count


def test_an_authority_made_elsewhere_is_checked(pages):
    client, site, _ = pages
    root, issuing, key, _root_key = authority("Example Issuing", "Example")
    other = authority("Other Issuing", "Example")
    answer = save(client, "/authorities/new?how=import", name="Internal", root_pem=root, issuing_pem=issuing,
                  issuing_key=other[2])
    assert answer.status_code == 400 and "PRIVATE KEY" not in answer.text and not site.inventory.authorities()
    follow(client, save(client, "/authorities/new?how=import", name="Internal", root_pem=root, issuing_pem=issuing,
                        issuing_key=key))
    follow(client, save(client, "/authorities/1", days="400"))
    assert site.inventory.authority(1).days == 400


# ----- DNS accounts ----------------------------------------------------------------------------


def test_a_dns_account_is_added_tested_and_deleted(pages):
    client, site, admin = pages
    lab(site)
    assert "No account writes for" in text(client.get("/ui/dns"))
    page = follow(client, save(client, "/dns/new?provider=cloudflare", name="Cloudflare", p_token="example-token",
                               domains="example.net\nexample.org"))
    account, = site.inventory.dns_accounts()
    assert account.domains == ("example.net", "example.org") and "example-token" not in page.text
    assert "No account writes for" not in text(client.get("/ui/dns"))
    page = text(follow(client, post(client, admin, "/ui/dns/1/test")))
    assert "example.net: held by this account" in page and "example.org: no zone of this account" in page
    follow(client, save(client, "/dns/1", name="Main"))
    assert site.inventory.dns_account(1).name == "Main"
    assert site.inventory.dns_secret(1, "token") == "example-token"
    follow(client, post(client, admin, "/ui/dns/1/delete", confirm="1"))
    assert not site.inventory.dns_accounts()


# ----- trusted authorities ---------------------------------------------------------------------


def test_the_trust_stores_show_what_they_lack_and_follow_the_rules(pages):
    client, site, admin = pages
    lab(site)
    old = from_pem(authority("Old Issuing", "Example")[0])[0]
    site.box("cucm-pub").stores["tomcat"] = [old]
    follow(client, post(client, admin, "/ui/runs/start", kind="check"))
    wait(client, site)
    page = text(client.get("/ui/trust"))
    assert "Lacks" in page and "Old Issuing Root" in page
    follow(client, save(client, f"/trust/{old.sha256}", action_="remove", note="replaced"))
    (_cert, action, note, _at, by), = site.inventory.trusted_cas()
    assert (action, note, by) == ("remove", "replaced", "bjones")
    asked = post(client, admin, "/ui/runs/start", kind="trust")
    assert "to remove from cucm-pub (tomcat-trust)" in text(asked)
    follow(client, post(client, admin, "/ui/runs/start", kind="trust", confirm="1"))
    wait(client, site)
    assert old.sha256 not in {c.sha256 for c in site.box("cucm-pub").stores["tomcat"]}
    follow(client, post(client, admin, f"/ui/trust/{old.sha256}/delete"))
    assert not site.inventory.trusted_cas()


def test_an_authority_is_pasted_and_ciscos_own_are_never_removed(pages):
    client, site, _ = pages
    mine = authority("Partner Issuing", "Partner")[0]
    follow(client, save(client, "/trust/new", pem=mine))
    assert [a for _c, a, *_ in site.inventory.trusted_cas()] == ["keep"]
    cisco = authority("Cisco Manufacturing CA", "Cisco Systems")[0]
    answer = save(client, "/trust/new", pem=cisco, action_="remove")
    assert answer.status_code == 400 and "Cisco's own authorities" in text(answer)
    leaf = public_certificate("cucm-pub.example.net").pem
    assert save(client, "/trust/new", pem=leaf).status_code == 400
    assert save(client, "/trust/new", pem="nothing").status_code == 400
    assert len(site.inventory.trusted_cas()) == 1
