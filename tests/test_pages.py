"""The pages of the servers, certificates, authorities, DNS accounts, trust stores and runs, on the servers in
memory of fakenet.py."""

from __future__ import annotations

import asyncio
import dataclasses
import re
import threading
import time

import pytest
from ciscoapps_client import lists, texts
from ciscoapps_client.reading import read
from ciscoapps_client.testing import FakeCiscoApps

from ciscoclm import ca, config, history
from ciscoclm.certinfo import from_pem
from ciscoclm.devices.errors import DeviceError
from ciscoclm.dns.providers import PROVIDERS
from ciscoclm.engine import Busy, Engine
from ciscoclm.inventory import KINDS, Authority, DnsAccount, Server, services_of
from ciscoclm.server import State, create_app
from ciscoclm.web import authorities, certificates, dnsaccounts, runs, servers
from ciscoclm.web.common import NOT_KEPT, RUN_BUSY, SENDING
from ciscoclm.web.views import AdminViews
from tests.fakenet import FakeClients, Site, authority, public_certificate
from tests.test_cli import EXAMPLE
from tests.test_web import BASE, ORIGIN, browser, csrf_of, login, new_form, post, press, session_of, show

PEM = "-----BEGIN CERTIFICATE-----"
SECRET = "Example-Secret-1"
ADDED, UPDATED, DELETED = ([("info", said)] for said in (texts.ADDED, texts.UPDATED, texts.DELETED))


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
    cfg = config.load(EXAMPLE)
    cfg = dataclasses.replace(cfg, web=dataclasses.replace(cfg.web, admin_base_url=BASE, listen_socket="/run/x.sock"))
    fake = FakeCiscoApps("cisco-clm")
    state = State(cfg, store=site.store, apps=fake.client(), clients=Clients(site.net))
    site.settings = {"acme.terms_agreed": True}
    site.sent = []

    async def no_wait(_seconds):
        await asyncio.sleep(0)

    current = lambda: dataclasses.replace(cfg, acme=dataclasses.replace(cfg.acme, terms_agreed=True))  # noqa: E731
    state.current = current
    state.engine = Engine(site.store, current, clients=Clients(site.net), sleep=no_wait,
                          send=lambda cfg, password, message: site.sent.append(message))
    admin = AdminViews(state)
    with browser(create_app(state, run_jobs=False, admin=admin), fake) as client:
        site.state = state
        assert login(client).status_code == 200
        yield client, site, admin


def save(client, path, word="Save", **typed):
    """Opens a page, types, presses a button; the page that comes."""
    return press(client, show(client, *path.split("?")[:1], **dict(p.split("=") for p in path.split("?")[1:])), word, **typed)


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


def group(fields):
    """The (name, value) of a form, as the browser under test takes them."""
    out = {}
    for name, value in fields:
        out.setdefault(name, []).append(value)
    return out


def download(client, page, form, **typed):
    """What a button that gives a file brings, with the fields of its form."""
    _method, address, fields = page.form(form)
    names = {key.replace("_", "-"): value for key, value in typed.items()}
    return client.post(address, data={**group(fields), **names, "action": "download"}, headers=ORIGIN)


# ----- every page ------------------------------------------------------------------------------


LISTS = ["/servers", "/certificates", "/authorities", "/dns", "/trust", "/runs"]


def test_every_page_opens_with_and_without_entries(pages):
    client, site, admin = pages
    for path in LISTS:
        page = show(client, path)
        assert page.empty or path == "/trust", path
    assert show(client, "/trust").empty == "None read yet: “Read Again”."
    ids = lab(site)
    root, issuing, key, root_key = authority("Example Issuing", "Example")
    site.inventory.add_authority(Authority("Internal", root, issuing, 825), key, root_key, "test")
    for path in [*LISTS, *(f"{p}/new" for p in LISTS[:5]), f"/servers/{ids['pub']}", f"/servers/{ids['exp']}",
                 f"/servers/{ids['cms']}", f"/certificates/{ids['tomcat']}", f"/certificates/{ids['server']}",
                 f"/certificates/{ids['meetings']}", "/authorities/1", "/authorities/1/delete", "/authorities/1/rootkey/delete",
                 f"/servers/{ids['pub']}/delete", f"/certificates/{ids['tomcat']}/delete"]:
        assert show(client, path).title, path
    for path, field, choices in (("/authorities/new", "how", ("create", "import")), ("/dns/new", "provider", PROVIDERS),
                                 ("/servers/new", "kind", KINDS),
                                 ("/certificates/new", "what", [f"{ids['sub']}:{s}" for s in services_of("cucm")])):
        for choice in choices:
            page = show(client, path, **{field: choice})
            assert page.toolbar == ["Save"] and page.related[0][1] == "Back To Find/List", (path, choice)


def test_the_pages_need_a_session(pages):
    client, site, admin = pages
    ids = lab(site)
    client.cookies.clear()
    for path in ("/servers", "/servers/new", f"/servers/{ids['pub']}", "/certificates", "/authorities", "/dns", "/trust",
                 "/runs", "/runs/1", f"/certificates/{ids['tomcat']}/issued/1.pem", f"/servers/{ids['pub']}/delete"):
        assert client.get(f"/ui{path}").status_code in (303, 401), path
    for path in ("/runs/start", f"/servers/{ids['pub']}/save", f"/servers/{ids['pub']}/delete", "/dns/new", "/servers/delete",
                 "/certificates/delete", "/dns/delete", "/authorities/1/rootkey"):
        answer = client.post(f"/ui{path}", data={}, headers=ORIGIN)
        assert answer.status_code in (303, 401, 403), path
    assert site.inventory.server(ids["pub"]) and not site.net.log


@pytest.mark.parametrize("path", ["/servers/99", "/certificates/99", "/authorities/99", "/dns/99", "/runs/99",
                                  "/trust/" + ":".join(["AA"] * 32), "/trust/nothing", "/authorities/99/root.pem",
                                  "/certificates/99/issued/1.pem", "/servers/99/delete", "/certificates/99/delete",
                                  "/authorities/99/delete", "/authorities/99/rootkey/delete", "/dns/99/delete",
                                  "/trust/nothing/delete", "/servers/99/test"])
def test_an_unknown_entry_is_a_404_page(pages, path):
    client, *_ = pages
    for address in {path, path.replace("99", "9" * 30)}:  # more than the database can count
        page = read(client.get(f"/ui{address}"))
        assert page.status_code == 404 and page.related[0][1] == "Back To Find/List" and page.status[0][0] == "error", address


def test_a_post_about_an_unknown_entry_is_a_404_page_too(pages):
    client, site, admin = pages
    ids, huge = lab(site), "9" * 30
    paths = [f"/{name}/{id}/{verb}" for id in ("99", huge) for name, verbs in (
        ("servers", ("save", "test", "delete")), ("certificates", ("save", "delete")), ("dns", ("save", "test", "delete")),
        ("authorities", ("save", "delete", "rootkey", "rootkey/delete"))) for verb in verbs]
    for path in paths:
        page = read(post(client, admin, f"/ui{path}", key=lists.key_of(99), action="yes"))
        assert page.status_code == 404 and page.status[0][0] == "error", path
    page = start(client, admin, kind="check", certificate=huge)
    assert page.title == "Find and List Certificates" and page.status[0] == ("error", texts.gone(huge))
    # A choice that names a record: never one that is not offered.
    fields = show(client, f"/certificates/{ids['tomcat']}").form("pageform")[2]
    sent = group(fields) | {"action": "save", "authority-id": huge, "restart-servers": ["", huge]}
    refused = read(client.post(f"/ui/certificates/{ids['tomcat']}/save", data=sent, headers=ORIGIN))
    assert refused.status_code == 400 and set(refused.problems) == {"authority-id"}
    for path, field in (("/servers", "kind"), ("/certificates", "what")):
        assert read(post(client, admin, f"/ui{path}/new", **{field: f"{huge}:tomcat"})).status_code == 303


def test_a_form_without_its_token_changes_nothing(pages):
    client, site, admin = pages
    ids = lab(site)
    key = servers.key_of(site.inventory.server(ids["sub"]))
    for path in (f"/servers/{ids['sub']}/delete", "/runs/start", "/dns/new", "/servers/delete"):
        sent = {"action": "yes", "kind": "check", "key": key, "selected": key}
        answer = client.post(f"/ui{path}", data={"csrf": csrf_of(admin), **sent}, headers=ORIGIN)
        assert answer.status_code in (303, 409, 400, 403), path
        assert client.post(f"/ui{path}", data={"form": new_form(admin), **sent}, headers=ORIGIN).status_code == 403
    assert site.inventory.server(ids["sub"]) and not site.state.engine.history.runs()


# ----- servers ---------------------------------------------------------------------------------


NEW_SERVER = {"name": "cucm-pub", "host": "cucm-pub.example.net", "username": "admin", "password": SECRET,
              "password_confirm": SECRET}


def test_the_product_of_a_new_server_is_chosen_first(pages):
    client, *_ = pages
    first = show(client, "/servers/new")
    assert (first.title, first.toolbar, first.focus) == ("Add a New Server", ["Next"], "kind")
    refused = press(client, first, "Next")
    assert refused.title == "Add a New Server" and refused.problems == {"kind": texts.required("Product")}
    page = press(client, first, "Next", kind="expressway-c")
    assert page.title == "Server Configuration" and page.toolbar == page.bottom == ["Save"]
    assert list(page.groups) == ["Server Information", "Administrator Account Information", "Server Identity Information"]
    assert page.values["Product"] == "Cisco Expressway-C" and page.focus == "name"
    assert list(show(client, "/servers/new", kind="cms").groups)[1] == "MMP Account Information"
    assert list(show(client, "/servers/new", kind="imp").groups)[1:3] == [
        "Platform Administrator Information", "Application Administrator Information"]


def test_a_server_is_added_and_its_password_never_shown(pages):
    client, site, _ = pages
    page = save(client, "/servers/new?kind=cucm", **NEW_SERVER)
    server, = site.inventory.servers()
    assert (server.name, server.host, server.username) == ("cucm-pub", "cucm-pub.example.net", "admin")
    assert site.inventory.server_secret(server.id, "password") == SECRET
    assert page.status == [("warning", "To set: SSH host key. Cisco CLM cannot connect to this server before."), *ADDED]
    assert SECRET not in page.html and "Set on 20" in page.groups["Platform Administrator Information"].text
    assert "by bjones. Leave both fields empty to keep it." in page.groups["Platform Administrator Information"].text
    assert page.toolbar == page.bottom == ["Save", "Delete", "Test Connection", "Add New"]
    assert page.values["State"] == "To set: SSH host key" and page.values["Modified"].endswith(" by bjones")


def test_a_refused_server_form_keeps_what_was_typed_except_the_password(pages):
    client, site, _ = pages
    page = save(client, "/servers/new?kind=cucm", **{**NEW_SERVER, "host": "not a host"})
    assert page.status_code == 400 and page.values["Address"] == "not a host" and page.values["Name"] == "cucm-pub"
    assert page.focus == "host" and "Type the server's full name" in page.problems["host"]
    assert SECRET not in page.html and texts.NOT_KEPT in page.root.text and not site.inventory.servers()
    assert page.status[0][1].startswith("Add failed. ")


def test_the_password_of_a_server_is_required_and_typed_twice(pages):
    client, site, _ = pages
    path = "/servers/new?kind=cucm"
    assert save(client, path, **{**NEW_SERVER, "password": "", "password_confirm": ""}).problems == {
        "password": texts.required("Password")}
    assert save(client, path, **{**NEW_SERVER, "password_confirm": "other"}).problems == {
        "password": texts.not_the_same("Password")}
    assert save(client, path, **NEW_SERVER, app_username="ccmadmin").problems == {"app-password": servers.APP_PASSWORD_NEEDED}
    assert not site.inventory.servers()
    assert save(client, path, **NEW_SERVER, app_username="ccmadmin", app_password="Other-1",
                app_password_confirm="Other-1").status_code == 200
    assert site.inventory.server_secret(1, "app_password") == "Other-1"


@pytest.mark.parametrize("typed", [{"host": "elsewhere.example.org"}, {"username": "other"}])
def test_a_saved_password_does_not_follow_a_change_of_address_or_account(pages, typed):
    """Or an administrator's session could send it to another host."""
    client, site, _ = pages
    ids = lab(site)
    refused = save(client, f"/servers/{ids['pub']}", **typed)
    assert refused.status_code == 400 and refused.problems == {"password": servers.PASSWORD_AGAIN}
    assert site.inventory.server(ids["pub"]).host == "cucm-pub.example.net"
    assert save(client, f"/servers/{ids['pub']}", description="Publisher").status[-1:] == UPDATED
    assert site.inventory.server(ids["pub"]).description == "Publisher"
    assert site.inventory.server_secret(ids["pub"], "password") == "Example-1"
    assert save(client, f"/servers/{ids['pub']}", **typed, password=SECRET, password_confirm=SECRET).status[-1:] == UPDATED
    assert site.inventory.server_secret(ids["pub"], "password") == SECRET


def test_the_application_password_does_not_follow_either(pages):
    client, site, _ = pages
    ids = lab(site)
    typed = {"app_username": "ccmadmin", "app_password": SECRET, "app_password_confirm": SECRET}
    assert save(client, f"/servers/{ids['pub']}", **typed).status[-1:] == UPDATED
    assert save(client, f"/servers/{ids['pub']}", app_username="other").problems == {"app-password": servers.PASSWORD_AGAIN}
    assert set(save(client, f"/servers/{ids['pub']}", host="elsewhere.example.org").problems) == {"password", "app-password"}


def test_a_server_saved_without_a_change(pages):
    client, site, _ = pages
    ids = lab(site)
    before = site.inventory.server(ids["pub"])
    assert save(client, f"/servers/{ids['pub']}").status == [("info", texts.NO_CHANGE)]
    assert site.inventory.server(ids["pub"]) == before


def test_a_save_over_another_admins_is_refused(pages):
    client, site, _ = pages
    ids = lab(site)
    page = show(client, f"/servers/{ids['pub']}")
    site.inventory.save_server(dataclasses.replace(site.inventory.server(ids["pub"]), description="Newer"), "carol", {})
    refused = press(client, page, "Save", description="Mine")
    assert refused.status_code == 409 and refused.status == [("error", texts.changed_meanwhile("This server", "carol"))]
    assert refused.values["Description"] == "Newer" == site.inventory.server(ids["pub"]).description


def test_a_form_that_lost_a_field_is_refused(pages):
    """An absent field is never read as an empty one."""
    client, site, _ = pages
    ids = lab(site)
    fields = dict(show(client, f"/servers/{ids['pub']}").form("pageform")[2])
    del fields["ssh-host-key"]
    answer = client.post(f"/ui/servers/{ids['pub']}/save", data={**fields, "action": "save"}, headers=ORIGIN)
    assert answer.status_code == 400 and "The form is not complete." in answer.text


def test_the_certificate_presented_is_shown_and_never_trusted(pages, monkeypatch):
    client, site, _ = pages
    ids = lab(site)
    leaf, other = public_certificate("cucm-pub.example.net", ("cucm-pub.example.net",)), from_pem(authority("X", "Example")[1])[0]
    asked = []

    async def chain(host, port):
        asked.append((host, port))
        return [leaf, other]

    monkeypatch.setattr(servers.certs, "presented_chain", chain)
    before = site.inventory.server(ids["pub"])
    page = save(client, f"/servers/{ids['pub']}", "Use the Certificate Presented", description="typed", password=SECRET,
                password_confirm=SECRET)
    assert page.status_code == 200 and page.status == [("warning", servers.CERT_NOTE)] and asked == [(before.host, 443)]
    table = page.groups["Certificates Presented by cucm-pub.example.net (Not Yet Trusted)"].first("table")
    rows = [[cell.text for cell in row.all("td")] for row in table.all("tr")[1:]]
    assert [row[0].split(":")[0] for row in rows] == ["To compare", "For information, not trusted"]
    assert rows[0][4] == leaf.sha256 and page.values["Server Certificate"].strip() == leaf.pem.strip()  # the first one only
    assert page.values["Description"] == "typed" and SECRET not in page.html and texts.NOT_KEPT in page.root.text
    assert site.inventory.server(ids["pub"]) == before  # nothing is saved yet
    assert press(client, page, "Save").status[-1:] == UPDATED
    assert site.inventory.server(ids["pub"]).tls_pem.strip() == leaf.pem.strip()


def test_the_host_key_presented_needs_only_the_address(pages, monkeypatch):
    client, site, _ = pages
    key = "SHA256:" + "A" * 43
    asked = []
    monkeypatch.setattr(servers.ssh, "presented_host_key", lambda host, port, timeout: asked.append((host, port)) or ("ED25519", key))
    page = save(client, "/servers/new?kind=cms", "Use the Host Key Presented")
    assert page.status_code == 400 and page.problems == {"host": texts.required("Address")} and not asked
    page = press(client, page, "Use the Host Key Presented", host="cms.example.net", ssh_port="2222")
    assert page.status_code == 200 and asked == [("cms.example.net", 2222)] and not page.problems
    assert page.values["SSH Host Key"] == key and key in page.status[0][1] and page.status[0][0] == "warning"
    assert not site.inventory.servers()

    def refuse(*_args):
        raise DeviceError("cms.example.net does not answer")

    monkeypatch.setattr(servers.ssh, "presented_host_key", refuse)
    page = press(client, page, "Use the Host Key Presented", name="kept")
    assert page.status == [("error", "Cms.example.net does not answer.")] and page.values["Name"] == "kept"


def test_a_page_that_read_a_certificate_does_not_overwrite_a_newer_server(pages, monkeypatch):
    client, site, _ = pages
    ids = lab(site)
    leaf = public_certificate("cucm-pub.example.net")

    async def chain(host, port):
        site.inventory.save_server(dataclasses.replace(site.inventory.server(ids["pub"]), description="Newer"), "carol", {})
        return [leaf]

    monkeypatch.setattr(servers.certs, "presented_chain", chain)
    page = save(client, f"/servers/{ids['pub']}", "Use the Certificate Presented")
    assert press(client, page, "Save").status_code == 409
    assert site.inventory.server(ids["pub"]).description == "Newer"


def test_the_connection_test_says_what_answers(pages):
    client, site, _ = pages
    ids = lab(site)
    for name in ("pub", "exp", "cms"):
        status = save(client, f"/servers/{ids[name]}", "Test Connection").status
        assert status and all(kind == "info" and "connected" in said for kind, said in status), name
    site.box("cucm-pub").refuses = True
    status = save(client, f"/servers/{ids['pub']}", "Test Connection").status
    assert len(status) == 1 and status[0][0] == "error" and "refuses the account" in status[0][1]  # the next check is not made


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
    path = f"/servers/{ids['pub']}/test"
    try:
        page = save(client, f"/servers/{ids['pub']}", "Test Connection")
        assert page.url.endswith(path) and page.status == [("info", servers.TESTING)]
        assert page.values["Command line (SSH)"] == "In progress..."
        assert page.values["Certificate management (HTTPS)"].startswith("connected, tomcat certificate")
        content = page.root.first("div", id="contentautoscroll").attrs
        assert content["data-live"] == f"{BASE}{path}?live=1" and content["data-every"] == "3"
        (login_,) = client.fake.logins.values()  # the session, as cisco-apps has it
        before = login_.uses
        assert client.get(f"/ui{path}?live=1").status_code == 200 and login_.uses == before  # nobody asked: it goes on aging
        assert save(client, f"/servers/{ids['pub']}", "Test Connection").url.endswith(path) and len(asked) == 1
    finally:
        gate.set()
    for _ in range(100):
        answer = client.get(f"/ui{path}?live=1")
        if answer.status_code == 303:
            break
        time.sleep(0.05)
    page = read(client.get(answer.headers["location"]))
    assert ("info", "cucm-pub, Command line (SSH): connected, 1 service listed.") in page.status
    assert client.get(f"/ui{path}").headers["location"].endswith(f"/servers/{ids['pub']}")  # over


def test_a_server_is_deleted_after_a_question_once_nothing_uses_it(pages):
    client, site, admin = pages
    ids = lab(site)
    asked = save(client, f"/servers/{ids['pub']}", "Delete")
    assert asked.status == [("warning", texts.delete_one("Server")), *servers.LOST]
    assert asked.values == {"Name": "cucm-pub", "Product": "Cisco Unified CM", "Address": "cucm-pub.example.net"}
    assert asked.toolbar == ["Delete", "Cancel"] and press(client, asked, "Cancel").title == "Server Configuration"
    refused = press(client, asked, "Delete")
    assert site.inventory.server(ids["pub"]) and refused.status[0] == ("error", (
        "cucm-pub could not be deleted because it is in use. This server is used by 1 certificate: “cucm-pub tomcat”. Change or "
        "delete it first."))
    site.inventory.delete_certificate(ids["tomcat"])
    deleted = save(client, f"/servers/{ids['pub']}/delete", "Delete")
    assert deleted.status == DELETED and deleted.title == "Find and List Servers" and site.inventory.server(ids["pub"]) is None
    assert site.inventory.server_secret(ids["pub"], "password") is None
    assert show(client, f"/servers/{ids['pub']}").status == [("error", texts.gone(ids["pub"]))]


def test_a_question_deletes_the_record_that_it_named_and_no_other(pages):
    """The id of a deleted record may be given to a new one, of the same name."""
    client, site, _ = pages
    inventory = site.inventory
    id = site.server("node", "cucm")
    asked = save(client, f"/servers/{id}", "Delete")
    several = press(client, show(client, "/servers"), "Delete Selected", tick=[servers.key_of(inventory.server(id))])
    inventory.delete_server(id)
    assert inventory.save_server(Server("node", "cucm", "other.example.net", "admin"), "carol", {}) == id
    assert press(client, asked, "Delete").status_code == 404
    assert press(client, several, "Delete").status == [("error", texts.gone(id))]
    assert inventory.server(id).host == "other.example.net"

    inventory.save_dns_account(DnsAccount("Main", "cloudflare", {}, ("example.net",)), "test", {"token": "t"})
    asked = save(client, "/dns/1", "Delete")
    inventory.delete_dns_account(1)
    assert inventory.save_dns_account(DnsAccount("Main", "cloudflare", {}, ("example.org",)), "carol", {"token": "t"}) == 1
    assert press(client, asked, "Delete").status_code == 404 and inventory.dns_account(1)

    root, issuing, key, root_key = authority("Example Issuing", "Example")
    inventory.add_authority(Authority("Internal", root, issuing, 825), key, root_key, "test")
    asked, asked_key = save(client, "/authorities/1", "Delete"), save(client, "/authorities/1", "Delete the Root Key")
    inventory.delete_authority(1)
    root, issuing, key, root_key = authority("Other Issuing", "Example")
    assert inventory.add_authority(Authority("Internal", root, issuing, 825), key, root_key, "carol") == 1
    assert press(client, asked, "Delete").status_code == press(client, asked_key, "Delete the Root Key").status_code == 404
    assert inventory.has_root_key(1)

    cert = site.certificate(id, "tomcat")
    asked = save(client, f"/certificates/{cert}", "Delete")
    before = inventory.certificate(cert)
    inventory.delete_certificate(cert)
    assert inventory.save_certificate(dataclasses.replace(before, id=0, common_name="new.example.net"), "carol") == cert
    assert press(client, asked, "Delete").status_code == 404 and inventory.certificate(cert)


def test_nothing_is_deleted_during_a_run(pages, monkeypatch):
    client, site, _ = pages
    id = site.server("cucm-pub", "cucm")
    monkeypatch.setattr(Engine, "busy", True)
    assert save(client, f"/servers/{id}/delete", "Delete").status[0] == ("error", RUN_BUSY)
    asked = press(client, show(client, "/servers"), "Delete Selected", tick=[servers.key_of(site.inventory.server(id))])
    assert press(client, asked, "Delete").status[0] == ("error", RUN_BUSY) and site.inventory.server(id)


def test_delete_selected_names_the_servers_and_goes_on_after_a_refusal(pages):
    client, site, _ = pages
    ids = lab(site)
    keys = {name: servers.key_of(site.inventory.server(ids[name])) for name in ("pub", "sub")}
    page = show(client, "/servers")
    assert page.toolbar == page.bottom == ["Add New", "Select All", "Clear All", "Delete Selected"]
    assert press(client, page, "Delete Selected").status[0] == ("error", texts.none_selected("Servers"))
    gone = lists.key_of(99, "gone")
    asked = press(client, show(client, "/servers"), "Delete Selected", tick=[*keys.values(), gone])
    assert asked.status == [("error", texts.gone(99)), ("warning", texts.delete_several("Servers")), *servers.ALL_LOST]
    table = asked.groups["Servers to Delete"].text
    assert "cucm-pub.example.net" in table and "cucm-sub" in table and len(site.inventory.servers()) == 4
    done = press(client, asked, "Delete")
    assert done.status[0][0] == "error" and "cucm-pub could not be deleted because it is in use." in done.status[0][1]
    assert done.status[1] == ("info", texts.records_deleted(1))
    assert site.inventory.server(ids["pub"]) and site.inventory.server(ids["sub"]) is None


# ----- certificates ----------------------------------------------------------------------------


def test_the_list_of_certificates_offers_the_runs(pages):
    client, site, _ = pages
    page = show(client, "/certificates")
    assert page.toolbar == page.bottom == ["Add New"]  # nothing to select, nothing to check
    assert page.empty == "No certificate yet: add its server first (Servers > Server)."
    lab(site)
    page = show(client, "/certificates")
    assert page.toolbar == page.bottom == ["Add New", "Select All", "Clear All", "Delete Selected", "Check All",
                                           "Renew What Is Due"]
    assert page.headings == ["Name", "Server", "Certificate", "Issuer", "Expiration", "Status"]
    assert [row[:4] for row in page.rows] == [
        ["cms cms", "cms", "service certificate", "Let's Encrypt"], ["cucm-pub tomcat", "cucm-pub", "tomcat", "Let's Encrypt"],
        ["exp-c server", "exp-c", "server certificate", "Let's Encrypt"]]


def test_the_certificates_are_searched_and_sorted_by_what_needs_attention(pages):
    client, site, admin = pages
    ids = lab(site)
    box = site.box("cucm-pub")
    box.installed["tomcat"] = box.presented = public_certificate("cucm-pub.example.net", days=80)
    run_check(client, site)
    states = [row[5] for row in show(client, "/certificates", sort="status").rows]
    assert states[-1].startswith("Valid") and not any(state.startswith("Valid") for state in states[:-1])
    found = show(client, "/certificates", field="service", op="contains", q="tomcat")
    assert len(found.rows) == 1 and found.status[0] == ("info", texts.records_found(1))
    assert found.link("cucm-pub tomcat").endswith(f"/certificates/{ids['tomcat']}")


def test_a_certificate_is_added_with_the_defaults_of_its_service(pages):
    client, site, _ = pages
    ids = lab(site)
    first = show(client, "/certificates/new")
    offered = [o.attrs["value"] for o in first.root.first("select", id="what").all("option")]
    assert f"{ids['pub']}:tomcat" not in offered and f"{ids['pub']}:CallManager" in offered  # the first is managed already
    refused = show(client, "/certificates/new", what=f"{ids['pub']}:tomcat")
    assert "what" in refused.problems
    page = press(client, press(client, first, "Next", what=f"{ids['sub']}:tomcat-ECDSA"), "Save")
    cert = next(c for c in site.inventory.certificates() if c.server_id == ids["sub"])
    assert (cert.service, cert.common_name) == ("tomcat-ECDSA", "cucm-sub-EC.example.net")
    assert cert.trust_services == ("tomcat",) and cert.restart and cert.enabled and cert.days_before is None
    assert cert.restart_services == services_of("cucm")["tomcat-ECDSA"]
    assert page.status == [*ADDED, ("info", certificates.NEXT)]
    assert page.toolbar == page.bottom == ["Save", "Delete", "Check", "Test Renewal", "Renew Now", "Add New"]


def test_there_may_be_nothing_to_add(pages):
    client, site, _ = pages
    page = show(client, "/certificates/new")
    assert page.status == [("info", "Add the server first (Servers > Server).")] and not page.toolbar
    id = site.server("cms", "cms")
    site.certificate(id, "cms", slot="cmsclm", cms_services=("webadmin",), key_length=2048)
    assert show(client, "/certificates/new").status == [("info", "Every certificate of the servers is managed already.")]


def test_a_certificate_page_saves_every_kind_of_field(pages):
    client, site, _ = pages
    ids = lab(site)
    page = save(client, f"/certificates/{ids['tomcat']}", names="cucm-pub.example.net\ncucm-sub.example.net",
                distribution="multi-server", days_before="20", restart="0", restart_servers=[str(ids["sub"])],
                trust_servers=[str(ids["sub"])], restart_services="Cisco Tomcat\nCisco DRF Local")
    assert page.status == UPDATED
    cert = site.inventory.certificate(ids["tomcat"])
    assert cert.all_names == ("cucm-pub.example.net", "cucm-sub.example.net")
    assert cert.days_before == 20 and not cert.restart and cert.distribution == "multi-server"
    assert cert.restart_servers == cert.trust_servers == (ids["sub"],)
    assert cert.restart_services == ("Cisco Tomcat", "Cisco DRF Local")  # in the order of the restarts
    assert save(client, f"/certificates/{ids['tomcat']}", days_before="", restart_servers=[], enabled="0").status == UPDATED
    cert = site.inventory.certificate(ids["tomcat"])
    assert (cert.days_before, cert.restart_servers, cert.enabled) == (None, (), False)
    assert save(client, f"/certificates/{ids['server']}", key="ECDSA-384", organization="Example", country="US",
                province="CA", locality="San Jose", client_copy="0").status == UPDATED
    cert = site.inventory.certificate(ids["server"])
    assert (cert.key_type, cert.key_length, cert.organization, cert.client_copy) == ("ECDSA", 384, "Example", False)
    assert save(client, f"/certificates/{ids['meetings']}", cms_services=["webadmin", "callbridge"]).status == UPDATED
    cert = site.inventory.certificate(ids["meetings"])
    assert set(cert.cms_services) == {"webadmin", "callbridge"} and (cert.key_type, cert.key_length) == ("RSA", 2048)


def test_a_certificate_saved_without_a_change(pages):
    client, site, _ = pages
    ids = lab(site)
    save(client, f"/certificates/{ids['server']}", organization="Example", country="US", province="CA", locality="San Jose")
    for name in ("tomcat", "server", "meetings"):
        before = site.inventory.certificate(ids[name])
        assert save(client, f"/certificates/{ids[name]}").status == [("info", texts.NO_CHANGE)], name
        assert site.inventory.certificate(ids[name]) == before


def test_a_bad_certificate_form_says_where(pages):
    client, site, _ = pages
    ids = lab(site)
    page = save(client, f"/certificates/{ids['tomcat']}", common_name="not a name", days_before="many")
    assert page.status_code == 400 and set(page.problems) == {"common-name", "days-before"} and page.focus == "days-before"
    assert page.problems["days-before"] == texts.not_a_number("Renew Before the End")
    assert page.values["Common Name"] == "not a name"
    assert site.inventory.certificate(ids["tomcat"]).common_name == "cucm-pub.example.net"
    page = save(client, f"/certificates/{ids['meetings']}", cms_services=[])
    assert page.problems == {"cms-services": texts.required("Services")}
    page = save(client, f"/certificates/{ids['server']}")
    assert page.problems == {key: texts.required(label) for key, label in (
        ("country", "Country"), ("province", "State or Province"), ("locality", "Locality"), ("organization", "Organization"))}


def test_a_certificate_form_that_lost_its_boxes_is_refused(pages):
    """A box that is not in the form at all is not an unticked one: the restarts would change without a word."""
    client, site, _ = pages
    ids = lab(site)
    path = f"/certificates/{ids['tomcat']}"
    for lost in ("restart", "enabled", "trust-services"):
        fields = [(k, v) for k, v in show(client, path).form("pageform")[2] if k != lost]
        answer = client.post(f"/ui{path}/save", data=group(fields) | {"action": "save"}, headers=ORIGIN)
        assert answer.status_code == 400 and "The form is not complete." in answer.text, lost
    assert site.inventory.certificate(ids["tomcat"]).restart


def test_a_certificate_page_older_than_the_first_other_server_is_saved(pages):
    """It has no list of the other servers: what is saved of them stays, and nothing typed is lost."""
    client, site, _ = pages
    ids = lab(site)
    path = f"/certificates/{ids['tomcat']}"
    cert = dataclasses.replace(site.inventory.certificate(ids["tomcat"]), restart_servers=(ids["sub"],))
    site.inventory.save_certificate(cert, "test")
    lists_of_servers = ("restart-servers", "trust-servers")
    fields = [(k, v) for k, v in show(client, path).form("pageform")[2] if k not in lists_of_servers]
    client.post(f"/ui{path}/save", data=group(fields) | {"action": "save", "common-name": "other.example.net"}, headers=ORIGIN)
    assert show(client, path).status == UPDATED
    saved = site.inventory.certificate(ids["tomcat"])
    assert saved.common_name == "other.example.net" and saved.restart_servers == (ids["sub"],)


def test_a_certificate_saved_over_another_admins_is_refused(pages):
    client, site, _ = pages
    ids = lab(site)
    page = show(client, f"/certificates/{ids['tomcat']}")
    site.inventory.save_certificate(dataclasses.replace(site.inventory.certificate(ids["tomcat"]), name="Newer"), "carol")
    refused = press(client, page, "Save", name="Mine")
    assert refused.status_code == 409 and refused.status == [("error", texts.changed_meanwhile("This certificate", "carol"))]
    assert site.inventory.certificate(ids["tomcat"]).name == "Newer"


def test_the_names_of_the_certificate_installed_can_be_taken(pages):
    client, site, _ = pages
    ids = lab(site)
    path = f"/certificates/{ids['tomcat']}"
    assert "Use the Names Installed" not in show(client, path).root.text  # not known yet
    site.box("cucm-pub").installed["tomcat"] = public_certificate("cucm.example.net", ("cucm-pub.example.net",), days=80)
    run_check(client, site)
    page = show(client, path)
    assert page.values["Names"] == "cucm.example.net, cucm-pub.example.net"
    page = press(client, page, "Use the Names Installed", days_before="25")
    assert page.status_code == 200 and page.status == [("warning", certificates.NAMES_TAKEN)]
    assert page.values["Renew Before the End"] == "25"  # what was typed elsewhere stays
    assert page.values["Common Name"] == "cucm.example.net"
    assert page.values["Subject Alternative Names"] == "cucm-pub.example.net"
    assert site.inventory.certificate(ids["tomcat"]).common_name == "cucm-pub.example.net"  # not saved yet
    assert press(client, page, "Save").status[-1:] == UPDATED
    assert site.inventory.certificate(ids["tomcat"]).common_name == "cucm.example.net"


def test_a_certificate_page_with_many_servers_can_be_saved(pages):
    """Each server is a box, twice: the most fields that a form may have grows with them."""
    client, site, _ = pages
    ids = lab(site)
    others = [site.server(f"node-{i}", "cucm") for i in range(200)]
    page = save(client, f"/certificates/{ids['tomcat']}", restart_servers=[str(id) for id in others],
                trust_servers=[str(id) for id in others], distribution="multi-server",
                names="\n".join(f"node-{i}.example.net" for i in range(90)))
    assert page.status == UPDATED and len(site.inventory.certificate(ids["tomcat"]).trust_servers) == 200


def test_a_certificate_is_deleted_after_a_question(pages):
    client, site, _ = pages
    ids = lab(site)
    asked = save(client, f"/certificates/{ids['tomcat']}", "Delete")
    assert asked.status == [("warning", texts.delete_one("Certificate")), *certificates.LOST]
    assert asked.values == {"Name": "cucm-pub tomcat", "Server": "cucm-pub", "Certificate": "tomcat"}
    done = press(client, asked, "Delete")
    assert done.status[-1:] == DELETED and done.title == "Find and List Certificates"
    assert site.inventory.certificate(ids["tomcat"]) is None
    tick = [certificates.key_of(site.inventory.certificate(ids[name])) for name in ("server", "meetings")]
    asked = press(client, show(client, "/certificates"), "Delete Selected", tick=tick)
    assert asked.status[0] == ("warning", texts.delete_several("Certificates"))
    assert ("info", texts.records_deleted(2)) in press(client, asked, "Delete").status and not site.inventory.certificates()


# ----- runs ------------------------------------------------------------------------------------


def start(client, admin, **sent):
    """What a button that starts a run sends."""
    answer = post(client, admin, "/ui/runs/start", **sent)
    return read(client.get(answer.headers["location"]))


def run_check(client, site):
    press(client, show(client, "/certificates"), "Check All")
    wait(client, site)


def test_a_check_shows_the_state_of_every_certificate(pages):
    client, site, admin = pages
    lab(site)
    assert all(row[5] == "Not read yet" for row in show(client, "/certificates").rows)
    page = press(client, show(client, "/certificates"), "Check All")
    assert page.title == "Run Details" and page.url.endswith("/runs/1")
    assert page.related == [("runs", "Back To Find/List"), ("certificates", "Certificates")]
    wait(client, site)
    page = show(client, "/runs/1")
    assert "data-live" not in page.html and page.values["Run"] == "Certificate check" and page.values["Certificates"] == "All"
    assert page.values["Started"].endswith("by bjones") and "Results" in page.groups
    assert ("warning", "3 certificates to look at.") in show(client, "/certificates").status


def test_the_list_of_runs_begins_with_the_latest(pages):
    client, site, admin = pages
    book = site.state.engine.history
    assert show(client, "/runs").empty.startswith("No run yet")
    for kind, mode, by, outcome in ((history.RENEWAL, history.NORMAL, None, history.SUCCESS),
                                    (history.CHECK, history.NORMAL, "bjones", history.WARNING),
                                    (history.RENEWAL, history.FORCE, "carol", history.FAILURE)):
        book.end(book.start(kind, mode, "", by), outcome)
    page = show(client, "/runs")
    assert page.headings == ["Started", "Run", "Certificates", "Started By", "Duration", "Result"] and not page.toolbar
    assert [(row[1], row[3], row[5]) for row in page.rows] == [
        ("Renewal (renew now)", "carol", "Failed"), ("Certificate check", "bjones", "Successful, with warnings"),
        ("Renewal", "Schedule", "Successful")]
    assert [row[3] for row in show(client, "/runs", field="by", op="contains", q="sched").rows] == ["Schedule"]
    assert show(client, "/runs/1").values["Certificates"] == "All (only what is due)"
    assert show(client, "/runs/3").status == [("error", "Failed.")]


def test_a_renewal_asks_first_then_runs_and_its_certificate_can_be_downloaded(pages):
    client, site, admin = pages
    ids = lab(site)
    asked = save(client, f"/certificates/{ids['tomcat']}", "Renew Now")
    assert asked.status == [("warning", runs.RENEW_ONE)] and asked.toolbar == ["Renew", "Cancel"]
    assert "Cisco Tomcat restart on cucm-pub" in asked.groups["What Restarts"].text
    assert not site.state.engine.history.runs()
    assert press(client, asked, "Cancel").title == "Certificate Configuration"
    page = press(client, asked, "Renew")
    assert page.title == "Run Details"
    wait(client, site)
    run = site.state.engine.history.run(1)
    assert run.outcome == history.SUCCESS, site.state.engine.history.events(1)
    assert run.started_by == "bjones" and runs.kind_of(run) == "Renewal (renew now)"
    said = show(client, "/runs/1")
    assert said.status == [("info", "Successful.")] and "cucm-pub tomcat: " in said.groups["Everything It Did"].text
    page = show(client, f"/certificates/{ids['tomcat']}")
    pem = client.get(page.link("Download"))
    assert "attachment" in pem.headers["content-disposition"]
    assert len(from_pem(pem.text)) == 2 and "PRIVATE KEY" not in pem.text


def test_what_is_due_is_renewed_after_a_question_that_names_every_restart(pages):
    client, site, admin = pages
    ids = lab(site)
    off = site.certificate(ids["sub"], "tomcat", enabled=False, restart=True)
    asked = press(client, show(client, "/certificates"), "Renew What Is Due")
    assert asked.status == [("warning", runs.RENEW_DUE)] and asked.title == "Renew Certificates"
    said = asked.groups["What Restarts"].text
    assert "exp-c restarts: its calls and registrations are cut" in said and "webadmin" in said
    assert site.inventory.certificate(off).name not in said and not site.state.engine.history.runs()
    assert press(client, asked, "Cancel").title == "Find and List Certificates"


def test_a_test_renewal_starts_at_once(pages):
    client, site, admin = pages
    ids = lab(site)
    assert save(client, f"/certificates/{ids['tomcat']}", "Test Renewal").title == "Run Details"
    wait(client, site)
    assert site.state.engine.history.run(1).mode == history.TEST
    assert not any("install" in line for line in site.net.log)


def test_the_page_of_a_run_in_progress_follows_it(pages):
    client, site, admin = pages
    lab(site)
    book = site.state.engine.history
    id = book.start(history.CHECK, history.NORMAL, "", "bjones")
    book.event(id, "info", "cucm-pub", "reads the certificate")
    book.event(id, "error", "cucm-pub", "no answer")
    page = show(client, f"/runs/{id}")
    assert page.status == [("info", runs.FOLLOWED)] and not page.toolbar
    content = page.root.first("div", id="contentautoscroll").attrs
    assert content["data-live"] == f"{BASE}/runs/{id}?live=1" and content["data-every"] == "4"
    lines = page.groups["Everything It Did"].first("pre").text
    assert re.search(r"\d\d:\d\d:\d\d\s+cucm-pub: reads the certificate", lines) and "cucm-pub: Error: no answer" in lines
    (login_,) = client.fake.logins.values()  # the session, as cisco-apps has it
    session_of(admin).flash.append(("info", "for the next page"))
    before, tokens = login_.uses, list(session_of(admin).forms)
    assert client.get(f"/ui/runs/{id}?live=1").status_code == 200
    assert login_.uses == before  # nobody asked: the session goes on aging
    assert session_of(admin).forms == tokens and session_of(admin).flash  # and the other tabs keep what is theirs
    show(client, f"/runs/{id}")
    assert login_.uses == before + 1
    book.end(id, history.SUCCESS)
    assert "data-live" not in client.get(f"/ui/runs/{id}?live=1").text


def test_the_buttons_that_start_a_run_give_way_to_the_one_in_progress(pages, monkeypatch):
    client, site, admin = pages
    ids = lab(site)
    id = site.state.engine.history.start(history.CHECK, history.NORMAL, "", "carol")
    monkeypatch.setattr(Engine, "busy", True)
    monkeypatch.setattr(site.state.engine, "running", id)
    for path, gone in (("/certificates", ("Check All", "Renew What Is Due")), ("/trust", ("Update Trust Stores", "Read Again")),
                       (f"/certificates/{ids['tomcat']}", ("Check", "Test Renewal", "Renew Now"))):
        page = show(client, path)
        assert not set(gone) & set(page.toolbar), path
        assert ("info", "A run is in progress.") in page.status and page.link("A run is in progress.").endswith(f"/runs/{id}")

    # It has ended, and its email is being sent: said too, without a link.
    monkeypatch.setattr(site.state.engine, "running", None)
    page = show(client, f"/certificates/{ids['tomcat']}")
    assert "Renew Now" not in page.toolbar and ("info", SENDING) in page.status
    monkeypatch.setattr(site.state.engine, "running", id)

    def busy(*_args):
        raise Busy

    monkeypatch.setattr(site.state.engine, "start", busy)
    page = start(client, admin, kind="check")
    assert page.url.endswith(f"/runs/{id}") and page.status[0] == ("warning", runs.ANOTHER)


def test_delete_selected_deletes_only_what_the_question_named(pages, monkeypatch):
    """While Cisco Apps answers for the session, somebody deletes the account, and adds another one that gets its id."""
    client, site, _ = pages
    inventory = site.inventory
    inventory.save_dns_account(DnsAccount("Main", "cloudflare", {}, ("example.net",)), "test", {"token": "t"})
    asked = press(client, show(client, "/dns"), "Delete Selected", tick=[dnsaccounts.key_of(inventory.dns_account(1))])
    guard = AdminViews._guard

    async def slow(self, request, **options):
        answer = await guard(self, request, **options)
        if options.get("post") and inventory.dns_account(1).name == "Main":
            inventory.delete_dns_account(1)
            assert inventory.save_dns_account(DnsAccount("Other", "gandi", {}, ("example.org",)), "carol", {"token": "u"}) == 1
        return answer

    monkeypatch.setattr(AdminViews, "_guard", slow)
    assert press(client, asked, "Delete").status == [("error", texts.gone("1"))]
    assert [account.name for account in inventory.dns_accounts()] == ["Other"]


def test_a_question_says_when_nothing_is_put_in_service_or_renewed(pages):
    client, site, admin = pages
    ids = lab(site)
    site.inventory.save_certificate(dataclasses.replace(site.inventory.certificate(ids["tomcat"]), restart=False), "test")
    asked = press(client, show(client, f"/certificates/{ids['tomcat']}"), "Renew Now")
    assert asked.status == [("warning", runs.RENEW_ONE_ONLY)] and "installed only, no restart" in asked.root.text
    for cert in site.inventory.certificates():
        site.inventory.save_certificate(dataclasses.replace(cert, enabled=False), "test")
    assert runs.NONE_RENEWED in press(client, show(client, "/certificates"), "Renew What Is Due").root.text


@pytest.mark.parametrize("sent", [{"kind": "destroy"}, {"kind": "renewal", "mode": "x"}, {"kind": "check", "certificate": "x"}])
def test_an_unknown_run_is_refused(pages, sent):
    client, site, admin = pages
    answer = post(client, admin, "/ui/runs/start", **sent)
    assert answer.status_code == 400 and "Unknown run." in answer.text
    assert not site.state.engine.history.runs()


def test_a_run_of_a_certificate_that_is_gone(pages):
    client, site, admin = pages
    page = start(client, admin, kind="check", certificate="99")
    assert page.title == "Find and List Certificates" and page.status == [("error", texts.gone(99))]


# ----- certificate authorities -----------------------------------------------------------------


def test_an_authority_is_created_and_its_root_key_leaves_encrypted(pages, monkeypatch):
    client, site, admin = pages
    made = authority("Example Issuing", "Example")
    monkeypatch.setattr(ca, "create", lambda *a, **k: made)
    new = press(client, show(client, "/authorities/new"), "Next", how="create")
    assert new.values["Validity of Its Certificates"] == str(ca.DEFAULT_DAYS)
    page = press(client, new, "Save", name="Internal", root_name="Example Root", issuing_name="Example Issuing",
                 organization="Example", country="US")
    a, = site.inventory.authorities()
    assert a.days == ca.DEFAULT_DAYS and page.status == [("warning", authorities.KEEP_THE_KEY), *ADDED]
    assert "PRIVATE KEY" not in page.html and page.toolbar == ["Save", "Delete", "Add New"]
    for typed, why in (({"passphrase": "short", "passphrase_confirm": "short"}, "Type a passphrase of 12 characters at least."),
                       ({"passphrase": "a long passphrase", "passphrase_confirm": "another"}, texts.not_the_same("Passphrase")),
                       ({}, texts.required("Passphrase"))):
        refused = press(client, show(client, "/authorities/1"), "Download the Root Key", **typed)
        assert refused.status_code == 400 and refused.problems == {"passphrase": why} and refused.focus == "passphrase"
        assert "a long passphrase" not in refused.html
    page = show(client, "/authorities/1")
    sent = download(client, page, "rootkey", passphrase="a long passphrase", passphrase_confirm="a long passphrase")
    assert sent.status_code == 200 and sent.text.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert "attachment" in sent.headers["content-disposition"] and "a long passphrase" not in str(sent.headers)
    assert press(client, page, "Save", days="400").status == UPDATED  # the page is still there: its form still serves
    assert site.inventory.has_root_key(1)
    asked = press(client, show(client, "/authorities/1"), "Delete the Root Key")
    assert asked.status == [("warning", texts.delete_one("Root Key")), *authorities.KEY_LOST]
    done = press(client, asked, "Delete the Root Key")
    assert not site.inventory.has_root_key(1) and done.status == DELETED and "Root Key Backup" not in done.groups
    assert done.values["Root Key"] == "Not on this server"
    for which, count in (("root", 1), ("issuing", 1), ("chain", 2)):
        assert client.get(f"/ui/authorities/1/{which}.pem").text.count(PEM) == count
    assert client.get("/ui/authorities/1/key.pem").status_code == 404


def test_an_authority_made_elsewhere_is_checked(pages):
    client, site, _ = pages
    root, issuing, key, _root_key = authority("Example Issuing", "Example")
    other = authority("Other Issuing", "Example")
    page = save(client, "/authorities/new?how=import", name="Internal", root_pem=root, issuing_pem=issuing, issuing_key=other[2])
    assert page.status_code == 400 and "PRIVATE KEY" not in page.html and not site.inventory.authorities()
    assert page.status[0][1].endswith("Nothing was saved.") and NOT_KEPT in page.root.text
    assert page.values["Root Certificate"].strip() == root.strip()
    assert press(client, page, "Save", issuing_key=key).status[-1:] == ADDED
    assert save(client, "/authorities/1", days="400").status == UPDATED and site.inventory.authority(1).days == 400
    refused = save(client, "/authorities/1", days="99999")
    assert refused.problems == {"days": texts.out_of_range("Validity of Its Certificates", 1, ca.MAX_DAYS)}


def test_a_new_authority_says_every_mistake(pages):
    client, site, _ = pages
    page = save(client, "/authorities/new?how=create", name="Internal", root_name="", issuing_name="x", country="1")
    assert page.status_code == 400 and set(page.problems) == {"root-name", "country"} and page.focus == "root-name"
    assert not site.inventory.authorities()


def test_an_authority_in_use_is_not_deleted(pages):
    client, site, _ = pages
    ids = lab(site)
    root, issuing, key, root_key = authority("Example Issuing", "Example")
    id = site.inventory.add_authority(Authority("Internal", root, issuing, 825), key, root_key, "test")
    assert "No certificate has this authority" in show(client, f"/authorities/{id}").groups["Certificates"].text
    assert save(client, f"/certificates/{ids['tomcat']}", authority_id=str(id)).status == UPDATED
    assert site.inventory.certificate(ids["tomcat"]).authority_id == id
    assert "cucm-pub tomcat" in show(client, f"/authorities/{id}").groups["Certificates"].text
    refused = press(client, save(client, f"/authorities/{id}", "Delete"), "Delete")
    assert refused.status[0][0] == "error" and "Internal could not be deleted because it is in use." in refused.status[0][1]
    save(client, f"/certificates/{ids['tomcat']}", authority_id="0")
    assert site.inventory.certificate(ids["tomcat"]).authority_id is None
    deleted = press(client, save(client, f"/authorities/{id}", "Delete"), "Delete")
    assert deleted.status == DELETED and not site.inventory.authorities()


# ----- DNS accounts ----------------------------------------------------------------------------


def test_a_dns_account_is_added_tested_and_deleted(pages):
    client, site, _ = pages
    lab(site)
    kind, said = show(client, "/dns").status[-1]
    assert kind == "warning" and said.startswith("No account writes for cms.example.net, cucm-pub.example.net, exp-c.example.net:")
    page = press(client, press(client, show(client, "/dns/new"), "Next", provider="cloudflare"), "Save", name="Cloudflare",
                 p_token="example-token", domains="example.net\nexample.org")
    account, = site.inventory.dns_accounts()
    assert page.status == ADDED and page.toolbar == ["Save", "Delete", "Test", "Add New"]
    assert account.domains == ("example.net", "example.org") and "example-token" not in page.html
    assert not any("No account writes for" in said for _kind, said in show(client, "/dns").status)
    page = save(client, "/dns/1", "Test")
    assert ("info", "example.net: held by this account, in the zone example.net.") in page.status
    assert ("error", "example.org: no zone of this account holds it.") in page.status
    assert save(client, "/dns/1").status == [("info", texts.NO_CHANGE)]
    assert save(client, "/dns/1", name="Main").status == UPDATED
    assert site.inventory.dns_account(1).name == "Main"
    assert site.inventory.dns_secret(1, "token") == "example-token"
    assert save(client, "/dns/1", p_token="other-token").status == UPDATED
    assert site.inventory.dns_secret(1, "token") == "other-token"
    asked = save(client, "/dns/1", "Delete")
    assert asked.status == [("warning", texts.delete_one("DNS Account")), *dnsaccounts.LOST]
    done = press(client, asked, "Delete")
    assert ("info", texts.DELETED) in done.status and not site.inventory.dns_accounts()
    assert "No account writes for" in str(done.status)


def test_a_refused_dns_account_loses_its_token_and_says_so(pages):
    client, site, _ = pages
    page = save(client, "/dns/new?provider=cloudflare", name="Cloudflare", p_token="example-token", domains="not a domain")
    assert page.status_code == 400 and set(page.problems) == {"domains"} and "example-token" not in page.html
    assert NOT_KEPT in page.root.text and page.values["Name"] == "Cloudflare" and not site.inventory.dns_accounts()
    assert "An API token with the permissions" in page.root.text  # still said, next to it
    page = save(client, "/dns/new?provider=cloudflare", name="Cloudflare", domains="example.net")
    assert page.problems == {"p-token": texts.required("API Token")}
    page = save(client, "/dns/new?provider=cloudflare", name="Cloudflare", domains="example.net", p_token="two words")
    assert page.status_code == 400 and set(page.problems) == {"p-token"}


def test_the_dns_accounts_are_deleted_together(pages):
    client, site, _ = pages
    for name, domain in (("One", "example.net"), ("Two", "example.org")):
        save(client, "/dns/new?provider=digitalocean", name=name, p_token="t", domains=domain)
    assert [row[0] for row in show(client, "/dns", field="domains", op="contains", q=".org").rows] == ["Two"]
    asked = press(client, show(client, "/dns", q=""), "Delete Selected",
                  tick=[dnsaccounts.key_of(a) for a in site.inventory.dns_accounts()])
    assert asked.status == [("warning", texts.delete_several("DNS Accounts")), *dnsaccounts.ALL_LOST]
    assert ("info", texts.records_deleted(2)) in press(client, asked, "Delete").status and not site.inventory.dns_accounts()


# ----- trusted authorities ---------------------------------------------------------------------


def test_the_trust_stores_show_what_they_lack_and_follow_the_rules(pages):
    client, site, admin = pages
    lab(site)
    old = from_pem(authority("Old Issuing", "Example")[0])[0]
    site.box("cucm-pub").stores["tomcat"] = [old]
    press(client, show(client, "/trust"), "Read Again")
    wait(client, site)
    page = show(client, "/trust")
    assert "Lacks" in page.groups["Trust Stores"].text and "Old Issuing Root" in [row[0] for row in page.rows]
    assert page.toolbar == page.bottom == ["Add New", "Update Trust Stores", "Read Again"]
    saved = save(client, f"/trust/{old.sha256}", rule="remove", note="replaced")
    assert saved.title == "Trusted Authorities" and saved.status == ADDED
    assert saved.rows[0][0] == "Old Issuing Root" and saved.rows[0][5].startswith("Remove")  # those with a rule come first
    (_cert, action, note, _at, by), = site.inventory.trusted_cas()
    assert (action, note, by) == ("remove", "replaced", "bjones")
    assert save(client, f"/trust/{old.sha256}").status == [("info", texts.NO_CHANGE)]
    assert save(client, f"/trust/{old.sha256}", note="retired").status == UPDATED
    asked = press(client, show(client, "/trust"), "Update Trust Stores")
    assert asked.status == [("warning", runs.UPDATE_STORES)] and asked.toolbar == ["Update", "Cancel"]
    assert "to remove from cucm-pub (tomcat-trust)" in asked.groups["What Changes"].text
    assert press(client, asked, "Cancel").title == "Trusted Authorities"
    press(client, press(client, show(client, "/trust"), "Update Trust Stores"), "Update")
    wait(client, site)
    assert old.sha256 not in {c.sha256 for c in site.box("cucm-pub").stores["tomcat"]}


def test_a_rule_is_forgotten_after_a_question(pages):
    client, site, _ = pages
    mine = from_pem(authority("Partner Issuing", "Partner")[0])[0]
    assert save(client, "/trust/new", pem=mine.pem).status == ADDED
    page = show(client, f"/trust/{mine.sha256}")
    assert page.toolbar == ["Save", "Forget the Rule", "Add New"] and page.values["Rule"].startswith("Kept everywhere, set on ")
    asked = press(client, page, "Forget the Rule")
    assert asked.status == [("warning", authorities.FORGET)] and site.inventory.trusted_cas()
    assert asked.values["On Every Server"] == "Keep"
    site.inventory.set_trusted_ca(mine, "remove", "retired", "carol")  # not the rule of the question
    changed = press(client, asked, "Forget the Rule")
    assert changed.status_code == 409 and changed.status == [("error", texts.changed_meanwhile("This rule", "carol"))]
    assert site.inventory.trusted_cas()
    asked = press(client, changed, "Forget the Rule")
    assert press(client, asked, "Forget the Rule").status == DELETED and not site.inventory.trusted_cas()
    assert show(client, f"/trust/{mine.sha256}").status_code == 404  # in no trust store, and without a rule


def test_an_authority_is_pasted_and_ciscos_own_are_never_removed(pages):
    client, site, _ = pages
    mine = authority("Partner Issuing", "Partner")[0]
    assert save(client, "/trust/new", pem=mine).status == ADDED
    assert [a for _c, a, *_ in site.inventory.trusted_cas()] == ["keep"]
    cisco = authority("Cisco Manufacturing CA", "Cisco Systems")[0]
    refused = save(client, "/trust/new", pem=cisco, rule="remove", note="mine")
    assert refused.status_code == 400 and refused.status == [("error", authorities.CISCOS_OWN)]
    assert refused.values["Note"] == "mine" and refused.values["On Every Server"] == "Remove"
    leaf = public_certificate("cucm-pub.example.net").pem
    assert save(client, "/trust/new", pem=leaf).status == [("error", authorities.NOT_AN_AUTHORITY)]
    assert set(save(client, "/trust/new", pem="nothing").problems) == {"pem"}
    assert set(save(client, "/trust/new", pem=f"{mine}\n{cisco}").problems) == {"pem"}
    assert len(site.inventory.trusted_cas()) == 1


def test_a_rule_saved_over_another_admins_is_refused(pages):
    client, site, _ = pages
    mine = from_pem(authority("Partner Issuing", "Partner")[0])[0]
    save(client, "/trust/new", pem=mine.pem)
    page = show(client, f"/trust/{mine.sha256}")
    site.inventory.set_trusted_ca(mine, "remove", "retired", "carol")
    refused = press(client, page, "Save", note="Mine")
    assert refused.status_code == 409 and refused.status == [("error", texts.changed_meanwhile("This rule", "carol"))]
    assert [note for _c, _a, note, *_ in site.inventory.trusted_cas()] == ["retired"]
