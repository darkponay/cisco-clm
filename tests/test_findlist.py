"""The lists of the pages: their columns, what sorts them and what is searched in them. How every list works (the pages, "Rows
per Page", the memory of the session, the rows that are ticked) is tested with the library, in cisco-apps. "Delete Selected",
and the lists of certificates, authorities and runs: tests/test_pages.py."""

from __future__ import annotations

import pytest

from ciscoclm.inventory import Certificate, Inventory, Server
from tests.test_web import BASE, ORIGIN, csrf_of, login, show, web  # noqa: F401 (the fixture)

LISTS = {
    "/servers": ("Find and List Servers", "Server", ["name", "host", "kind", "description"]),
    "/certificates": ("Find and List Certificates", "Certificate", ["name", "server", "service", "issuer", "status"]),
    "/authorities": ("Find and List Certificate Authorities", "Certificate Authority", ["name", "root", "issuing"]),
    "/dns": ("Find and List DNS Accounts", "DNS Account", ["name", "provider", "domains"]),
    "/trust": ("Trusted Authorities", "Authority", ["name", "issuer", "held", "rule"]),
    "/runs": ("Find and List Runs", "Run", ["kind", "scope", "by", "outcome"]),
}


def servers(state, *names, kind="cucm"):
    """Servers with these names, their addresses in this order."""
    inventory = Inventory(state.store)
    start = len(inventory.servers())
    for i, name in enumerate(names, start):
        inventory.save_server(Server(name=name, kind=kind, host=f"host{i:02}.example.net", username="admin"), "test")


def shown(page):
    """The names in the list, from top to bottom."""
    return [row[0] for row in page.rows]


@pytest.mark.parametrize("path", LISTS)
def test_every_list_can_be_searched(web, path):  # noqa: F811
    client, *_ = web
    login(client)
    title, object, keys = LISTS[path]
    page = show(client, path)
    assert page.title == title and f"Find {object} where" in page.root.text
    assert [o.attrs["value"] for o in page.root.first("select", id="searchField0").all("option")] == keys
    for key in keys:
        assert show(client, path, field=key, op="contains", q="x").status[0] == ("info", "0 records found"), key


def test_the_columns_of_the_servers(web):  # noqa: F811
    client, state, *_ = web
    servers(state, "cucm-pub")
    Inventory(state.store).save_certificate(
        Certificate("cucm-pub tomcat", 1, "tomcat", common_name="host00.example.net", trust_services=("tomcat",)), "test")
    login(client)
    page = show(client, "/servers")
    assert page.headings == ["Name", "Product", "Address", "Description", "Certificates", "State"]
    assert page.rows == [["cucm-pub", "Cisco Unified CM", "host00.example.net", "", "1", "To set: password, SSH host key"]]
    assert page.link("cucm-pub") == f"{BASE}/servers/1"


def test_a_header_sorts_up_then_down(web):  # noqa: F811
    client, state, *_ = web
    servers(state, "Bravo", "alpha", "Charlie")
    login(client)
    assert shown(show(client, "/servers")) == ["alpha", "Bravo", "Charlie"]  # by name, without case
    assert shown(show(client, "/servers", sort="name", dir="desc")) == ["Charlie", "Bravo", "alpha"]
    assert shown(show(client, "/servers", sort="host", dir="asc")) == ["Bravo", "alpha", "Charlie"]  # host00, 01, 02
    assert shown(show(client, "/servers", sort="host", dir="desc")) == ["Charlie", "alpha", "Bravo"]
    assert shown(show(client, "/servers", sort="nope", dir="sideways")) == ["alpha", "Bravo", "Charlie"]  # unknown


def test_the_servers_sort_by_any_column(web):  # noqa: F811
    client, state, *_ = web
    servers(state, "one", "two")
    login(client)
    for column in ("name", "kind", "host", "description", "certificates", "state"):
        page = show(client, "/servers", sort=column, dir="asc")
        assert len(page.root.all("th", aria_sort="ascending")) == 1 or page.root.first(id="sortId"), column
        assert f"sort={column}&dir=desc" in page.root.first(id="sortId").attrs["href"] and len(shown(page)) == 2, column


def test_the_servers_can_be_searched(web):  # noqa: F811
    client, state, *_ = web
    servers(state, "cucm-pub", "cucm-sub", "unity")
    servers(state, "exp-c", kind="expressway-c")
    login(client)

    def found(**params):
        return shown(show(client, "/servers", **params))

    assert found() == ["cucm-pub", "cucm-sub", "exp-c", "unity"]
    assert found(field="name", op="begins", q="CUCM") == ["cucm-pub", "cucm-sub"]
    assert found(field="host", op="contains", q="host02") == ["unity"]
    assert found(field="description", op="empty") == ["cucm-pub", "cucm-sub", "exp-c", "unity"]
    assert found(field="kind", op="contains", q="expressway") == ["exp-c"]
    assert found(field="name", op="notempty", sort="name", dir="desc") == ["unity", "exp-c", "cucm-sub", "cucm-pub"]
    assert "No record matches the search." in show(client, "/servers", field="name", op="begins", q="zzz").empty


def test_the_last_search_is_kept_for_the_session(web):  # noqa: F811
    client, state, _, admin = web
    servers(state, "Bravo", "alpha", "Charlie")
    login(client)
    assert shown(show(client, "/servers", field="name", op="begins", q="b", sort="name", dir="desc", rows="25")) == ["Bravo"]
    again = show(client, "/servers")  # opened again from the menu, or by "Back To Find/List": as last seen
    assert shown(again) == ["Bravo"] and again.root.first(id="searchString0").attrs["value"] == "b"
    assert client.get("/ui/go", params={"to": "servers"}).headers["location"] == f"{BASE}/servers"
    cleared = client.get(again.link("Clear Filter").replace(BASE, "/ui"))  # the whole list, in the same order; kept so
    assert cleared.status_code == 200 and shown(show(client, "/servers")) == ["Charlie", "Bravo", "alpha"]
    client.post("/ui/logout", data={"csrf": csrf_of(admin)}, headers=ORIGIN)
    login(client)
    assert shown(show(client, "/servers")) == ["alpha", "Bravo", "Charlie"]  # a new session starts afresh


def test_the_required_note_only_where_a_field_is_required(web):  # noqa: F811
    client, *_ = web
    login(client)
    note = "- indicates required item."
    assert note in show(client, "/servers/new", kind="cucm").root.text  # a server's name and address are required
    assert note in show(client, "/settings/notify").root.text  # the mail server's port
    for path in ("/servers", "/runs", "/about"):  # nothing to type
        assert note not in show(client, path).root.text, path
