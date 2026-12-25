"""Settings set on the config page (kept in the database; config.toml holds only the bootstrap ones), cisco-apps' (the time
zone, CUCM), CUCM's own certificate given to it, and the service's health."""

from __future__ import annotations

import asyncio
import logging

import pytest
from ciscoapps_client import Settings
from ciscoapps_client.testing import PUBLISHER, FakeCiscoApps

from ciscoclm import cli
from ciscoclm import config as config_mod
from ciscoclm import server as server_module
from ciscoclm.config import BOOTSTRAP, PAGE_SETTINGS, ConfigError
from ciscoclm.inventory import IN_SERVICE, INSTALLED, ISSUED, Inventory, Issued
from ciscoclm.server import State, kept_settings
from ciscoclm.store import Store, StoreError
from tests.fakenet import Site, public_certificate
from tests.test_cli import EXAMPLE, config_file


def test_the_page_settings_and_the_bootstrap_ones_do_not_overlap():
    assert not set(PAGE_SETTINGS) & set(BOOTSTRAP)
    assert set(BOOTSTRAP) == {"database.path", "web.listen_socket", "web.listen_host", "web.listen_port",
                              "web.trusted_proxies", "web.admin_base_url"}
    assert {key.split(".")[0] for key in PAGE_SETTINGS} == {"renewal", "acme", "notify"}


def test_settings_come_from_the_database_and_say_where_they_come_from(tmp_path):
    path = config_file(tmp_path)
    cfg = config_mod.load(path, {"renewal.time": "22:05"})
    assert cfg.renewal.time == "22:05" and cfg.origins["renewal.time"] == "database"
    assert cfg.renewal.days_before == 30 and cfg.origins["renewal.days_before"] == "default"
    with pytest.raises(ConfigError, match="renewal.time"):  # validated as at start
        config_mod.load(path, {"renewal.time": "25:00"})
    with pytest.raises(ConfigError, match="may not set: database.path"):  # bootstrap settings stay in the file
        config_mod.load(path, {"database.path": "/tmp/x"})


def test_the_store_keeps_settings_and_secrets_together(tmp_path):
    store = Store(tmp_path / "cisco-clm.db")
    try:
        store.set_settings({"renewal.time": "22:05", "notify.recipients": ["a@example.net"]}, by="bjones",
                           secrets={"smtp_password": "pw"})
        assert store.settings() == {"renewal.time": "22:05", "notify.recipients": ["a@example.net"]}
        assert store.secret("smtp_password") == "pw" and store.setting_info()["renewal.time"][1] == "bjones"
        store.set_settings({"renewal.time": None})  # back to the default
        assert "renewal.time" not in store.settings()
        with pytest.raises(StoreError):
            store.set_settings({}, secrets={"smtp_password": ""})
    finally:
        store.close()


def test_the_effective_configuration_reads_the_database(tmp_path):
    path = config_file(tmp_path)
    assert cli.effective_config(path).renewal.days_before == 30  # no database yet: the defaults
    store = Store(tmp_path / "cisco-clm.db")
    store.set_settings({"renewal.days_before": 20})
    store.close()
    cfg = cli.effective_config(path)
    assert cfg.renewal.days_before == 20 and cfg.origins["renewal.days_before"] == "database"


def test_the_example_configuration_still_loads():
    cfg = config_mod.load(EXAMPLE)  # the bootstrap settings only
    assert all(cfg.origins[k] == "default" for k in PAGE_SETTINGS) and cfg.notes == () and cfg.timezone == ""


# ----- cisco-apps' settings --------------------------------------------------------------


@pytest.fixture
def fake():
    return FakeCiscoApps("cisco-clm", timezone="Europe/Paris")


@pytest.fixture
def state(tmp_path, fake):
    state = State(config_mod.load(config_file(tmp_path)), store=Store(tmp_path / "cisco-clm.db"), apps=fake.client())
    yield state
    state.store.close()


async def until(condition):
    async with asyncio.timeout(10):
        while not condition():
            await asyncio.sleep(0.01)


def running(state, work):
    """`work`, an async function, while the service's jobs run."""
    async def go():
        jobs = asyncio.create_task(state.run())
        try:
            await work()
        finally:
            jobs.cancel()
            await asyncio.gather(jobs, return_exceptions=True)

    asyncio.run(go())


def test_the_time_zone_is_cisco_apps_and_a_change_applies_to_the_next_run(state, fake, tmp_path):
    assert state.current().timezone == ""  # not answered yet: the server's

    async def work():
        await until(lambda: state.shared.ready)
        assert state.current().timezone == "Europe/Paris" and state.shared.publisher == PUBLISHER
        fake.timezone, fake.version = "Asia/Tokyo", fake.version + 1
        await state.apps.session(fake.log_in())  # a page is opened: the change is noticed at once
        await until(lambda: state.current().timezone == "Asia/Tokyo")

    running(state, work)
    state.store.set_settings({"renewal.time": "22:05"})  # and Cisco CLM's own settings, saved meanwhile
    assert (state.current().renewal.time, state.current().timezone) == ("22:05", "Asia/Tokyo")


def test_a_start_without_cisco_apps_takes_the_settings_it_last_gave(state, fake):
    asyncio.run(state.take_settings(Settings(version=4, publisher=PUBLISHER, timezone="Europe/Paris")))
    fake.down = True
    again = State(state.cfg, store=state.store, apps=fake.client())
    assert again.current().timezone == "Europe/Paris" and again.shared.publisher == PUBLISHER
    assert again.shared.password == ""  # Cisco CLM has no right to it
    state.store.keep_shared_settings("{not json")  # changed by hand: asked again, no failed start
    assert kept_settings(state.store) == Settings()


def test_the_health_is_the_logins_and_the_runs(state, fake):
    assert state.health()["ready"] is False and state.health()["login (cisco-apps)"] == "not asked yet"

    async def work():
        await until(lambda: state.health()["ready"])
        assert state.health() == {"ready": True, "login (cisco-apps)": "answers", "run in progress": False, "last run": None}
        fake.down = True
        with pytest.raises(Exception, match="does not answer"):
            await state.apps.settings()
        assert state.health()["ready"] is False and state.health()["login (cisco-apps)"] == "does not answer"

    running(state, work)


# ----- CUCM's own certificate ---------------------------------------------------------------


def issue(site, id, server_id, cert, state=IN_SERVICE):
    return site.inventory.add_issued(Issued("", id, server_id, "x", "le", ("cucm-pub.example.test",), cert.pem, "", state))


@pytest.fixture
def lab(state):
    """A Unified CM and an Expressway, in the service's own database."""
    site = Site.__new__(Site)
    from tests.fakenet import Net

    site.net, site.store, site.inventory = Net(), state.store, Inventory(state.store)
    return site


def test_the_tomcat_certificate_installed_on_cucm_is_given_to_cisco_apps(state, fake, lab, monkeypatch):
    monkeypatch.setattr(server_module, "RETRY_SECONDS", 0.05)
    pub, exp = lab.server("cucm-pub", "cucm"), lab.server("exp-c", "expressway-c")
    tomcat = lab.certificate(pub)
    first, second, other = (public_certificate("cucm-pub.example.test", days=d) for d in (60, 90, 70))
    issue(lab, tomcat, pub, first)
    issue(lab, lab.certificate(pub, "CallManager"), pub, other)  # not what the CUCM pages and AXL present
    issue(lab, lab.certificate(exp, "server"), exp, other)
    fake.down = True

    async def work():
        await asyncio.sleep(0.2)
        assert fake.certificates == []  # cisco-apps does not run: the service goes on, and tries again
        fake.down = False
        await until(lambda: fake.certificates)
        assert fake.certificates == [first.pem]  # installed before the service started
        # A run installs a new one: given at once, before CUCM's Tomcat restarts and presents it.
        row = issue(lab, tomcat, pub, second, ISSUED)
        await asyncio.sleep(0.1)
        assert len(fake.certificates) == 1  # signed only: CUCM does not have it
        lab.inventory.set_issued_state(row, INSTALLED)
        state.engine.on_installed(lab.inventory.server(pub), lab.inventory.certificate(tomcat), second)
        await until(lambda: len(fake.certificates) == 2)
        state.engine.on_installed(lab.inventory.server(pub), lab.inventory.certificate(tomcat), second)
        await asyncio.sleep(0.1)
        assert fake.certificates == [first.pem, second.pem]  # each one once

    asyncio.run(state.take_settings(Settings(version=0, publisher=PUBLISHER)))
    running(state, work)


def test_a_certificate_cisco_apps_forgot_is_given_again(state, fake, lab):
    """Another certificate saved on Cisco Apps Administration: the renewed ones are forgotten there, and CUCM presents one
    of them as soon as its Tomcat has restarted."""
    pub = lab.server("cucm-pub", "cucm")
    leaf = public_certificate("cucm-pub.example.test", days=60)
    issue(lab, lab.certificate(pub), pub, leaf)

    async def go():
        for changes, given in (({}, 1), ({"renewed_pem": leaf.pem}, 1), ({"axl_version": "14.0"}, 1),
                               ({"ca_pem": leaf.pem, "renewed_pem": ""}, 2), ({"renewed_pem": leaf.pem}, 2)):
            fake.set_cucm(**changes)
            await state.take_settings(await state.apps.settings())
            assert await state.give_certificates() and await state.give_certificates()
            assert len(fake.certificates) == given, changes

    asyncio.run(go())


def test_a_certificate_cisco_apps_does_not_need_is_said_once(state, fake, lab, caplog):
    caplog.set_level(logging.INFO)
    fake.refuses_certificate = "This certificate does not name the publisher."
    sub = lab.server("cucm-sub", "cucm")
    issue(lab, lab.certificate(sub), sub, public_certificate("cucm-sub.example.test", days=60))

    async def go():
        assert await state.give_certificates()  # CUCM is not set up in cisco-apps yet: nothing to say
        await state.take_settings(await state.apps.settings())
        assert await state.give_certificates() and await state.give_certificates()

    asyncio.run(go())
    said = [r.getMessage() for r in caplog.records if "does not need the certificate" in r.getMessage()]
    assert said == ["cisco-apps does not need the certificate installed on cucm-sub: This certificate does not name the "
                    "publisher."]
