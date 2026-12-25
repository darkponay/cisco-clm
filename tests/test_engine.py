"""The renewal runs, on servers in memory (fakenet.py)."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from ciscoclm import config, history, notify
from ciscoclm.certinfo import from_pem
from ciscoclm.dns.lookup import Caa
from ciscoclm.engine import Busy, Engine, lacking, seen_outside, wanted_authorities
from ciscoclm.inventory import IN_SERVICE, INSTALLED, ISSUED, Authority, Certificate, DnsAccount
from tests.fakenet import FakeClients, Site, authority, public, public_certificate

SETTINGS = {"acme.terms_agreed": True}


@pytest.fixture
def site(tmp_path):
    site = Site(tmp_path / "clm.db")
    site.store._db.execute("PRAGMA synchronous = OFF")  # nothing to keep: faster
    site.settings = dict(SETTINGS)
    site.sent = []

    async def no_wait(_seconds):
        await asyncio.sleep(0)

    def current():
        return replace(config.parse({}, Path("config.toml"), site.settings), timezone="Europe/Paris")

    site.engine = Engine(site.store, current, clients=FakeClients(site.net), sleep=no_wait,
                         send=lambda cfg, password, message: site.sent.append(message))
    yield site
    site.store.close()


def run(site, kind=history.RENEWAL, mode=history.NORMAL, certificates=None):
    """A whole run; returns (the run, its events)."""
    async def go():
        id = site.engine.start(kind, mode, certificates, by="alice")
        await site.engine.wait()
        return id

    site.net.log.clear()
    id = asyncio.run(go())
    done = site.engine.history.run(id)
    assert not done.running
    return done, site.engine.history.events(id)


def authority_of(name):
    """An internal authority called "<name> Issuing", its root "<name> Issuing Root"."""
    return authority(f"{name} Issuing", "Example")


def results(done):
    return {subject: action for subject, action, _detail in done.results}


def texts(events, *levels):
    return [e.text for e in events if e.level in (levels or ("info", "ok", "warning", "error"))]


# ----- Cisco Unified OS ---------------------------------------------------------------------


def test_a_certificate_about_to_expire_is_renewed_in_the_right_order(site):
    site.certificate(site.server("cucm", "cucm"), restart_services=("Cisco Tomcat",))
    done, events = run(site)
    assert done.outcome == history.SUCCESS, texts(events)
    assert results(done) == {"cucm tomcat": history.RENEWED}
    host = "cucm.example.net: "
    steps = [line.removeprefix(host) for line in site.net.log]
    order = ["add trust tomcat", "read tomcat", "request tomcat this-server", "acme: obtain from production",
             "install tomcat", "discard tomcat", "restart Cisco Tomcat"]
    assert [s for s in steps if s in order][:1] == ["add trust tomcat"]
    assert [steps.index(s) for s in order] == sorted(steps.index(s) for s in order)
    new = site.box("cucm").installed["tomcat"]
    assert new.days_left >= 88 and site.box("cucm").presented == new
    assert site.inventory.issued()[0].state == IN_SERVICE
    assert not site.box("cucm").requests


def test_a_valid_certificate_is_left_alone(site):
    cert = public_certificate("cucm.example.net")
    site.certificate(site.server("cucm", "cucm", cert), restart_services=("Cisco Tomcat",))
    done, _events = run(site)
    assert done.outcome == history.SUCCESS and results(done) == {"cucm tomcat": history.VALID}
    assert not [line for line in site.net.log if "request" in line or "restart" in line or "acme" in line]


def test_days_before_of_the_certificate_wins_over_the_general_setting(site):
    server = site.server("cucm", "cucm", public_certificate("cucm.example.net", days=40))
    site.certificate(server, restart_services=("Cisco Tomcat",))
    assert results(run(site)[0]) == {"cucm tomcat": history.VALID}
    cert = site.inventory.certificates()[0]
    site.inventory.save_certificate(replace(cert, days_before=60), "test")
    assert results(run(site)[0]) == {"cucm tomcat": history.RENEWED}


def test_a_name_added_makes_it_due_once_only(site):
    server = site.server("cucm", "cucm")
    site.certificate(server, restart_services=("Cisco Tomcat",))
    assert results(run(site)[0]) == {"cucm tomcat": history.RENEWED}
    cert = site.inventory.certificates()[0]
    site.store._db.execute("UPDATE issued SET at = ?", ((datetime.now(UTC) - timedelta(hours=1)).isoformat(timespec="seconds"),))
    site.inventory.save_certificate(replace(cert, names=("im.example.net",)), "test")
    assert results(run(site)[0]) == {"cucm tomcat": history.RENEWED}
    # The server leaves the name out of its certificate afterwards: not renewed every day for that.
    site.box("cucm").installed["tomcat"] = site.box("cucm").presented = public_certificate("cucm.example.net")
    assert results(run(site)[0]) == {"cucm tomcat": history.VALID}


def test_the_common_name_is_one_of_its_names():
    """The certificate CUCM gets for CallManager may have no alternative name at all."""
    bare = replace(public_certificate("cucm.example.net"), names=(), subject="O=Example, CN=CUCM.example.net")
    cert = Certificate("CallManager", 1, "CallManager", "cucm.example.net")
    assert lacking(cert, bare) == []
    assert lacking(replace(cert, names=("example.net",)), bare) == ["example.net"]


def test_a_certificate_made_elsewhere_is_not_renewed_for_its_names(site):
    """CallManager's may have a common name only: renewing it restarts the service, and every phone with it."""
    server = site.server("cucm", "cucm", public_certificate("cucm.example.net"))
    site.certificate(server, "CallManager", names=("example.net",), restart_services=("Cisco CallManager",))
    done, events = run(site)
    assert results(done) == {"cucm CallManager": history.VALID}
    assert any("without the name example.net" in text for text in texts(events, "ok"))
    assert results(run(site, history.CHECK)[0]) == {"cucm CallManager": history.VALID}


def test_an_unreadable_server_is_a_failure_never_a_renewal(site):
    site.certificate(site.server("cucm", "cucm"), restart_services=("Cisco Tomcat",))
    site.box("cucm").fails = {"read"}
    done, _events = run(site)
    assert done.outcome == history.FAILURE and results(done) == {"cucm tomcat": history.FAILED}
    assert not [line for line in site.net.log if "request" in line or "acme" in line]
    assert "read failed" in site.inventory.states()[1].problem


def test_a_refused_password_is_sent_once_a_run(site):
    server = site.server("cucm", "cucm")
    for service in ("tomcat", "CallManager", "CAPF"):
        site.certificate(server, service)
    site.box("cucm").refuses = True
    done, _events = run(site)
    assert done.outcome == history.FAILURE and len(results(done)) == 3
    assert len(site.net.log) == 1


def test_one_failure_does_not_stop_the_others(site):
    site.certificate(site.server("cucm-a", "cucm"))
    site.certificate(site.server("cucm-b", "cucm"), restart_services=("Cisco Tomcat",))
    site.box("cucm-a").fails = {"request"}
    done, _events = run(site)
    assert results(done) == {"cucm-a tomcat": history.FAILED, "cucm-b tomcat": history.RENEWED}


def test_an_upload_that_answers_an_error_but_was_done_counts(site):
    site.certificate(site.server("cucm", "cucm"), restart_services=("Cisco Tomcat",))
    site.box("cucm").fails = {"install, late"}
    done, events = run(site)
    assert results(done) == {"cucm tomcat": history.RENEWED}, texts(events)


def test_a_certificate_signed_but_not_installed_is_used_by_the_next_run(site):
    site.certificate(site.server("cucm", "cucm"), restart_services=("Cisco Tomcat",))
    site.box("cucm").fails = {"install"}
    assert run(site)[0].outcome == history.FAILURE
    assert site.inventory.issued()[0].state == ISSUED
    site.box("cucm").fails = set()
    done, _events = run(site)
    assert results(done) == {"cucm tomcat": history.RENEWED}
    assert not [line for line in site.net.log if "acme" in line or "request" in line]
    assert len(site.inventory.issued()) == 1


def test_a_failed_restart_is_a_failure_and_is_tried_again(site):
    site.certificate(site.server("cucm", "cucm"), restart_services=("Cisco Tomcat",))
    site.box("cucm").fails = {"restart"}
    done, _events = run(site)
    assert done.outcome == history.FAILURE and results(done) == {"cucm tomcat": history.FAILED}
    assert site.inventory.issued()[0].state == INSTALLED
    site.box("cucm").fails = set()
    done, _events = run(site)
    assert results(done) == {"cucm tomcat": history.RENEWED}
    assert "cucm.example.net: restart Cisco Tomcat" in site.net.log and not [x for x in site.net.log if "acme" in x]


def test_without_restart_it_is_installed_and_says_so(site):
    site.certificate(site.server("cucm", "cucm"), restart=False, restart_services=("Cisco Tomcat",))
    done, events = run(site)
    assert done.outcome == history.WARNING and results(done) == {"cucm tomcat": history.STAGED}
    assert any("Cisco Tomcat" in t for t in texts(events, "warning"))
    assert not [line for line in site.net.log if "restart" in line]
    assert results(run(site)[0]) == {"cucm tomcat": history.STAGED}  # still said the next day


def test_a_feature_service_restarts_through_serviceability(site):
    site.certificate(site.server("cucm", "cucm", app_username="ccmadmin"), "CallManager", restart_services=("Cisco CallManager",))
    site.box("cucm").feature = {"Cisco CallManager"}
    done, _events = run(site)
    assert results(done) == {"cucm CallManager": history.RENEWED}
    assert "cucm.example.net: serviceability Cisco CallManager" in site.net.log


def test_multi_server_restarts_the_publisher_first_then_the_others(site):
    pub, sub = site.server("pub", "cucm"), site.server("sub", "cucm")
    site.certificate(pub, distribution="multi-server", restart_servers=(sub,), restart_services=("Cisco Tomcat",))

    original = FakeClients.shell

    def shell(self, server):  # the publisher gave its certificate to the other server
        site.box("sub").installed["tomcat"] = site.box("pub").installed["tomcat"]
        return original(self, server)

    site.engine.clients = type("Clients", (FakeClients,), {"shell": shell})(site.net)
    done, events = run(site)
    assert results(done) == {"pub tomcat": history.RENEWED}, texts(events)
    assert [line for line in site.net.log if "restart" in line] == [
        "pub.example.net: restart Cisco Tomcat", "sub.example.net: restart Cisco Tomcat"]


def test_multi_server_stops_before_the_request_when_a_peer_presents_an_expired_certificate(site):
    pub, sub = site.server("pub", "cucm"), site.server("sub", "cucm")
    site.box("sub").presented = replace(site.box("sub").presented, not_after="2020-01-01T00:00:00+00:00")
    site.certificate(pub, distribution="multi-server", restart_servers=(sub,))
    done, events = run(site)
    assert done.outcome == history.FAILURE and "expired web certificate" in texts(events, "error")[0]
    assert not [line for line in site.net.log if "request" in line]


# ----- Let's Encrypt -------------------------------------------------------------------------


def test_the_agreement_is_needed(site):
    site.settings["acme.terms_agreed"] = False
    site.certificate(site.server("cucm", "cucm"))
    done, events = run(site)
    assert done.outcome == history.FAILURE and "subscriber agreement" in texts(events, "error")[0]


def test_a_caa_record_for_another_account_stops_before_the_order(site):
    site.net.caa = [Caa(0, "issue", "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/2")]
    site.certificate(site.server("cucm", "cucm"))
    done, events = run(site)
    said = texts(events, "error")[0]
    assert 'CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1"' in said
    assert not [line for line in site.net.log if "obtain" in line]


@pytest.mark.parametrize("mode", [history.NORMAL, history.TEST])
def test_an_internal_dns_stops_before_the_order(site, mode):
    site.net.inside = "example.net"
    site.certificate(site.server("cucm", "cucm"))
    done, events = run(site, mode=mode)
    assert done.outcome == history.FAILURE and "Set public DNS servers" in texts(events, "error")[0]
    assert not [line for line in site.net.log if "obtain" in line or "validate" in line]


def test_a_dns_server_of_ones_own_may_be_internal():
    own = DnsAccount("Own", "rfc2136", {}, ("lab.example.net",), id=1)
    other = DnsAccount("Other", "cloudflare", {}, ("example.net",), id=2)
    assert seen_outside(["a.lab.example.net", "*.lab.example.net", "b.example.net", "c.example.org"], [own, other]) == [
        "b.example.net", "c.example.org"]


def test_the_weekly_limit_is_never_reached(site):
    server = site.server("cucm", "cucm")
    id = site.certificate(server, restart_services=("Cisco Tomcat",))
    for _ in range(5):
        assert run(site, mode=history.FORCE, certificates=[id])[0].outcome == history.SUCCESS
    done, events = run(site, mode=history.FORCE, certificates=[id])
    assert done.outcome == history.FAILURE and "at most 5 certificates a week" in texts(events, "error")[0]
    assert not [line for line in site.net.log if "acme" in line]


def test_a_public_failure_does_not_stop_an_internal_certificate(site):
    root, issuing, key, root_key = authority_of("Example")
    authority = site.inventory.add_authority(Authority("Example CA", root, issuing, 825), key, root_key, "test")
    site.certificate(site.server("cucm-a", "cucm"))
    site.certificate(site.server("cucm-b", "cucm"), authority_id=authority, restart_services=("Cisco Tomcat",))
    site.net.acme_fails = "Let's Encrypt is down"
    done, _events = run(site)
    assert results(done) == {"cucm-a tomcat": history.FAILED, "cucm-b tomcat": history.RENEWED}
    new = site.box("cucm-b").installed["tomcat"]
    assert new.issuer_name == "Example Issuing" and new.days_left in (823, 824, 825)
    held = {c.common_name for c in site.box("cucm-b").stores["tomcat"]}
    assert held >= {"Example Issuing Root", "Example Issuing"}


def test_the_staging_service_never_installs_anything(site):
    site.settings["acme.directory"] = "staging"
    site.certificate(site.server("cucm", "cucm"), restart_services=("Cisco Tomcat",))
    done, events = run(site)
    assert done.outcome == history.WARNING and results(done) == {"cucm tomcat": history.TESTED}, texts(events)
    assert "acme: obtain from staging" in site.net.log
    assert not [line for line in site.net.log if "install" in line or "restart" in line]
    assert not site.box("cucm").requests and not site.inventory.issued()


def test_a_test_changes_nothing_and_keeps_a_pending_request(site):
    id = site.certificate(site.server("cucm", "cucm"))
    done, _events = run(site, mode=history.TEST, certificates=[id])
    assert done.outcome == history.SUCCESS and results(done) == {"cucm tomcat": history.TESTED}
    assert not [line for line in site.net.log if "install" in line or "restart" in line or "add" in line]
    assert not site.box("cucm").requests
    from tests.fakenet import request
    mine = site.box("cucm").requests["tomcat"] = request("cucm.example.net")
    run(site, mode=history.TEST, certificates=[id])
    assert site.box("cucm").requests["tomcat"] == mine


# ----- Expressway ------------------------------------------------------------------------------

SUBJECT = {"country": "FR", "province": "Paris", "locality": "Paris", "organization": "Example"}


def test_expressways_restart_together_at_the_end(site):
    for name in ("exp-c", "exp-e"):
        kind = "expressway-c" if name == "exp-c" else "expressway-e"
        site.certificate(site.server(name, kind), "server", client_copy=True, **SUBJECT)
    done, events = run(site)
    assert results(done) == {"exp-c server": history.RENEWED, "exp-e server": history.RENEWED}, texts(events)
    log = site.net.log
    assert log.index("exp-c.example.net: restart") > log.index("exp-e.example.net: install")
    for name in ("exp-c", "exp-e"):
        box = site.box(name)
        assert not box.native_acme and box.client == box.presented == box.installed["server"]
        names = {c.common_name for c in box.stores["trusted CAs"]}
        assert {"YR1", "ISRG Root X1", "ISRG Root X2", "Root YR"} <= names


def test_an_expressway_whose_new_certificate_is_not_presented_restarts(site):
    cert = public_certificate("exp-e.example.net")
    site.certificate(site.server("exp-e", "expressway-e", cert), "server", **SUBJECT)
    site.box("exp-e").presented = public_certificate("exp-e.example.net", days=5)
    done, _events = run(site)
    assert results(done) == {"exp-e server": history.RENEWED}
    assert "exp-e.example.net: restart" in site.net.log and "exp-e.example.net: request" not in site.net.log


def test_a_test_on_an_expressway_leaves_a_pending_request_alone(site):
    id = site.certificate(site.server("exp-e", "expressway-e"), "server", **SUBJECT)
    site.box("exp-e").requests["server"] = "someone's"
    done, events = run(site, mode=history.TEST, certificates=[id])
    assert done.outcome == history.FAILURE and "already pending" in texts(events, "error")[0]
    assert site.box("exp-e").requests["server"] == "someone's" and site.box("exp-e").native_acme


# ----- Meeting Server -----------------------------------------------------------------------------

CMS = {"service": "cms", "cms_services": ("webadmin", "callbridge", "webbridge3"), "slot": "clm"}


def test_a_meeting_server_uses_the_other_slot_each_time(site):
    id = site.certificate(site.server("cms", "cms"), **CMS)
    done, events = run(site)
    assert results(done) == {"cms cms": history.RENEWED}, texts(events)
    assert [x.split(": ")[1] for x in site.net.log if "apply" in x] == ["apply webadmin", "apply callbridge",
                                                                       "apply webbridge3"]
    assert {key for key, _crt in site.box("cms").uses.values()} == {"clma.key"}
    assert b"BEGIN CERTIFICATE" in site.box("cms").files["clma-c2w.pem"]
    run(site, mode=history.FORCE, certificates=[id])
    assert {key for key, _crt in site.box("cms").uses.values()} == {"clmb.key"}


def test_a_meeting_server_half_done_is_finished_with_the_same_certificate(site):
    site.certificate(site.server("cms", "cms"), **CMS)
    site.box("cms").fails = {"apply callbridge"}
    assert run(site)[0].outcome == history.FAILURE
    site.box("cms").fails = set()
    done, events = run(site)
    assert results(done) == {"cms cms": history.RENEWED}, texts(events)
    assert not [x for x in site.net.log if "acme" in x or "request" in x]
    assert len({c for _key, c in site.box("cms").uses.values()}) == 1


def test_a_clustered_meeting_server_is_refused(site):
    site.certificate(site.server("cms", "cms"), **CMS)
    site.box("cms").clustered = True
    done, events = run(site)
    assert done.outcome == history.FAILURE and "database cluster" in texts(events, "error")[0]
    assert not [x for x in site.net.log if "request" in x]


def test_a_test_on_a_meeting_server_leaves_no_file(site):
    id = site.certificate(site.server("cms", "cms"), **CMS)
    done, _events = run(site, mode=history.TEST, certificates=[id])
    assert done.outcome == history.SUCCESS and not site.box("cms").files


# ----- trust ----------------------------------------------------------------------------------------


def test_the_authorities_go_where_they_must_and_only_once(site):
    cucm, exp = site.server("cucm", "cucm", public_certificate("cucm.example.net")), site.server("exp-c", "expressway-c")
    site.certificate(cucm, trust_services=("tomcat", "CallManager"))
    done, _events = run(site, history.TRUST)
    assert results(done) == {"cucm": history.UPDATED, "exp-c": history.UPDATED}
    assert len(site.box("cucm").stores["CallManager"]) == 10 and len(site.box("exp-c").stores["trusted CAs"]) == 12
    done, _events = run(site, history.TRUST)
    assert done.outcome == history.SUCCESS and not [x for x in site.net.log if "add" in x]
    assert set(wanted_authorities(site.inventory)) == {(cucm, "tomcat"), (cucm, "CallManager"), (exp, "trusted CAs")}


def test_a_retired_authority_is_removed_everywhere_unless_it_is_in_use(site):
    old = from_pem(authority_of("Old")[0])[0]
    cucm = site.server("cucm", "cucm", public_certificate("cucm.example.net"))
    site.certificate(cucm)
    site.box("cucm").stores["CAPF"] = [old]
    site.inventory.set_trusted_ca(old, "remove", "", "test")
    run(site)
    assert site.box("cucm").stores["CAPF"] == [old]  # a renewal never removes anything
    run(site, history.TRUST)
    assert not site.box("cucm").stores["CAPF"]
    root, issuing, key, _root_key = authority_of("Live")
    live = site.inventory.add_authority(Authority("Live", root, issuing, 825), key, None, "test")
    site.certificate(site.server("cuc", "unity"), authority_id=live)
    run(site, history.TRUST)
    site.inventory.set_trusted_ca(from_pem(root)[0], "remove", "", "test")
    done, events = run(site, history.TRUST)
    assert done.outcome == history.WARNING and "still in use" in texts(events, "warning")[0]
    assert from_pem(root)[0] in site.box("cuc").stores["tomcat"]


def test_an_unreachable_store_is_a_warning_of_a_renewal(site):
    site.server("exp-c", "expressway-c")
    site.certificate(site.server("cucm", "cucm"), restart_services=("Cisco Tomcat",))
    site.box("exp-c").fails = {"trusted"}
    done, events = run(site)
    assert done.outcome == history.WARNING and results(done) == {"cucm tomcat": history.RENEWED}
    assert any("exp-c may refuse the new certificate" in t for t in texts(events, "warning"))


# ----- checks, the schedule, the rest ---------------------------------------------------------------


def test_a_check_reads_and_changes_nothing(site):
    site.certificate(site.server("cucm", "cucm"))
    site.certificate(site.server("exp-c", "expressway-c", public_certificate("exp-c.example.net")), "server", **SUBJECT)
    site.certificate(site.server("cms", "cms"), **CMS)
    done, events = run(site, history.CHECK)
    assert done.outcome == history.WARNING and results(done) == {
        "cucm tomcat": history.DUE, "exp-c server": history.VALID, "cms cms": history.DUE}
    assert sum("To renew" in t for t in texts(events, "warning")) == 2
    assert all(x.split(": ")[1].startswith(("read", "trust")) for x in site.net.log)
    assert set(site.inventory.states()) == {1, 2, 3}


def test_one_run_at_a_time(site):
    async def go():
        site.engine.start(history.CHECK, by="alice")
        with pytest.raises(Busy):
            site.engine.start(history.RENEWAL, by="bob")
        await site.engine.wait()
        site.engine.start(history.CHECK, by="bob")
        await site.engine.wait()

    site.certificate(site.server("cucm", "cucm"))
    asyncio.run(go())
    assert len(site.engine.history.runs()) == 2


def test_the_schedule_starts_one_run_a_day_at_its_time(site):
    site.certificate(site.server("cucm", "cucm"))
    at = datetime(2026, 7, 1, 1, 30, tzinfo=UTC)  # 03:30 in Paris
    assert site.engine.time_to_run(at) and site.engine.time_to_run(at + timedelta(minutes=9))
    assert not site.engine.time_to_run(at - timedelta(minutes=1))
    assert not site.engine.time_to_run(at + timedelta(hours=5))  # missed: not made up for during the day
    site.settings["renewal.enabled"] = False
    assert not site.engine.time_to_run(at)
    site.settings["renewal.enabled"] = True
    now = datetime.now(UTC).astimezone(ZoneInfo(site.engine.current().timezone))
    site.settings["renewal.time"] = f"{now:%H:%M}"
    assert site.engine.time_to_run(datetime.now(UTC))
    site.engine.history.start(history.RENEWAL, history.NORMAL, "", None)
    assert not site.engine.time_to_run(datetime.now(UTC))


def test_a_run_cut_by_a_stop_is_shown_as_interrupted(site):
    id = site.engine.history.start(history.RENEWAL, history.NORMAL, "", None)
    assert site.engine.history.interrupt() == 1
    assert site.engine.history.run(id).outcome == history.INTERRUPTED


NOTIFY = {"notify.recipients": ["admin@example.net"], "notify.sender": "clm@example.net", "notify.smtp_host": "mail.example.net"}


@pytest.mark.parametrize(("when", "valid", "failure"), [("never", 0, 0), ("failure", 0, 1), ("change", 0, 1), ("always", 1, 1)])
def test_the_email_goes_when_the_settings_say(site, when, valid, failure):
    site.settings |= {**NOTIFY, "notify.when": when}
    site.certificate(site.server("cucm", "cucm", public_certificate("cucm.example.net")))
    run(site)
    assert len(site.sent) == valid
    site.sent.clear()
    site.box("cucm").fails = {"read"}
    run(site)
    assert len(site.sent) == failure
    if failure:
        assert site.sent[0]["To"] == "admin@example.net" and "read failed" in site.sent[0].get_content()


def test_an_email_that_cannot_be_sent_is_said_and_harmless(site):
    def refuse(*_args):
        raise notify.NotifyError("mail.example.net refuses")

    site.engine.send = refuse
    site.settings |= {**NOTIFY, "notify.when": "always"}
    site.certificate(site.server("cucm", "cucm", public_certificate("cucm.example.net")))
    done, events = run(site)
    assert done.outcome == history.SUCCESS and "No email sent" in texts(events, "warning")[0]


def test_the_page_is_told_of_each_certificate_installed(site):
    told = []
    site.engine.on_installed = lambda server, cert, leaf: told.append((server.name, cert.service, leaf))
    site.certificate(site.server("cucm", "cucm"), restart_services=("Cisco Tomcat",))
    run(site)
    assert told == [("cucm", "tomcat", site.box("cucm").installed["tomcat"])]
    assert public()[1].common_name == told[0][2].issuer_name
