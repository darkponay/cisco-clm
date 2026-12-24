"""How a certificate is doing (status.py), and “cisco-clm certificates”."""

from __future__ import annotations

import dataclasses

import pytest

from ciscoclm import cli
from ciscoclm.inventory import CertificateState
from ciscoclm.status import ERROR, INFO, OK, WARNING, status_of
from tests.fakenet import Site, public_certificate
from tests.test_cli import make, run

NOW = "2026-06-01T03:30:00+00:00"


@pytest.fixture
def site(tmp_path):
    site = Site(tmp_path / "clm.db")
    yield site
    site.store.close()


@pytest.mark.parametrize("days, level, attention", [
    (80, OK, False), (30, INFO, False), (29, INFO, False), (5, WARNING, True)])
def test_the_time_left_decides(site, days, level, attention):
    cert = site.inventory.certificate(site.certificate(site.server("cucm-pub", "cucm")))
    installed = public_certificate("cucm-pub.example.net", days=days)
    found = status_of(cert, CertificateState(1, NOW, installed, installed, ""), 30)
    assert (found.level, found.attention) == (level, attention), found


def test_what_was_not_read_or_not_put_in_service_is_never_ok(site):
    cert = site.inventory.certificate(site.certificate(site.server("cucm-pub", "cucm")))
    new, old = public_certificate("cucm-pub.example.net", days=89), public_certificate("cucm-pub.example.net", days=80)
    assert status_of(cert, None, 30).level == INFO
    assert status_of(cert, CertificateState(1, NOW, new, old, ""), 30).text.startswith("Installed, not in service")
    assert status_of(cert, CertificateState(1, NOW, new, old, ""), 30).attention
    assert status_of(cert, CertificateState(1, NOW, None, None, "it does not answer"), 30).level == ERROR
    assert status_of(cert, CertificateState(1, NOW, new, new, "it does not answer"), 30).level == WARNING
    off = dataclasses.replace(cert, enabled=False)
    assert not status_of(off, None, 30).attention


def test_the_command_exits_with_1_when_one_needs_a_look(tmp_path, capsys):
    cfg, ctx = make(tmp_path)
    assert run(cli.cmd_certificates, cfg, ctx) == 0 and "No server yet" in capsys.readouterr().out
    site = Site(tmp_path / "db")
    id = site.certificate(site.server("cucm-pub", "cucm"))
    good, soon = public_certificate("cucm-pub.example.net", days=80), public_certificate("cucm-pub.example.net", days=3)
    for cert, status, text in ((good, 0, "Valid, "), (soon, 1, "its renewal is late")):
        site.inventory.save_state(id, cert, cert)
        cfg, ctx = make(tmp_path)
        assert run(cli.cmd_certificates, cfg, ctx) == status
        out = capsys.readouterr().out
        assert "cucm-pub tomcat" in out and text in out and cert.not_after[:10] in out
    site.store.close()
