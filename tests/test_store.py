import os
import sqlite3
import stat

import pytest

from ciscoclm.store import MIGRATIONS, Store, StoreError


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "cisco-clm.db")
    yield s
    s.close()


def test_a_new_database_has_the_tables_of_every_migration(store):
    db = store._db
    assert db.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS) == 2
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
    assert set(tables) >= {"server", "certificate", "certificate_state", "issued", "authority", "dns_account",
                           "acme_account", "trusted_ca", "run", "run_event", "run_result"}
    assert not set(tables) & {"last_login", "login_failure", "setup_code"}  # the login is cisco-apps'
    generic = ("meta", "secret", "setting", "shared")
    assert {name: [r[1] for r in db.execute(f"PRAGMA table_info({name})")] for name in generic} == {
        "meta": ["key", "value"],
        "secret": ["name", "value", "set_at", "set_by"],
        "setting": ["key", "value", "set_at", "set_by"],
        "shared": ["id", "settings"],
    }
    assert store.data_version() == 0


def test_only_the_writes_the_service_reloads_bump_the_version(store):
    """Settings and passwords are read when needed: they never bump data_version."""
    store.set_settings({"renewal.time": "22:05"}, by="bjones", secrets={"smtp_password": "pw"})
    store.set_secret("smtp_password", "pw2")
    store.keep_shared_settings("{}")
    assert store.data_version() == 0
    with store._write():
        pass
    assert store.data_version() == 1


def test_reopen_keeps_data(tmp_path):
    path = tmp_path / "cisco-clm.db"
    s = Store(path)
    s.set_settings({"renewal.time": "22:05"}, secrets={"smtp_password": "pw"})
    s.close()
    s = Store(path)
    assert s.settings() == {"renewal.time": "22:05"} and s.secret("smtp_password") == "pw"
    s.close()


def test_failed_write_changes_nothing(store):
    store.set_settings({"notify.smtp_host": "a.example.test"})
    with pytest.raises(StoreError, match="cannot be empty"):
        store.set_settings({"notify.smtp_host": "b.example.test", "renewal.time": "01:00"},
                           secrets={"smtp_password": ""})
    assert store.settings() == {"notify.smtp_host": "a.example.test"} and store.secret("smtp_password") is None


def test_the_shared_settings_are_one_row_replaced_each_time(store):
    assert store.shared_settings() is None
    store.keep_shared_settings('{"version": 1}')
    store.keep_shared_settings('{"version": 2}')
    assert store.shared_settings() == '{"version": 2}'


def test_a_database_of_version_0_1_keeps_everything_but_the_login(tmp_path):
    """Migration 2, on a database as Cisco CLM 0.1 left it: its login, its CUCM settings and its administrators go, with the
    password of its CUCM account; what it manages stays."""
    path = tmp_path / "cisco-clm.db"
    db = sqlite3.connect(path)
    db.executescript(MIGRATIONS[0])
    db.execute("PRAGMA user_version = 1")
    at = "2026-12-01T00:00:00+00:00"
    db.executemany("INSERT INTO setting (key, value, set_at, set_by) VALUES (?, ?, ?, 'bjones')", [
        (key, value, at) for key, value in (
            ("cucm.publisher", '"cucm-pub.example.test"'), ("cucm.ca_pem", '"pem"'), ("web.timezone", '"Europe/Paris"'),
            ("web.admin_groups", '["G"]'), ("web.admin_users", '["x"]'), ("web.admin_refresh_seconds", "120"),
            ("renewal.days_before", "20"), ("notify.when", '"failure"'))])
    db.executemany("INSERT INTO secret (name, value, set_at, set_by) VALUES (?, ?, ?, 'bjones')",
                   [("cucm_password", "Axl-Pa55word!", at), ("smtp_password", "mail", at), ("server.1.password", "os", at)])
    db.execute("INSERT INTO last_login (userid, at, address) VALUES ('bjones', ?, '192.0.2.7')", (at,))
    db.commit()
    db.close()
    s = Store(path)
    try:
        assert s.settings() == {"renewal.days_before": 20, "notify.when": "failure"}
        assert s.secret("cucm_password") is None and s.secret("smtp_password") == "mail"
        assert s.secret("server.1.password") == "os" and s.shared_settings() is None
        tables = {r["name"] for r in s._read("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert not tables & {"last_login", "login_failure", "setup_code"} and "server" in tables
    finally:
        s.close()
    Store(path).close()  # once only


def test_two_stores_on_one_new_file_migrate_once(tmp_path):
    a, b = Store(tmp_path / "x.db"), Store(tmp_path / "x.db")
    a.set_settings({"renewal.time": "22:05"})
    assert b.settings() == {"renewal.time": "22:05"}
    a.close()
    b.close()


def test_concurrent_first_opens(tmp_path):
    import threading

    errors = []

    def open_and_close(path):
        try:
            Store(path).close()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    for n in range(10):
        path = tmp_path / f"c{n}.db"
        threads = [threading.Thread(target=open_and_close, args=(path,)) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert errors == []


def test_database_folder_that_cannot_be_created(tmp_path):
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("")
    with pytest.raises(StoreError, match="cannot create the database folder"):
        Store(blocker / "cisco-clm.db")


def test_the_database_is_readable_by_cisco_umb_only(tmp_path):
    path = tmp_path / "cisco-clm.db"
    Store(path).close()
    os.chmod(path, 0o644)
    s = Store(path)  # opened again: made private (it holds passwords)
    try:
        if os.name == "posix":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        s.close()


def test_a_database_of_a_newer_version_is_refused_and_left_as_it_is(tmp_path):
    path = tmp_path / "cisco-clm.db"
    Store(path).close()
    db = sqlite3.connect(path)
    db.execute(f"PRAGMA user_version = {len(MIGRATIONS) + 1}")
    db.close()
    with pytest.raises(StoreError, match="created by a newer version of Cisco CLM"):
        Store(path)
    db = sqlite3.connect(path)
    try:
        assert db.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS) + 1
    finally:
        db.close()
