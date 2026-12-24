"""SQLite storage: everything Cisco CLM knows. The settings and passwords set on the config page, the
servers, certificates, certificate authorities and DNS accounts (inventory.py reads and writes those),
the history of the runs (history.py), the setup wizard's code, and the config page's logins.

The settings (config.PAGE_SETTINGS) are kept as JSON and apply at a restart. Passwords and keys
are kept as they are: the database is Cisco CLM's alone (0600), and they are never shown,
logged or printed. Who may use the config page is not kept here: Cisco CLM's admins are read
from CUCM (cucm/admins.py).

The writes that the running service must notice bump a counter (data_version), so that it sees
the changes made by the command line or the config page without a restart.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Each entry upgrades the schema by one version (PRAGMA user_version). Until Cisco CLM's first
# install, migration 1 is edited in place; from then on, entries are only appended, never edited.
MIGRATIONS = [
    """
    CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
    INSERT INTO meta (key, value) VALUES ('data_version', 0);

    -- The settings set on the config page (config.PAGE_SETTINGS).
    CREATE TABLE setting (
        key    TEXT PRIMARY KEY,  -- "section.name", e.g. "cucm.publisher"
        value  TEXT NOT NULL,     -- JSON, as TOML would give it
        set_at TEXT NOT NULL,
        set_by TEXT
    );
    -- Passwords and keys, as they are: the database is Cisco CLM's alone (0600). Never shown,
    -- logged or printed.
    CREATE TABLE secret (
        name   TEXT PRIMARY KEY,  -- e.g. cucm_password
        value  TEXT NOT NULL,
        set_at TEXT NOT NULL,
        set_by TEXT               -- who set it (config page user, or "... (command line)")
    );
    -- The one-time code that opens the setup wizard (cisco-clm setup-code): only its digest.
    CREATE TABLE setup_code (
        id         INTEGER PRIMARY KEY CHECK (id = 1),  -- one code at a time
        digest     TEXT NOT NULL,                       -- sha256 of the code
        expires_at REAL NOT NULL,                       -- time.time()
        tries_left INTEGER NOT NULL                     -- not used (wrong codes are limited per address)
    );
    -- The config page's failed logins that CUCM saw (an admin account, its password sent), so
    -- that a restart does not clear the count that keeps CUCM from locking it.
    CREATE TABLE login_failure (
        userid  TEXT PRIMARY KEY,  -- an admin's CUCM user ID, casefolded
        count   INTEGER NOT NULL,  -- failures in the current streak (sessions.LoginThrottle)
        last_at REAL NOT NULL      -- the last one, time.time()
    );
    -- Each admin's last successful login on the config page: the About page shows the one
    -- before the current session, as CUCM's "User ... last logged in to this cluster on ...".
    CREATE TABLE last_login (
        userid  TEXT PRIMARY KEY,  -- an admin's CUCM user ID, casefolded
        at      TEXT NOT NULL,     -- ISO, UTC
        address TEXT NOT NULL      -- the client's address, as Cisco CLM saw it
    );

    -- ----- what Cisco CLM manages (inventory.py) -----

    -- The servers whose certificates are managed. Their passwords are secrets: "server.<id>.password",
    -- "server.<id>.app_password".
    CREATE TABLE server (
        id           INTEGER PRIMARY KEY,
        name         TEXT NOT NULL UNIQUE COLLATE NOCASE,
        kind         TEXT NOT NULL CHECK (kind IN ('cucm', 'imp', 'unity', 'expressway-c', 'expressway-e', 'cms')),
        host         TEXT NOT NULL UNIQUE COLLATE NOCASE,  -- FQDN or IP address
        description  TEXT NOT NULL DEFAULT '',
        username     TEXT NOT NULL,             -- the platform (OS), Expressway or MMP administrator
        app_username TEXT NOT NULL DEFAULT '',  -- the application administrator, to restart feature services
        ssh_port     INTEGER NOT NULL DEFAULT 22,
        tls_pem      TEXT NOT NULL DEFAULT '',  -- its certificate, or its CA's (devices/tls.py)
        ssh_host_key TEXT NOT NULL DEFAULT '',  -- "SHA256:..."
        set_at       TEXT NOT NULL,
        set_by       TEXT
    );
    -- The internal certificate authorities (ca.py). Their private keys are secrets:
    -- "authority.<id>.issuing_key", and "authority.<id>.root_key" until it is taken offline.
    CREATE TABLE authority (
        id          INTEGER PRIMARY KEY,
        name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
        root_pem    TEXT NOT NULL,
        issuing_pem TEXT NOT NULL,
        days        INTEGER NOT NULL,           -- how long the certificates it signs last
        set_at      TEXT NOT NULL,
        set_by      TEXT
    );
    -- The certificates to keep valid: one service of one server.
    CREATE TABLE certificate (
        id                  INTEGER PRIMARY KEY,
        name                TEXT NOT NULL UNIQUE COLLATE NOCASE,
        server_id           INTEGER NOT NULL REFERENCES server (id),     -- the server that makes the request
        service             TEXT NOT NULL,      -- "tomcat", "CallManager"...; "server" (Expressway); "cms"
        authority_id        INTEGER REFERENCES authority (id),           -- NULL: Let's Encrypt
        enabled             INTEGER NOT NULL DEFAULT 1,
        common_name         TEXT NOT NULL,
        names               TEXT NOT NULL DEFAULT '',  -- subject alternative names, one per line
        distribution        TEXT NOT NULL DEFAULT 'this-server'
                            CHECK (distribution IN ('this-server', 'multi-server')),
        key_type            TEXT NOT NULL DEFAULT 'RSA' CHECK (key_type IN ('RSA', 'ECDSA')),
        key_length          INTEGER NOT NULL DEFAULT 4096,
        country             TEXT NOT NULL DEFAULT '',
        province            TEXT NOT NULL DEFAULT '',
        locality            TEXT NOT NULL DEFAULT '',
        organization        TEXT NOT NULL DEFAULT '',
        organizational_unit TEXT NOT NULL DEFAULT '',
        days_before         INTEGER,            -- NULL: renewal.days_before
        trust_services      TEXT NOT NULL DEFAULT '',  -- CUCM's trust stores for its chain, one per line
        restart_services    TEXT NOT NULL DEFAULT '',  -- services to restart, one per line
        restart             INTEGER NOT NULL DEFAULT 1,  -- put it in service (0: installed only)
        client_copy         INTEGER NOT NULL DEFAULT 0,  -- Expressway: also as its client certificate
        cms_services        TEXT NOT NULL DEFAULT '',    -- Meeting Server: the services that use it
        slot                TEXT NOT NULL DEFAULT '',    -- Meeting Server: its files' name (then "a" or "b")
        set_at              TEXT NOT NULL,
        set_by              TEXT,
        UNIQUE (server_id, service)
    );
    -- The other servers a certificate concerns: 'restart' (its services restart there too), 'trust'
    -- (they must trust its chain).
    CREATE TABLE certificate_server (
        certificate_id INTEGER NOT NULL REFERENCES certificate (id) ON DELETE CASCADE,
        server_id      INTEGER NOT NULL REFERENCES server (id),
        role           TEXT NOT NULL CHECK (role IN ('restart', 'trust')),
        PRIMARY KEY (certificate_id, server_id, role)
    );
    -- What was last read on the server for each certificate.
    CREATE TABLE certificate_state (
        certificate_id INTEGER PRIMARY KEY REFERENCES certificate (id) ON DELETE CASCADE,
        checked_at     TEXT NOT NULL,
        installed_pem  TEXT NOT NULL DEFAULT '',  -- the certificate installed
        served_pem     TEXT NOT NULL DEFAULT '',  -- the one the service presents, where it can be told
        problem        TEXT NOT NULL DEFAULT ''   -- why it could not be read
    );
    -- Every certificate issued through Cisco CLM.
    CREATE TABLE issued (
        id             INTEGER PRIMARY KEY,
        at             TEXT NOT NULL,
        certificate_id INTEGER REFERENCES certificate (id) ON DELETE SET NULL,
        server_id      INTEGER REFERENCES server (id) ON DELETE SET NULL,
        name           TEXT NOT NULL,           -- the certificate's name then
        issuer         TEXT NOT NULL,           -- 'production', 'staging' or 'authority:<id>'
        names          TEXT NOT NULL,           -- its names, sorted, one per line (Let's Encrypt's limits)
        pem            TEXT NOT NULL,
        chain          TEXT NOT NULL,
        state          TEXT NOT NULL CHECK (state IN ('issued', 'installed', 'in service'))
    );
    CREATE INDEX issued_at ON issued (at);
    -- The accounts that write the _acme-challenge records. Their keys and tokens are secrets:
    -- "dns.<id>.<field>".
    CREATE TABLE dns_account (
        id       INTEGER PRIMARY KEY,
        name     TEXT NOT NULL UNIQUE COLLATE NOCASE,
        provider TEXT NOT NULL,                 -- dns/providers.py
        set_at   TEXT NOT NULL,
        set_by   TEXT
    );
    CREATE TABLE dns_field (
        account_id INTEGER NOT NULL REFERENCES dns_account (id) ON DELETE CASCADE,
        key        TEXT NOT NULL,
        value      TEXT NOT NULL,
        PRIMARY KEY (account_id, key)
    );
    CREATE TABLE dns_domain (
        domain     TEXT PRIMARY KEY,            -- the domain and everything under it, lower case
        account_id INTEGER NOT NULL REFERENCES dns_account (id) ON DELETE CASCADE
    );
    -- Let's Encrypt's accounts, one per service. Their private keys are secrets: "acme.<directory>.key".
    CREATE TABLE acme_account (
        directory TEXT PRIMARY KEY,             -- 'production', 'staging'
        url       TEXT NOT NULL,                -- the account's address (what a CAA record's accounturi names)
        set_at    TEXT NOT NULL,
        set_by    TEXT
    );
    -- CA certificates besides Let's Encrypt's own (trust.py). 'keep': kept on every server; 'remove':
    -- taken off every server.
    CREATE TABLE trusted_ca (
        sha256 TEXT PRIMARY KEY,
        pem    TEXT NOT NULL,
        action TEXT NOT NULL CHECK (action IN ('keep', 'remove')),
        note   TEXT NOT NULL DEFAULT '',
        set_at TEXT NOT NULL,
        set_by TEXT
    );
    -- What each trust store held when it was last read.
    CREATE TABLE trust_store (
        server_id INTEGER NOT NULL REFERENCES server (id) ON DELETE CASCADE,
        store     TEXT NOT NULL,
        read_at   TEXT NOT NULL,
        problem   TEXT NOT NULL DEFAULT '',
        pem       TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (server_id, store)
    );

    -- ----- the runs (history.py) -----

    CREATE TABLE run (
        id         INTEGER PRIMARY KEY,
        kind       TEXT NOT NULL CHECK (kind IN ('renewal', 'check', 'trust')),
        mode       TEXT NOT NULL DEFAULT 'normal' CHECK (mode IN ('normal', 'force', 'test')),
        scope      TEXT NOT NULL DEFAULT '',    -- one certificate's name; '': all
        started_by TEXT,                        -- NULL: the daily schedule
        started_at TEXT NOT NULL,
        ended_at   TEXT,
        outcome    TEXT NOT NULL DEFAULT 'running'
                   CHECK (outcome IN ('running', 'success', 'warning', 'failure', 'interrupted'))
    );
    CREATE TABLE run_event (
        id      INTEGER PRIMARY KEY,
        run_id  INTEGER NOT NULL REFERENCES run (id) ON DELETE CASCADE,
        at      TEXT NOT NULL,
        level   TEXT NOT NULL CHECK (level IN ('info', 'ok', 'warning', 'error')),
        subject TEXT NOT NULL DEFAULT '',       -- the certificate or server it is about
        text    TEXT NOT NULL
    );
    CREATE INDEX run_event_run ON run_event (run_id, id);
    CREATE TABLE run_result (
        run_id  INTEGER NOT NULL REFERENCES run (id) ON DELETE CASCADE,
        subject TEXT NOT NULL,
        action  TEXT NOT NULL,                  -- history.ACTIONS
        detail  TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (run_id, subject)
    );
    """,
]

# The setup code's symbols: lower-case letters and digits, without the look-alikes 0/o and
# 1/l (the code is typed by hand).
SHARED_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789"
SETUP_CODE_SECONDS = 3600  # a setup code (cisco-clm setup-code) works this long


class StoreError(Exception):
    pass


class Store:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        if str(path) != ":memory:":
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise StoreError(f"cannot create the database folder {self.path.parent}: {exc.strerror}") from None
        try:
            self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        except sqlite3.Error as exc:
            raise StoreError(f"cannot open the database {path}: {exc}") from None
        self._lock = threading.Lock()
        self._db.row_factory = sqlite3.Row
        try:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.execute("PRAGMA busy_timeout = 5000")
            if str(path) != ":memory:":
                self._enable_wal()
                self._protect()
            self._migrate()
        except BaseException:
            self._db.close()
            raise

    def _enable_wal(self) -> None:
        """Switch to WAL. Two processes opening a new database at once may find it
        locked for a moment (the busy timeout does not cover this pragma): retry."""
        for attempt in range(20):
            try:
                self._db.execute("PRAGMA journal_mode = WAL")
                return
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) or attempt == 19:
                    raise StoreError(f"cannot open the database {self.path}: {exc}") from None
                time.sleep(0.1)

    def _protect(self) -> None:
        """The database holds passwords (the secret table): readable by its owner only, as
        its -wal and -shm files (SQLite creates those with the database's permissions)."""
        for suffix in ("", "-wal", "-shm"):
            path = self.path.with_name(self.path.name + suffix)
            with contextlib.suppress(OSError):  # not ours (another user's), or gone: left as it is
                if path.exists() and (path.stat().st_mode & 0o077):
                    os.chmod(path, 0o600)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _migrate(self) -> None:
        """Bring the schema up to date, in one transaction that another process cannot interleave."""
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                version = self._db.execute("PRAGMA user_version").fetchone()[0]
                if version > len(MIGRATIONS):
                    raise StoreError(f"{self.path} was created by a newer version of Cisco CLM")
                for number, script in enumerate(MIGRATIONS[version:], start=version + 1):
                    if callable(script):  # a migration that needs Python
                        script(self._db)
                    else:
                        for statement in _statements(script):
                            self._db.execute(statement)
                    self._db.execute(f"PRAGMA user_version = {number}")
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    @contextmanager
    def _write(self, bump: bool = True) -> Iterator[sqlite3.Connection]:
        """A write transaction that also bumps data_version (the running service reloads what
        changed), unless `bump` is False (nothing the running service reloads changes)."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                if bump:
                    self._db.execute("UPDATE meta SET value = value + 1 WHERE key = 'data_version'")
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def _read(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def data_version(self) -> int:
        return self._read("SELECT value FROM meta WHERE key = 'data_version'")[0][0]

    # ----- the configuration set on the config page ---------------------

    def new_setup_code(self, seconds: float = SETUP_CODE_SECONDS) -> str:
        """A new one-time code for the setup wizard (the previous one stops working). Only its
        digest is kept. Returns the code, to print once (cisco-clm setup-code)."""
        code = "-".join("".join(secrets.choice(SHARED_ALPHABET) for _ in range(4)) for _ in range(4))
        with self._write(bump=False) as db:
            db.execute("DELETE FROM setup_code")
            db.execute("INSERT INTO setup_code (id, digest, expires_at, tries_left) VALUES (1, ?, ?, 0)",
                       (_code_digest(code), time.time() + seconds))
        return code

    def check_setup_code(self, typed: str) -> bool:
        """Is this the setup wizard's code, still valid? A wrong code changes nothing: it
        must never end the code (anyone could then end an admin's wizard by typing wrong
        ones). Guessing is limited per client address by the wizard (web/setup.py), and a
        code has 80 bits. An expired one is deleted. The code stays valid until
        use_setup_code() (the wizard's end), a new code, or its expiry."""
        with self._write(bump=False) as db:
            row = db.execute("SELECT digest, expires_at FROM setup_code WHERE id = 1").fetchone()
            if row is None:
                return False
            if row[1] < time.time():
                db.execute("DELETE FROM setup_code")
                return False
            return secrets.compare_digest(row[0], _code_digest(typed))

    def setup_code_valid(self) -> bool:
        """Is there a setup code that can still be used (without trying one)?"""
        rows = self._read("SELECT expires_at FROM setup_code WHERE id = 1")
        return bool(rows) and rows[0]["expires_at"] >= time.time()

    def use_setup_code(self) -> None:
        """The wizard is done: its code stops working."""
        with self._write(bump=False) as db:
            db.execute("DELETE FROM setup_code")

    def settings(self) -> dict[str, Any]:
        """The settings set on the config page: {"section.name": value}."""
        out = {}
        for r in self._read("SELECT key, value FROM setting"):
            try:
                out[r["key"]] = json.loads(r["value"])
            except ValueError:
                raise StoreError(f"setting {r['key']} is not readable: set it again on the config page") from None
        return out

    def setting_info(self) -> dict[str, tuple[str, str | None]]:
        """When and by whom each setting was set on the config page."""
        return {r["key"]: (r["set_at"], r["set_by"]) for r in self._read("SELECT key, set_at, set_by FROM setting")}

    def set_settings(self, values: Mapping[str, Any], by: str | None = None,
                     secrets: Mapping[str, str] | None = None) -> None:
        """Set settings (None: unset, back to the default) and secrets,
        all in one transaction. The caller has validated them (config.parse)."""
        now = _now()
        with self._write(bump=False) as db:
            for key, value in values.items():
                if value is None:
                    db.execute("DELETE FROM setting WHERE key = ?", (key,))
                else:
                    db.execute(
                        "INSERT INTO setting (key, value, set_at, set_by) VALUES (?, ?, ?, ?) ON CONFLICT (key) "
                        "DO UPDATE SET value = excluded.value, set_at = excluded.set_at, set_by = excluded.set_by",
                        (key, json.dumps(value), now, by),
                    )
            for name, secret in (secrets or {}).items():
                if not secret:
                    raise StoreError(f"secret {name} cannot be empty")
                db.execute(
                    "INSERT INTO secret (name, value, set_at, set_by) VALUES (?, ?, ?, ?) ON CONFLICT (name) DO UPDATE "
                    "SET value = excluded.value, set_at = excluded.set_at, set_by = excluded.set_by",
                    (name, secret, now, by),
                )

    def secret(self, name: str) -> str | None:
        """A secret's value (None when it was never set). Never log or show it."""
        rows = self._read("SELECT value FROM secret WHERE name = ?", (name,))
        return rows[0]["value"] if rows else None

    def secret_info(self, name: str) -> tuple[str, str | None] | None:
        """When and by whom a secret was set, without its value."""
        rows = self._read("SELECT set_at, set_by FROM secret WHERE name = ?", (name,))
        return (rows[0]["set_at"], rows[0]["set_by"]) if rows else None

    def set_secret(self, name: str, value: str, by: str | None = None) -> None:
        if not value:
            raise StoreError(f"secret {name} cannot be empty")
        with self._write(bump=False) as db:
            db.execute(
                "INSERT INTO secret (name, value, set_at, set_by) VALUES (?, ?, ?, ?) ON CONFLICT (name) DO UPDATE "
                "SET value = excluded.value, set_at = excluded.set_at, set_by = excluded.set_by",
                (name, value, _now(), by),
            )

    # ----- the config page's failed logins (web/sessions.py) -----

    def login_failures(self, since: float) -> list[tuple[str, int, float]]:
        """The failure streaks of admin accounts whose last failure is after `since`
        (time.time()): (casefolded user ID, count, last failure). Older ones are deleted."""
        with self._write(bump=False) as db:
            db.execute("DELETE FROM login_failure WHERE last_at <= ?", (since,))
            return [(r[0], r[1], r[2]) for r in db.execute("SELECT userid, count, last_at FROM login_failure")]

    def record_login_failure(self, userid: str, count: int, last_at: float) -> None:
        """An admin account's failure streak as it is now (only for failures CUCM saw:
        a name typed on the login page is never stored, it may be a password)."""
        with self._write(bump=False) as db:
            db.execute(
                "INSERT INTO login_failure (userid, count, last_at) VALUES (?, ?, ?) "
                "ON CONFLICT (userid) DO UPDATE SET count = excluded.count, last_at = excluded.last_at",
                (userid.casefold(), count, last_at),
            )

    def clear_login_failure(self, userid: str) -> None:
        """A successful login ends the streak."""
        with self._write(bump=False) as db:
            db.execute("DELETE FROM login_failure WHERE userid = ?", (userid.casefold(),))

    def record_login(self, userid: str, at: str, address: str) -> tuple[str, str] | None:
        """An admin's successful login on the config page (`at`: ISO, UTC; the client's
        address). Returns the login before it, (at, address), as the About page shows it;
        None for the first one."""
        key = userid.casefold()
        with self._write(bump=False) as db:
            row = db.execute("SELECT at, address FROM last_login WHERE userid = ?", (key,)).fetchone()
            db.execute(
                "INSERT INTO last_login (userid, at, address) VALUES (?, ?, ?) "
                "ON CONFLICT (userid) DO UPDATE SET at = excluded.at, address = excluded.address",
                (key, at, address),
            )
            return None if row is None else (row[0], row[1])


def _statements(script: str) -> list[str]:
    """Split a schema script into statements (executescript would commit our transaction)."""
    statements, current = [], ""
    for line in script.splitlines(keepends=True):
        current += line
        if sqlite3.complete_statement(current):
            if current.strip():
                statements.append(current.strip())
            current = ""
    if current.strip():
        statements.append(current.strip())
    return statements


def _code_digest(code: str) -> str:
    """A setup code as typed: case, spaces and dashes do not matter."""
    import hashlib

    normal = "".join(c for c in code.lower() if c.isalnum())
    return hashlib.sha256(normal.encode()).hexdigest()


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
