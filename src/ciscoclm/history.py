"""The runs, in the database: what each one did, line by line, and how it ended for each certificate.

A run writes as it goes, so its page shows it live and a service that stops in the middle leaves what was
done until then. The service marks such a run as interrupted when it starts again.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ciscoclm.store import Store, _now

RENEWAL, CHECK, TRUST = "renewal", "check", "trust"
KINDS = {RENEWAL: "Renewal", CHECK: "Certificate check", TRUST: "Trust update"}
NORMAL, FORCE, TEST = "normal", "force", "test"
MODES = {NORMAL: "Only what is due", FORCE: "Renew now", TEST: "Test (nothing installed)"}
RUNNING, SUCCESS, WARNING, FAILURE, INTERRUPTED = "running", "success", "warning", "failure", "interrupted"
OUTCOMES = {RUNNING: "Running", SUCCESS: "Successful", WARNING: "Successful, with warnings", FAILURE: "Failed",
            INTERRUPTED: "Interrupted"}
# How a run ended for one certificate or server.
RENEWED, STAGED, VALID, DUE, TESTED, UPDATED, FAILED = (
    "renewed", "installed", "valid", "due", "tested", "updated", "failed")
ACTIONS = {RENEWED: "Renewed", STAGED: "Installed, not in service", VALID: "Valid", DUE: "To renew",
           TESTED: "Test passed", UPDATED: "Updated", FAILED: "Failed"}
CHANGES = (RENEWED, STAGED, UPDATED)
KEEP_DAYS = 400  # a little over a year of runs


@dataclass(frozen=True)
class Run:
    id: int
    kind: str
    mode: str
    scope: str
    started_by: str | None
    started_at: str
    ended_at: str | None
    outcome: str
    results: tuple[tuple[str, str, str], ...] = ()  # (certificate or server, action, detail)

    @property
    def running(self) -> bool:
        return self.outcome == RUNNING


@dataclass(frozen=True)
class Event:
    id: int
    at: str
    level: str  # "info", "ok", "warning", "error"
    subject: str
    text: str


class History:
    def __init__(self, store: Store) -> None:
        self.store = store

    def start(self, kind: str, mode: str, scope: str, by: str | None) -> int:
        with self.store._write(bump=False) as db:
            return db.execute("INSERT INTO run (kind, mode, scope, started_by, started_at) VALUES (?, ?, ?, ?, ?)",
                              (kind, mode, scope, by, _now())).lastrowid

    def event(self, run: int, level: str, subject: str, text: str) -> None:
        with self.store._write(bump=False) as db:
            db.execute("INSERT INTO run_event (run_id, at, level, subject, text) VALUES (?, ?, ?, ?, ?)",
                       (run, _now(), level, subject, text[:2000]))

    def result(self, run: int, subject: str, action: str, detail: str = "") -> None:
        """The last word on `subject` (a second one replaces the first)."""
        with self.store._write(bump=False) as db:
            db.execute("INSERT OR REPLACE INTO run_result VALUES (?, ?, ?, ?)", (run, subject, action, detail[:500]))

    def end(self, run: int, outcome: str) -> None:
        since = (datetime.now(UTC) - timedelta(days=KEEP_DAYS)).isoformat(timespec="seconds")
        with self.store._write(bump=False) as db:
            db.execute("UPDATE run SET ended_at = ?, outcome = ? WHERE id = ?", (_now(), outcome, run))
            db.execute("DELETE FROM run WHERE started_at < ?", (since,))

    def interrupt(self) -> int:
        """At start: the runs a stopped service left unfinished."""
        with self.store._write(bump=False) as db:
            return db.execute("UPDATE run SET outcome = 'interrupted', ended_at = ? WHERE outcome = 'running'",
                              (_now(),)).rowcount

    def runs(self, limit: int = 1000) -> list[Run]:
        """The latest first."""
        results: dict[int, list[tuple[str, str, str]]] = {}
        for r in self.store._read("SELECT * FROM run_result WHERE run_id > (SELECT coalesce(max(id), 0) FROM run) - ? "
                                  "ORDER BY rowid", (limit,)):
            results.setdefault(r["run_id"], []).append((r["subject"], r["action"], r["detail"]))
        return [Run(**dict(r), results=tuple(results.get(r["id"], ())))
                for r in self.store._read("SELECT * FROM run ORDER BY id DESC LIMIT ?", (limit,))]

    def run(self, id: int) -> Run | None:
        rows = self.store._read("SELECT * FROM run WHERE id = ?", (id,))
        if not rows:
            return None
        results = self.store._read("SELECT subject, action, detail FROM run_result WHERE run_id = ? ORDER BY rowid", (id,))
        return Run(**dict(rows[0]), results=tuple((r["subject"], r["action"], r["detail"]) for r in results))

    def events(self, run: int) -> list[Event]:
        return [Event(r["id"], r["at"], r["level"], r["subject"], r["text"])
                for r in self.store._read("SELECT * FROM run_event WHERE run_id = ? ORDER BY id", (run,))]

    def last_scheduled(self) -> str | None:
        """When the daily schedule last started a run (ISO, UTC)."""
        rows = self.store._read("SELECT max(started_at) AS at FROM run WHERE started_by IS NULL")
        return rows[0]["at"]
