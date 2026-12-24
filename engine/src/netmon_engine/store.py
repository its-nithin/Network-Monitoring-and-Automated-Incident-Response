"""SQLite storage for incidents and their timelines."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime

from .models import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    alertname   TEXT NOT NULL,
    device      TEXT NOT NULL,
    severity    TEXT NOT NULL,
    summary     TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
    started_at  TEXT NOT NULL,
    resolved_at TEXT,
    UNIQUE (fingerprint, started_at)
);
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES incidents (id),
    at          TEXT NOT NULL,
    kind        TEXT NOT NULL,
    message     TEXT NOT NULL
);
"""


def _utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds")


class IncidentStore:
    def __init__(self, path: str) -> None:
        self._path = path
        with self._connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a connection, commit on success and roll back on error."""
        with closing(sqlite3.connect(self._path)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            yield db

    def record(self, alert: Alert) -> None:
        """Apply one alert.

        Alertmanager repeats itself, so this must be idempotent. After a monitoring
        restart the same failure can also come back with a later start time, so an alert
        that falls inside a known incident never creates another one.
        """
        started_at = _utc(alert.starts_at)
        name = alert.labels.get("alertname", "unknown")
        summary = alert.annotations.get("summary", name)
        with self._connect() as db:
            created = db.execute(
                """INSERT INTO incidents
                   (fingerprint, alertname, device, severity, summary, status, started_at)
                   SELECT ?1, ?2, ?3, ?4, ?5, 'open', ?6
                   WHERE NOT EXISTS (
                       SELECT 1 FROM incidents
                       WHERE fingerprint = ?1
                         AND (status = 'open' OR ?6 BETWEEN started_at AND resolved_at)
                   )
                   ON CONFLICT (fingerprint, started_at) DO NOTHING
                   RETURNING id""",
                (
                    alert.fingerprint,
                    name,
                    alert.labels.get("device", "unknown"),
                    alert.labels.get("severity", "unknown"),
                    summary,
                    started_at,
                ),
            ).fetchone()
            if created:
                self._add_event(db, created["id"], "opened", summary)

            if alert.status == "resolved":
                resolved = db.execute(
                    """UPDATE incidents SET status = 'resolved', resolved_at = ?
                       WHERE fingerprint = ? AND started_at <= ? AND status = 'open'
                       RETURNING id""",
                    (_utc(alert.ends_at), alert.fingerprint, started_at),
                ).fetchone()
                if resolved:
                    self._add_event(db, resolved["id"], "resolved", "Alert cleared")

    def list(self, status: str | None = None, limit: int = 100) -> list[dict]:
        with self._connect() as db:
            rows = db.execute(
                """SELECT * FROM incidents WHERE ?1 IS NULL OR status = ?1
                   ORDER BY id DESC LIMIT ?2""",
                (status, limit),
            )
            return [dict(row) for row in rows]

    def get(self, incident_id: int) -> dict | None:
        with self._connect() as db:
            row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                return None
            events = db.execute(
                "SELECT at, kind, message FROM events WHERE incident_id = ? ORDER BY id",
                (incident_id,),
            )
            return {**dict(row), "events": [dict(event) for event in events]}

    @staticmethod
    def _add_event(db: sqlite3.Connection, incident_id: int, kind: str, message: str) -> None:
        db.execute(
            "INSERT INTO events (incident_id, at, kind, message) VALUES (?, ?, ?, ?)",
            (incident_id, _utc(datetime.now(UTC)), kind, message),
        )
