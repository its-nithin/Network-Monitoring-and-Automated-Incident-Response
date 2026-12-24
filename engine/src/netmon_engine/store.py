"""SQLite storage for incidents, their timelines, diagnoses, captures and device logs."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta

from .models import Alert

# An incident shows its device's logs from this long before the alert fired. The alert
# comes well after the failure itself, because its condition has to hold for a while.
LOG_LEAD = timedelta(minutes=2)
MAX_LOGS_PER_INCIDENT = 100
MAX_LOGS_PER_DEVICE = 10_000
SEVERITIES = ("emergency", "alert", "critical", "error", "warning", "notice", "info", "debug")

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
CREATE TABLE IF NOT EXISTS diagnoses (
    incident_id INTEGER PRIMARY KEY REFERENCES incidents (id),
    at          TEXT NOT NULL,
    cause       TEXT NOT NULL,
    summary     TEXT NOT NULL,
    action      TEXT NOT NULL,
    evidence    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS captures (
    incident_id INTEGER PRIMARY KEY REFERENCES incidents (id),
    at          TEXT NOT NULL,
    packets     INTEGER, -- NULL if the capture failed; findings then says why
    findings    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS logs (
    id          INTEGER PRIMARY KEY,
    received_at TEXT NOT NULL,
    device      TEXT NOT NULL,
    severity    INTEGER NOT NULL,
    app         TEXT NOT NULL,
    message     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS logs_by_device ON logs (device, received_at);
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

    def record(self, alert: Alert) -> int | None:
        """Apply one alert. Return the incident's id if this opened one.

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
                return None
            return created["id"] if created else None

    def incidents(self, status: str | None = None, limit: int = 100) -> list[dict]:
        with self._connect() as db:
            rows = db.execute(
                """SELECT * FROM incidents WHERE ?1 IS NULL OR status = ?1
                   ORDER BY id DESC LIMIT ?2""",
                (status, limit),
            )
            return [dict(row) for row in rows]

    def undiagnosed(self) -> list[int]:
        """Return the open incidents that have no diagnosis."""
        with self._connect() as db:
            rows = db.execute(
                """SELECT id FROM incidents WHERE status = 'open'
                   AND id NOT IN (SELECT incident_id FROM diagnoses)"""
            )
            return [row["id"] for row in rows]

    def add_diagnosis(
        self, incident_id: int, cause: str, summary: str, action: str, evidence: list[str]
    ) -> None:
        with self._connect() as db:
            db.execute(
                """INSERT INTO diagnoses (incident_id, at, cause, summary, action, evidence)
                   VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING""",
                (
                    incident_id,
                    _utc(datetime.now(UTC)),
                    cause,
                    summary,
                    action,
                    json.dumps(evidence),
                ),
            )

    def uncaptured(self) -> list[int]:
        """Return the open incidents that were diagnosed but have no packet capture yet."""
        with self._connect() as db:
            rows = db.execute(
                """SELECT id FROM incidents WHERE status = 'open'
                   AND id IN (SELECT incident_id FROM diagnoses)
                   AND id NOT IN (SELECT incident_id FROM captures)"""
            )
            return [row["id"] for row in rows]

    def previous_end(self, incident_id: int) -> str | None:
        """Return when the device's last incident before this one was over, if there was one."""
        with self._connect() as db:
            return db.execute(
                """SELECT max(earlier.resolved_at) FROM incidents AS this
                   JOIN incidents AS earlier ON earlier.device = this.device
                   WHERE this.id = ? AND earlier.id != this.id
                     AND earlier.resolved_at <= this.started_at""",
                (incident_id,),
            ).fetchone()[0]

    def add_capture(self, incident_id: int, packets: int | None, findings: list[str]) -> None:
        with self._connect() as db:
            db.execute(
                """INSERT INTO captures (incident_id, at, packets, findings)
                   VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING""",
                (incident_id, _utc(datetime.now(UTC)), packets, json.dumps(findings)),
            )

    def add_log(
        self, device: str, severity: int, app: str, message: str, received_at: datetime
    ) -> None:
        with self._connect() as db:
            row_id = db.execute(
                """INSERT INTO logs (received_at, device, severity, app, message)
                   VALUES (?, ?, ?, ?, ?)""",
                (_utc(received_at), device, severity, app, message),
            ).lastrowid
            if row_id % 100 == 0:
                db.execute(
                    """DELETE FROM logs WHERE id IN (
                           SELECT id FROM (
                               SELECT id, row_number() OVER (
                                   PARTITION BY device ORDER BY id DESC
                               ) AS age FROM logs
                           ) WHERE age > ?
                       )""",
                    (MAX_LOGS_PER_DEVICE,),
                )

    def logs(self, device: str) -> list[dict]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM logs WHERE device = ? ORDER BY id", (device,))
            return [dict(row) for row in rows]

    def get(self, incident_id: int) -> dict | None:
        """Return an incident with its diagnosis, capture findings and timeline."""
        with self._connect() as db:
            row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                return None
            events = [
                {**event, "severity": None}
                for event in db.execute(
                    "SELECT at, kind, message FROM events WHERE incident_id = ? ORDER BY id",
                    (incident_id,),
                )
            ]
            # If there are too many logs, keep the most severe ones.
            logs = db.execute(
                """SELECT * FROM logs WHERE device = ? AND received_at BETWEEN ? AND ?
                   ORDER BY severity, id LIMIT ?""",
                (
                    row["device"],
                    _utc(datetime.fromisoformat(row["started_at"]) - LOG_LEAD),
                    row["resolved_at"] or _utc(datetime.now(UTC)),
                    MAX_LOGS_PER_INCIDENT,
                ),
            )
            events += [
                {
                    "at": entry["received_at"],
                    "kind": "syslog",
                    "message": f"{entry['app']}: {entry['message']}",
                    "severity": SEVERITIES[entry["severity"]],
                }
                for entry in logs
            ]
            found = db.execute(
                """SELECT at, cause, summary, action, evidence FROM diagnoses
                   WHERE incident_id = ?""",
                (incident_id,),
            ).fetchone()
            diagnosis = {**found, "evidence": json.loads(found["evidence"])} if found else None
            if diagnosis:
                events.append(
                    {
                        "at": diagnosis["at"],
                        "kind": "diagnosed",
                        "message": diagnosis["summary"],
                        "severity": None,
                    }
                )
            found = db.execute(
                "SELECT at, packets, findings FROM captures WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            capture = {**found, "findings": json.loads(found["findings"])} if found else None
            if capture:
                saved = capture["packets"] is not None
                events.append(
                    {
                        "at": capture["at"],
                        "kind": "captured" if saved else "no capture",
                        "message": f"Saved {capture['packets']} packets"
                        if saved
                        else capture["findings"][0],
                        "severity": None,
                    }
                )
            events.sort(key=lambda event: event["at"])
            return {**dict(row), "diagnosis": diagnosis, "capture": capture, "events": events}

    @staticmethod
    def _add_event(db: sqlite3.Connection, incident_id: int, kind: str, message: str) -> None:
        db.execute(
            "INSERT INTO events (incident_id, at, kind, message) VALUES (?, ?, ?, ?)",
            (incident_id, _utc(datetime.now(UTC)), kind, message),
        )
