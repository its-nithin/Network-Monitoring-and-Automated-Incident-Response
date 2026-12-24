"""SQLite storage for incidents, everything the engine learned about them, and device logs."""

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
-- Exists once the alert has cleared. The incident stays open until the device is verified.
CREATE TABLE IF NOT EXISTS recoveries (
    incident_id INTEGER PRIMARY KEY REFERENCES incidents (id),
    cleared_at  TEXT NOT NULL,
    problem     TEXT, -- what the last failed check found
    evidence    TEXT NOT NULL DEFAULT '[]',
    verified_at TEXT
);
CREATE TABLE IF NOT EXISTS responses (
    incident_id INTEGER PRIMARY KEY REFERENCES incidents (id),
    at          TEXT NOT NULL,
    action      TEXT NOT NULL,
    state       TEXT NOT NULL, -- running, succeeded, failed, refused or dry-run
    detail      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    incident_id INTEGER NOT NULL REFERENCES incidents (id),
    kind        TEXT NOT NULL, -- opened, repair or recovered
    sent_at     TEXT NOT NULL,
    PRIMARY KEY (incident_id, kind)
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

        A resolved alert does not close the incident. It only marks it as cleared, and the
        recovery check decides (see recovery.py).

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
                cleared = db.execute(
                    """SELECT id FROM incidents
                       WHERE fingerprint = ? AND started_at <= ? AND status = 'open'""",
                    (alert.fingerprint, started_at),
                ).fetchone()
                if cleared:
                    self._clear(db, cleared["id"], alert.ends_at)
                return None
            if created:
                return created["id"]
            # A new failure during the recovery check, not a late repeat of the old alert.
            again = db.execute(
                """SELECT id FROM incidents JOIN recoveries ON incident_id = id
                   WHERE fingerprint = ? AND status = 'open' AND cleared_at < ?""",
                (alert.fingerprint, started_at),
            ).fetchone()
            if again:
                self._unclear(db, again["id"])
            return None

    def open_incidents(self) -> list[dict]:
        """Return all open incidents, with cleared_at if their alert has cleared."""
        with self._connect() as db:
            rows = db.execute(
                """SELECT id, alertname, device, started_at, cleared_at FROM incidents
                   LEFT JOIN recoveries ON incident_id = id WHERE status = 'open' ORDER BY id"""
            )
            return [dict(row) for row in rows]

    def clear(self, incident_id: int, at: datetime) -> None:
        """Note that the incident's alert has cleared."""
        with self._connect() as db:
            self._clear(db, incident_id, at)

    def unclear(self, incident_id: int) -> None:
        """Note that the incident's alert is firing again."""
        with self._connect() as db:
            self._unclear(db, incident_id)

    def close(self, incident_id: int, cleared_at: str, evidence: list[str]) -> bool:
        """Close a verified incident, unless its alert fired again during the check.

        The incident ends when its alert cleared, not when that was verified. A new failure
        in between is then not mistaken for part of this one.
        """
        with self._connect() as db:
            verified = db.execute(
                """UPDATE recoveries SET verified_at = ?, problem = NULL, evidence = ?
                   WHERE incident_id = ? AND cleared_at = ? AND verified_at IS NULL""",
                (_utc(datetime.now(UTC)), json.dumps(evidence), incident_id, cleared_at),
            ).rowcount
            if verified:
                db.execute(
                    "UPDATE incidents SET status = 'resolved', resolved_at = ? WHERE id = ?",
                    (cleared_at, incident_id),
                )
                self._add_event(db, incident_id, "resolved", "Recovery confirmed by a fresh check")
            return bool(verified)

    def recovery_failed(
        self, incident_id: int, cleared_at: str, problem: str, evidence: list[str]
    ) -> None:
        """Keep the incident open. Repeated checks with the same result add no events."""
        with self._connect() as db:
            changed = db.execute(
                """UPDATE recoveries SET problem = ?1, evidence = ?2
                   WHERE incident_id = ?3 AND cleared_at = ?4 AND problem IS NOT ?1""",
                (problem, json.dumps(evidence), incident_id, cleared_at),
            ).rowcount
            if changed:
                self._add_event(db, incident_id, "not confirmed", problem)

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

    def unanswered(self, causes: list[str]) -> list[int]:
        """Return the open incidents with one of these causes that got no response yet."""
        with self._connect() as db:
            rows = db.execute(
                """SELECT id FROM incidents JOIN diagnoses ON incident_id = id
                   WHERE status = 'open' AND cause IN (SELECT value FROM json_each(?))
                     AND id NOT IN (SELECT incident_id FROM responses)""",
                (json.dumps(causes),),
            )
            return [row["id"] for row in rows]

    def repairs(self, device: str, window: timedelta) -> int:
        """Count the actions that ran on a device recently, successful or not."""
        with self._connect() as db:
            return db.execute(
                """SELECT count(*) FROM responses JOIN incidents ON id = incident_id
                   WHERE device = ? AND at >= ? AND state NOT IN ('dry-run', 'refused')""",
                (device, _utc(datetime.now(UTC) - window)),
            ).fetchone()[0]

    def begin_response(self, incident_id: int, action: str, state: str) -> bool:
        """Claim the response to an incident. Return False if it already has one."""
        with self._connect() as db:
            claimed = db.execute(
                """INSERT INTO responses (incident_id, at, action, state, detail)
                   VALUES (?, ?, ?, ?, '') ON CONFLICT DO NOTHING""",
                (incident_id, _utc(datetime.now(UTC)), action, state),
            ).rowcount
            if claimed and state == "running":
                self._add_event(db, incident_id, "response", f"Running {action}")
            return bool(claimed)

    def finish_response(self, incident_id: int, state: str, detail: str) -> None:
        with self._connect() as db:
            finished = db.execute(
                "UPDATE responses SET state = ?, detail = ? WHERE incident_id = ? AND detail = ''",
                (state, detail, incident_id),
            ).rowcount
            if finished:
                self._add_event(db, incident_id, f"response {state}", detail)

    def fail_interrupted_responses(self, detail: str) -> None:
        with self._connect() as db:
            rows = db.execute("SELECT incident_id FROM responses WHERE state = 'running'")
            interrupted = [row["incident_id"] for row in rows]
        for incident_id in interrupted:
            self.finish_response(incident_id, "failed", detail)

    def history(self) -> list[dict]:
        """Return every incident with its results in brief, newest first."""
        with self._connect() as db:
            rows = db.execute(
                """SELECT i.id, i.alertname, i.device, i.status, i.started_at, i.resolved_at,
                          d.cause, r.verified_at, a.state AS response
                   FROM incidents AS i
                   LEFT JOIN diagnoses AS d ON d.incident_id = i.id
                   LEFT JOIN recoveries AS r ON r.incident_id = i.id
                   LEFT JOIN responses AS a ON a.incident_id = i.id
                   ORDER BY i.id DESC"""
            )
            return [dict(row) for row in rows]

    def unnotified(self, waited: datetime, too_old: datetime) -> list[tuple[int, str]]:
        """Return the (incident, kind of message) pairs that are due, oldest first.

        Only open incidents are announced, and only announced ones get further messages. So
        turning notifications on never sends old news.
        """
        with self._connect() as db:
            rows = db.execute(
                """WITH sent AS (SELECT incident_id FROM notifications WHERE kind = 'opened')
                   SELECT id, 'opened' AS kind FROM incidents
                   WHERE status = 'open' AND id NOT IN sent
                     AND (id IN (SELECT incident_id FROM diagnoses) OR started_at < ?1)
                   UNION ALL
                   SELECT incident_id, 'repair' FROM responses
                   WHERE state IN ('failed', 'refused') AND detail != ''
                     AND at > ?2 AND incident_id IN sent
                   UNION ALL
                   SELECT incident_id, 'recovered' FROM recoveries
                   WHERE verified_at > ?2 AND incident_id IN sent
                   EXCEPT SELECT incident_id, kind FROM notifications
                   ORDER BY 1, 2""",
                (_utc(waited), _utc(too_old)),
            )
            order = ("opened", "repair", "recovered")
            due = [(row["id"], row["kind"]) for row in rows]
            return sorted(due, key=lambda item: (item[0], order.index(item[1])))

    def add_notification(self, incident_id: int, kind: str) -> None:
        with self._connect() as db:
            db.execute(
                "INSERT INTO notifications (incident_id, kind, sent_at) VALUES (?, ?, ?)",
                (incident_id, kind, _utc(datetime.now(UTC))),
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
            found = db.execute(
                """SELECT cleared_at, problem, evidence, verified_at FROM recoveries
                   WHERE incident_id = ?""",
                (incident_id,),
            ).fetchone()
            recovery = {**found, "evidence": json.loads(found["evidence"])} if found else None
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
                    recovery["verified_at"]
                    if recovery and recovery["verified_at"]
                    else row["resolved_at"] or _utc(datetime.now(UTC)),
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
            response = db.execute(
                "SELECT at, action, state, detail FROM responses WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            return {
                **dict(row),
                "diagnosis": diagnosis,
                "capture": capture,
                "response": dict(response) if response else None,
                "recovery": recovery,
                "events": events,
            }

    def _clear(self, db: sqlite3.Connection, incident_id: int, at: datetime) -> None:
        added = db.execute(
            "INSERT INTO recoveries (incident_id, cleared_at) VALUES (?, ?) ON CONFLICT DO NOTHING",
            (incident_id, _utc(at)),
        ).rowcount
        if added:
            self._add_event(db, incident_id, "cleared", "Alert cleared, checking the device")

    def _unclear(self, db: sqlite3.Connection, incident_id: int) -> None:
        removed = db.execute(
            "DELETE FROM recoveries WHERE incident_id = ? AND verified_at IS NULL", (incident_id,)
        ).rowcount
        if removed:
            self._add_event(db, incident_id, "fired again", "The alert is firing again")

    @staticmethod
    def _add_event(db: sqlite3.Connection, incident_id: int, kind: str, message: str) -> None:
        db.execute(
            "INSERT INTO events (incident_id, at, kind, message) VALUES (?, ?, ?, ?)",
            (incident_id, _utc(datetime.now(UTC)), kind, message),
        )
