import sqlite3
import threading
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from test_diagnosis import HEALTHY, NO_PING, NO_SNMP, SNMP_UNKNOWN, FakeNetwork

from netmon_engine.checks import Checks
from netmon_engine.models import Alert
from netmon_engine.recovery import RecoveryChecker
from netmon_engine.store import IncidentStore

DOWN = replace(HEALTHY, **NO_PING, **NO_SNMP)
T0 = datetime(2026, 1, 1, 10, 0, tzinfo=UTC)


class FakeChecks:
    def __init__(self):
        self.alerts = set()
        self.facts = HEALTHY
        self.components = set()
        self.during_check = lambda: None
        self.examined = []

    def firing(self):
        return self.alerts

    def running_components(self):
        return self.components

    def run(self, device, _started_at):
        self.examined.append(device)
        self.during_check()
        return self.facts


@pytest.fixture
def store(tmp_path):
    return IncidentStore(str(tmp_path / "test.db"))


@pytest.fixture
def checks():
    return FakeChecks()


@pytest.fixture
def checker(store, checks):
    return RecoveryChecker(store, checks, ["edge-router", "web-server"])


def alert(minute=0, *, name="DataLinkDown", device="edge-router", ended=None):
    return Alert(
        status="firing" if ended is None else "resolved",
        fingerprint=f"{name}-{device}",
        labels={"alertname": name, "device": device},
        startsAt=T0 + timedelta(minutes=minute),
        endsAt=T0 + timedelta(minutes=ended or 0),
    )


def kinds(store, incident_id):
    return [event["kind"] for event in store.get(incident_id)["events"]]


def test_incident_closes_only_after_a_check(store, checker):
    incident_id = store.record(alert())
    store.record(alert(ended=5))
    assert store.get(incident_id)["status"] == "open"
    checker.run_once()
    incident = store.get(incident_id)
    assert incident["status"] == "resolved"
    assert incident["resolved_at"] == "2026-01-01T10:05:00.000+00:00"  # when the alert cleared
    assert incident["recovery"]["verified_at"] > incident["resolved_at"]
    assert "Ping: 30 of 30 answered" in incident["recovery"]["evidence"][0]
    assert kinds(store, incident_id) == ["opened", "cleared", "resolved"]


def test_cleared_alert_on_a_broken_device_stays_open(store, checks, checker):
    # The link is cut, then the device dies: DataLinkDown clears, but nothing is repaired.
    checks.facts = DOWN
    incident_id = store.record(alert())
    store.record(alert(ended=5))
    for _ in range(3):
        checker.run_once()
    incident = store.get(incident_id)
    assert incident["status"] == "open"
    assert "off, has crashed" in incident["recovery"]["problem"]
    assert kinds(store, incident_id) == ["opened", "cleared", "not confirmed"]
    checks.facts = HEALTHY
    checker.run_once()
    assert store.get(incident_id)["status"] == "resolved"
    assert store.get(incident_id)["recovery"]["problem"] is None


@pytest.mark.parametrize(
    "changes",
    [
        SNMP_UNKNOWN,
        {"pings": None, "answered": 0, "round_trip": None},
        {"metrics": False, "load_in": None, "load_out": None},
        {"load_in": None, "load_out": None},  # Prometheus answers, but has no reading yet
        {"load_out": 0.95},
        {"answered": 25},
    ],
)
def test_unknown_or_bad_results_never_close_an_incident(store, checks, checker, changes):
    checks.facts = replace(HEALTHY, **changes)
    incident_id = store.record(alert())
    store.record(alert(ended=5))
    checker.run_once()
    assert store.get(incident_id)["status"] == "open"


def test_firing_alert_is_left_alone(store, checks, checker):
    checks.alerts = {("DataLinkDown", "edge-router")}
    incident_id = store.record(alert())
    checker.run_once()
    assert checks.examined == []
    assert kinds(store, incident_id) == ["opened"]


def test_lost_resolved_message_is_noticed(store, checker):
    incident_id = store.record(alert())
    checker.run_once()  # no alert is firing
    assert store.get(incident_id)["status"] == "resolved"


def test_unknown_alerts_close_nothing(store, checks, checker):
    checks.alerts = None
    incident_id = store.record(alert())
    store.record(alert(ended=5))
    checker.run_once()
    assert store.get(incident_id)["status"] == "open"
    assert checks.examined == []


def test_alert_that_fires_again_during_the_check_keeps_it_open(store, checks, checker):
    incident_id = store.record(alert())
    store.record(alert(ended=5))
    checks.during_check = lambda: store.record(alert(6))
    checker.run_once()
    assert store.get(incident_id)["status"] == "open"
    assert store.get(incident_id)["recovery"] is None
    assert kinds(store, incident_id) == ["opened", "cleared", "fired again"]
    assert len(store.incidents()) == 1


def test_late_repeat_of_the_old_alert_does_not_cancel_the_recovery(store, checker):
    incident_id = store.record(alert())
    store.record(alert(ended=5))
    store.record(alert())
    checker.run_once()
    assert store.get(incident_id)["status"] == "resolved"


def test_prometheus_sees_the_alert_fire_again(store, checks, checker):
    incident_id = store.record(alert())
    store.record(alert(ended=5))
    checks.alerts = {("DataLinkDown", "edge-router")}
    checker.run_once()
    assert store.get(incident_id)["recovery"] is None
    assert store.get(incident_id)["status"] == "open"


def test_failure_between_clearing_and_verifying_opens_a_new_incident(store, checker):
    store.record(alert())
    store.record(alert(ended=5))
    checker.run_once()
    assert store.record(alert(6)) is not None
    assert len(store.incidents("open")) == 1


def test_one_check_serves_all_incidents_of_a_device(store, checks, checker):
    store.record(alert())
    store.record(alert(name="DeviceDown"))
    store.record(alert(device="web-server"))
    checker.run_once()
    assert sorted(checks.examined) == ["edge-router", "web-server"]
    assert store.incidents("open") == []


def test_monitoring_component_must_be_running(store, checks, checker):
    store.record(alert(name="MonitoringComponentDown", device="snmp-exporter"))
    checker.run_once()
    assert len(store.incidents("open")) == 1
    checks.components = {"snmp-exporter"}
    checker.run_once()
    assert store.incidents("open") == []
    assert checks.examined == []  # a name from outside the inventory is never probed


def test_background_loop_survives_a_failure(store, checks, checker):
    done = threading.Event()
    checks.during_check = done.set
    original, calls = checks.firing, []

    def fail_once():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("bug")
        return original()

    checks.firing = fail_once
    store.record(alert())
    checker.start()
    checker.wake()
    assert done.wait(5)
    checker.stop()


def test_database_from_phase_5_still_opens(tmp_path):
    path = str(tmp_path / "old.db")
    store = IncidentStore(path)
    first, second = store.record(alert()), store.record(alert(device="web-server"))
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE recoveries")
        db.execute(
            "UPDATE incidents SET status = 'resolved', resolved_at = started_at WHERE id = ?",
            (first,),
        )
    store = IncidentStore(path)
    assert store.get(first)["recovery"] is None
    assert [incident["id"] for incident in store.open_incidents()] == [second]


def test_prometheus_answers_are_understood():
    network = FakeNetwork()
    checks = Checks("http://blackbox", "http://snmp", "http://prometheus", network.fetch)
    network.rows = [({"alertname": "DeviceDown", "device": "edge-router"}, "1")]
    assert checks.firing() == {("DeviceDown", "edge-router")}
    assert checks.running_components() == {"edge-router"}
    network.down = {"prometheus"}
    assert checks.firing() is None
    assert checks.running_components() is None
