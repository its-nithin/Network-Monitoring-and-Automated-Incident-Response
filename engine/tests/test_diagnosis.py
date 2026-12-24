import json
import threading
import time
import urllib.error
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from netmon_engine.app import create_app
from netmon_engine.checks import PINGS, Checks, Diagnoser
from netmon_engine.diagnosis import Facts, describe, diagnose
from netmon_engine.models import Alert
from netmon_engine.store import IncidentStore

HEALTHY = Facts(
    pings=30,
    answered=30,
    round_trip=0.0002,
    usual_round_trip=0.0001,
    snmp=True,
    enabled=True,
    link_up=True,
    metrics=True,
    load_in=0.0,
    load_out=0.0,
    errors=0,
)
NO_PING = {"answered": 0, "round_trip": None}
NO_SNMP = {"snmp": False, "enabled": None, "link_up": None, "load_in": None, "load_out": None}
SNMP_UNKNOWN = {**NO_SNMP, "snmp": None}


@pytest.mark.parametrize(
    ("changes", "cause"),
    [
        ({**NO_PING, **NO_SNMP}, "device_unreachable"),
        ({**NO_PING, "enabled": False, "link_up": False}, "interface_disabled"),
        ({**NO_PING, "link_up": False}, "link_lost"),
        (NO_PING, "path_blocked"),
        (NO_SNMP, "snmp_unavailable"),
        ({"load_out": 0.95}, "link_saturated"),
        ({"load_in": 0.95}, "link_saturated"),
        ({"load_out": 0.95, "answered": 20, "round_trip": 0.3}, "link_saturated"),
        ({"answered": 21}, "packet_loss"),
        ({"answered": 21, "errors": 12}, "faulty_interface"),
        ({"answered": 21, "round_trip": 0.2}, "degraded_path"),
        ({"round_trip": 0.2}, "slow_path"),
        ({}, "cleared"),
        ({"answered": 29}, "cleared"),
        # A check that could not run must not be blamed on the device.
        ({"pings": None, "answered": 0, "round_trip": None}, "monitoring_fault"),
        ({**NO_PING, **SNMP_UNKNOWN}, "monitoring_fault"),
        (SNMP_UNKNOWN, "monitoring_fault"),
        ({"metrics": False, "load_in": None, "load_out": None}, "monitoring_fault"),
        # The remaining checks can still be enough.
        ({**SNMP_UNKNOWN, "answered": 21}, "packet_loss"),
        # Just after a restart, Prometheus answers but has no reading yet.
        ({"load_in": None, "load_out": None}, "no_reading"),
    ],
)
def test_cause_follows_from_the_evidence(changes, cause):
    assert diagnose(replace(HEALTHY, **changes)).cause == cause


def test_link_load_is_only_ruled_out_if_it_was_measured():
    for changes in ({"answered": 21}, {"round_trip": 0.2}, {"answered": 21, "round_trip": 0.2}):
        measured = diagnose(replace(HEALTHY, **changes))
        assert measured.summary.endswith("and its link is not full")
        unknown = diagnose(replace(HEALTHY, **changes, load_out=None))
        assert unknown.cause == measured.cause
        assert unknown.summary.endswith("but its link load could not be checked")


def test_saturation_names_the_direction():
    assert "outbound" in diagnose(replace(HEALTHY, load_out=0.95)).summary
    assert "inbound" in diagnose(replace(HEALTHY, load_in=0.95)).summary


def test_evidence_is_described_in_words():
    assert describe(replace(HEALTHY, round_trip=0.2002, load_out=0.95)) == [
        "Ping: 30 of 30 answered, 200.2 ms on average (usually 0.1 ms)",
        "SNMP: answered",
        "Data interface: switched on, link up",
        "Link load: 95% outbound, 0% inbound",
        "Interface errors in the last 5 minutes: 0",
    ]
    assert describe(Facts()) == ["Ping: could not be checked", "SNMP: could not be checked"]


class FakeNetwork:
    """Stands in for both exporters and Prometheus."""

    def __init__(self):
        self.lost = 0
        self.snmp = (200, 1, 1)  # status, ifAdminStatus, ifOperStatus
        self.load = {"in": "0.01", "out": "0.02"}
        self.down = set()  # parts of the monitoring that refuse connections
        self.urls = []
        self.rows = None  # overrides Prometheus's answer
        self.pinged = 0
        self.lock = threading.Lock()

    def fetch(self, url, headers):
        with self.lock:
            self.urls.append(url)
            if any(name in url for name in self.down):
                raise urllib.error.URLError("refused")
            if "blackbox" in url:
                self.pinged += 1
                ok = self.pinged > self.lost
                rtt = "0.0002" if ok else "0"
                return 200, (
                    f'x 1\nprobe_icmp_duration_seconds{{phase="rtt"}} {rtt}\n'
                    f"probe_success {int(ok)}\n"
                )
            if "snmp" in url:
                if isinstance(self.snmp, Exception):
                    raise self.snmp
                status, admin, oper = self.snmp
                labels = 'ifAlias="",ifDescr="{0}",ifIndex="2",ifName="{0}"'
                return status, "".join(
                    f"ifAdminStatus{{{labels.format(name)}}} {a}\n"
                    f"ifOperStatus{{{labels.format(name)}}} {o}\n"
                    for name, a, o in (("mgmt0", 1, 1), ("data0", admin, oper))
                )
            if self.rows is not None:
                rows = self.rows
            elif "link_utilization" in url:
                rows = [({"direction": d}, value) for d, value in self.load.items()]
            elif "increase" in url:
                rows = [({}, "0")]
            else:
                rows = [({}, "NaN")]
            result = [{"metric": labels, "value": [0, value]} for labels, value in rows]
            return 200, json.dumps({"data": {"result": result}})


@pytest.fixture
def network():
    return FakeNetwork()


@pytest.fixture
def checks(network):
    return Checks("http://blackbox", "http://snmp", "http://prometheus", network.fetch)


def run(checks):
    return checks.run("edge-router", datetime.now(UTC))


def test_healthy_device(checks):
    facts = run(checks)
    assert (facts.pings, facts.answered, facts.snmp) == (PINGS, PINGS, True)
    assert (facts.enabled, facts.link_up, facts.metrics) == (True, True, True)
    assert (facts.load_in, facts.load_out, facts.errors) == (0.01, 0.02, 0)
    assert facts.usual_round_trip is None  # NaN means no history


def test_lost_pings_do_not_lower_the_average(network, checks):
    network.lost = 10
    facts = run(checks)
    assert facts.answered == PINGS - 10
    assert facts.round_trip == pytest.approx(0.0002)


def test_status_is_read_from_the_data_interface(network, checks):
    network.snmp = (200, 1, 2)
    facts = run(checks)
    # Discards mean full queues, not faulty hardware, so they must not count as errors.
    assert not any("Discards" in url for url in network.urls)
    assert (facts.enabled, facts.link_up) == (True, False)


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ((500, 1, 1), False),  # the device did not answer the exporter
        (TimeoutError(), False),  # a hung agent keeps the exporter waiting
        ((400, 1, 1), None),  # the exporter is misconfigured
        (ConnectionResetError(), None),
        (urllib.error.URLError("refused"), None),
    ],
)
def test_silent_device_is_told_apart_from_a_broken_exporter(network, checks, answer, expected):
    network.snmp = answer
    facts = run(checks)
    assert facts.snmp is expected
    assert facts.load_out is None  # an old reading must not be used


@pytest.mark.parametrize("part", ["blackbox", "snmp", "prometheus"])
def test_broken_monitoring_is_reported_as_such(network, checks, part):
    network.down = {part}
    assert diagnose(run(checks)).cause == "monitoring_fault"


@pytest.fixture
def store(tmp_path):
    return IncidentStore(str(tmp_path / "test.db"))


def open_incident(store, device="edge-router"):
    return store.record(
        Alert(
            status="firing",
            fingerprint=f"fp-{device}",
            labels={"alertname": "DataLinkDown", "device": device},
            startsAt=datetime.now(UTC) - timedelta(seconds=5),
            endsAt=datetime.now(UTC),
        )
    )


def wait_for_diagnosis(store, incident_id):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if diagnosis := store.get(incident_id)["diagnosis"]:
            return diagnosis
        time.sleep(0.01)
    pytest.fail("no diagnosis")


def test_new_incident_is_diagnosed_with_evidence(store, network, checks):
    network.lost = PINGS
    network.snmp = (200, 2, 2)
    store.add_log("edge-router", 3, "link", "down", datetime.now(UTC) - timedelta(seconds=25))
    incident_id = open_incident(store)
    diagnoser = Diagnoser(store, checks, ["edge-router"])
    diagnoser.submit(incident_id)
    diagnosis = wait_for_diagnosis(store, incident_id)
    diagnoser.stop()
    assert diagnosis["cause"] == "interface_disabled"
    assert f"Ping: 0 of {PINGS} answered" in diagnosis["evidence"]
    assert diagnosis["evidence"][-1] == 'Device log, 20 s before the alert: "link: down"'
    assert "diagnosed" in [event["kind"] for event in store.get(incident_id)["events"]]


def test_only_inventory_devices_are_probed(store, network, checks):
    incident_id = open_incident(store, device="snmp-exporter")
    diagnoser = Diagnoser(store, checks, ["edge-router"])
    diagnoser._run(incident_id)
    diagnoser.stop()
    assert network.urls == []
    assert store.get(incident_id)["diagnosis"] is None


def test_restart_diagnoses_what_was_missed(store, checks):
    incident_id = open_incident(store)
    diagnoser = Diagnoser(store, checks, ["edge-router"])
    diagnoser.start()
    assert wait_for_diagnosis(store, incident_id)["cause"] == "cleared"
    diagnoser.stop()
    assert store.undiagnosed() == []


def test_failed_diagnosis_does_not_stop_the_next_one(store, checks, monkeypatch, caplog):
    done = []
    diagnoser = Diagnoser(store, checks, ["edge-router", "web-server"], done.append)
    original = Checks.run

    def run_or_crash(self, device, started_at):
        if device == "edge-router":
            raise RuntimeError("bug")
        return original(self, device, started_at)

    monkeypatch.setattr(Checks, "run", run_or_crash)
    first = open_incident(store)
    diagnoser.submit(first)
    second = open_incident(store, "web-server")
    diagnoser.submit(second)
    assert wait_for_diagnosis(store, second)
    diagnoser.stop()
    assert "Failed to diagnose incident" in caplog.text
    assert sorted(done) == [first, second]  # the packets are captured either way


def test_slow_diagnosis_does_not_delay_alerts(store, checks, monkeypatch):
    release = threading.Event()
    original = Checks.run

    def slow_run(self, device, started_at):
        release.wait(5)
        return original(self, device, started_at)

    monkeypatch.setattr(Checks, "run", slow_run)
    diagnoser = Diagnoser(store, checks, ["edge-router"])
    app = create_app(store, "token", diagnoser=diagnoser)
    now = datetime.now(UTC).isoformat()
    alert = {
        "status": "firing",
        "fingerprint": "fp",
        "labels": {"alertname": "DeviceDown", "device": "edge-router"},
        "startsAt": now,
        "endsAt": now,
    }
    with TestClient(app, headers={"Authorization": "Bearer token"}) as client:
        began = time.monotonic()
        for _ in range(2):  # a repeated alert must not start a second diagnosis
            assert client.post("/api/v1/alerts", json={"alerts": [alert]}).status_code == 204
        assert time.monotonic() - began < 2
        [incident] = client.get("/api/v1/incidents").json()
        assert store.get(incident["id"])["diagnosis"] is None
        release.set()
        assert wait_for_diagnosis(store, incident["id"])
