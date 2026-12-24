import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from netmon_engine import response
from netmon_engine.models import Alert
from netmon_engine.response import Responder, SshRunner
from netmon_engine.store import IncidentStore


class FakeChecks:
    def __init__(self):
        self.snmp = False

    def answers_snmp(self, _device):
        return self.snmp


class FakeDevice:
    """Restarting the agent repairs it, unless told otherwise."""

    def __init__(self, checks):
        self.checks = checks
        self.ran = []
        self.error = None
        self.repairs = True

    def __call__(self, device, action):
        self.ran.append((device, action))
        if self.error is None and self.repairs:
            self.checks.snmp = True
        return self.error


@pytest.fixture
def store(tmp_path):
    return IncidentStore(str(tmp_path / "test.db"))


@pytest.fixture
def checks():
    return FakeChecks()


@pytest.fixture
def device(checks):
    return FakeDevice(checks)


@pytest.fixture
def respond(store, checks, device, monkeypatch):
    monkeypatch.setattr(response, "CONFIRM_TIMEOUT", 0.1)

    def respond(incident_id, mode="active"):
        responder = Responder(store, checks, device, ["web-server"], mode)
        responder._respond(incident_id)
        responder.stop()
        return store.get(incident_id)["response"]

    return respond


def incident(store, cause="snmp_unavailable", device="web-server", number=0):
    incident_id = store.record(
        Alert(
            status="firing",
            fingerprint=f"{device}-{number}",
            labels={"alertname": "SnmpUnavailable", "device": device},
            startsAt=datetime.now(UTC),
            endsAt=datetime.now(UTC),
        )
    )
    store.add_diagnosis(incident_id, cause, "summary", "action", [])
    return incident_id


def test_active_mode_repairs_and_confirms(store, device, respond):
    incident_id = incident(store)
    result = respond(incident_id)
    assert device.ran == [("web-server", "restart-snmp")]
    assert result["state"] == "succeeded"
    kinds = [event["kind"] for event in store.get(incident_id)["events"]]
    assert kinds[-2:] == ["response", "response succeeded"]


def test_dry_run_never_executes(store, device, respond):
    result = respond(incident(store), "dry-run")
    assert device.ran == []
    assert (result["state"], result["detail"]) == (
        "dry-run",
        "Would run restart-snmp on web-server",
    )


def test_unknown_mode_is_refused(store, checks, device):
    with pytest.raises(ValueError, match="mode"):
        Responder(store, checks, device, [], "Active")


@pytest.mark.parametrize(
    "cause", ["device_unreachable", "interface_disabled", "link_saturated", "monitoring_fault"]
)
def test_other_causes_get_no_response(store, device, respond, cause):
    assert respond(incident(store, cause)) is None
    assert device.ran == []


def test_device_outside_the_inventory_is_never_touched(store, device, respond):
    assert respond(incident(store, device="-oProxyCommand=evil")) is None
    assert device.ran == []


@pytest.mark.parametrize("answer", [True, None])
def test_nothing_is_done_if_the_fault_is_gone_or_unknown(store, checks, device, respond, answer):
    checks.snmp = answer
    assert respond(incident(store)) is None
    assert device.ran == []


def test_cleared_incident_gets_no_response(store, device, respond):
    incident_id = incident(store)
    store.clear(incident_id, datetime.now(UTC))
    assert respond(incident_id) is None
    assert device.ran == []


def test_accepted_command_that_repairs_nothing_is_a_failure(store, device, respond):
    device.repairs = False
    result = respond(incident(store))
    assert result["state"] == "failed"
    assert "still does not answer" in result["detail"]


def test_ssh_error_is_reported(store, device, respond):
    device.error = "Permission denied"
    assert respond(incident(store))["detail"] == "restart-snmp failed: Permission denied"


def test_an_incident_is_answered_only_once(store, checks, device, respond):
    incident_id = incident(store)
    respond(incident_id)
    checks.snmp = False
    respond(incident_id)
    assert len(device.ran) == 1


def test_repeated_repairs_stop_and_ask_for_a_person(store, checks, device, respond):
    states = []
    for number in range(5):
        checks.snmp = False
        states.append(respond(incident(store, number=number))["state"])
    assert states == ["succeeded"] * 3 + ["refused"] * 2
    assert len(device.ran) == 3


def test_old_repairs_and_dry_runs_do_not_count(store, respond):
    for number in range(3):
        respond(incident(store, number=number), "dry-run")
    assert store.repairs("web-server", timedelta(minutes=10)) == 0
    assert respond(incident(store, number=9))["state"] == "succeeded"
    assert store.repairs("web-server", timedelta(minutes=10)) == 1
    assert store.repairs("web-server", timedelta(0)) == 0


def test_interrupted_repair_is_not_repeated(store, checks, device):
    interrupted, waiting = incident(store, number=1), incident(store, number=2)
    store.begin_response(interrupted, "restart-snmp", "running")
    responder = Responder(store, checks, device, ["web-server"], "active")
    responder.start()
    responder._pool.shutdown(wait=True)
    assert store.get(interrupted)["response"]["state"] == "failed"
    assert store.get(waiting)["response"]["state"] == "succeeded"
    assert len(device.ran) == 1


def test_ssh_verifies_the_device_and_uses_no_shell(monkeypatch):
    calls = []

    def fake_run(command, **options):
        calls.append((command, options))
        return subprocess.CompletedProcess(command, 255, "", "@@@@@\r\nHost key\x1b[31m failed\r\n")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert SshRunner(Path("/ssh"))("web-server", "restart-snmp") == "Host key [31m failed"
    [(command, options)] = calls
    assert "StrictHostKeyChecking=yes" in command
    assert command[-3:] == ["--", "repair@web-server", "restart-snmp"]
    assert "shell" not in options
