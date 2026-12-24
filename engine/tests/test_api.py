from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from netmon_engine.app import create_app
from netmon_engine.store import IncidentStore

TOKEN = "test-token"
START = "2026-01-01T10:00:00.123456789Z"  # Alertmanager sends nanoseconds
END = "2026-01-01T10:05:00Z"


@pytest.fixture
def store(tmp_path):
    return IncidentStore(str(tmp_path / "test.db"))


@pytest.fixture
def client(store):
    app = create_app(store, TOKEN)
    client = TestClient(app, headers={"Authorization": f"Bearer {TOKEN}"})
    client.store = store
    return client


def alert(status="firing", device="edge-router", starts_at=START):
    return {
        "status": status,
        "fingerprint": f"fp-{device}",
        "labels": {"alertname": "DeviceDown", "device": device, "severity": "critical"},
        "annotations": {"summary": f"{device} is down"},
        "startsAt": starts_at,
        "endsAt": END if status == "resolved" else "0001-01-01T00:00:00Z",
    }


def send(client, *alerts):
    """Send alerts, and play a recovery check that finds every device healthy."""
    response = client.post("/api/v1/alerts", json={"version": "4", "alerts": list(alerts)})
    assert response.status_code == 204, response.text
    for incident in client.store.open_incidents():
        if incident["cleared_at"]:
            assert client.store.close(incident["id"], incident["cleared_at"], [])


def incidents(client, **params):
    return client.get("/api/v1/incidents", params=params).json()


def test_firing_alert_opens_an_incident(client):
    send(client, alert())
    [incident] = incidents(client)
    assert incident["status"] == "open"
    assert incident["device"] == "edge-router"
    assert incident["alertname"] == "DeviceDown"
    assert incident["started_at"] == "2026-01-01T10:00:00.123+00:00"


def test_repeated_alert_does_not_duplicate(client):
    send(client, alert())
    send(client, alert())
    [incident] = incidents(client)
    detail = client.get(f"/api/v1/incidents/{incident['id']}").json()
    assert [event["kind"] for event in detail["events"]] == ["opened"]


def test_resolved_alert_closes_the_incident(client):
    send(client, alert())
    send(client, alert("resolved"))
    [incident] = incidents(client)
    assert incident["status"] == "resolved"
    assert incident["resolved_at"] == "2026-01-01T10:05:00.000+00:00"
    detail = client.get(f"/api/v1/incidents/{incident['id']}").json()
    assert [event["kind"] for event in detail["events"]] == ["opened", "cleared", "resolved"]


def test_late_firing_repeat_does_not_reopen(client):
    send(client, alert())
    send(client, alert("resolved"))
    send(client, alert())
    [incident] = incidents(client)
    assert incident["status"] == "resolved"


def test_new_failure_opens_a_new_incident(client):
    send(client, alert())
    send(client, alert("resolved"))
    send(client, alert(starts_at="2026-01-01T11:00:00Z"))
    assert [i["status"] for i in incidents(client)] == ["open", "resolved"]


def test_resolved_alert_never_seen_firing_is_still_recorded(client):
    send(client, alert("resolved"))
    [incident] = incidents(client)
    assert incident["status"] == "resolved"


def test_filter_by_status(client):
    send(client, alert(), alert("resolved", device="web-server"))
    assert [i["device"] for i in incidents(client, status="open")] == ["edge-router"]
    assert [i["device"] for i in incidents(client, status="resolved")] == ["web-server"]


@pytest.mark.parametrize("header", [None, "Bearer wrong", "Basic abc"])
def test_api_rejects_bad_credentials(client, header):
    client.headers.pop("Authorization")
    headers = {"Authorization": header} if header else {}
    assert client.get("/api/v1/incidents", headers=headers).status_code == 401
    assert client.post("/api/v1/alerts", json={"alerts": []}, headers=headers).status_code == 401


def test_health_needs_no_token(client):
    client.headers.pop("Authorization")
    assert client.get("/healthz").json() == {
        "status": "ok",
        "responses": "off",
        "notifications": "off",
    }


def test_malformed_alert_is_rejected(client):
    assert client.post("/api/v1/alerts", json={"alerts": [{"status": "firing"}]}).status_code == 422
    assert incidents(client) == []


def test_unknown_incident_is_404(client):
    assert client.get("/api/v1/incidents/999").status_code == 404


def test_empty_token_is_refused(tmp_path):
    with pytest.raises(ValueError, match="token"):
        create_app(IncidentStore(str(tmp_path / "test.db")), "")


def test_refired_alert_after_a_monitoring_restart_keeps_one_incident(client):
    send(client, alert())
    send(client, alert(starts_at="2026-01-01T10:03:00Z"))
    assert len(incidents(client)) == 1
    send(client, alert("resolved", starts_at="2026-01-01T10:03:00Z"))
    [incident] = incidents(client)
    assert incident["status"] == "resolved"


def test_late_resolve_of_an_old_failure_does_not_close_a_new_one(client):
    send(client, alert())
    send(client, alert("resolved"))
    send(client, alert(starts_at="2026-01-01T11:00:00Z"))
    send(client, alert("resolved"))
    assert [i["status"] for i in incidents(client)] == ["open", "resolved"]


def test_resent_resolve_after_a_monitoring_restart_adds_no_incident(client):
    # The re-fired alert was merged into the first incident, then its resolve is sent twice.
    refired = "2026-01-01T10:03:00Z"
    send(client, alert())
    send(client, alert(starts_at=refired))
    send(client, alert("resolved", starts_at=refired))
    send(client, alert("resolved", starts_at=refired))
    assert len(incidents(client)) == 1


FIRED = datetime(2026, 1, 1, 10, 0, tzinfo=UTC)


def timeline(client):
    [incident] = incidents(client)
    events = client.get(f"/api/v1/incidents/{incident['id']}").json()["events"]
    return [event["message"] for event in events if event["kind"] == "syslog"]


def test_timeline_includes_the_devices_own_logs_from_around_the_failure(client, store):
    def add(message, at, device="edge-router"):
        store.add_log(device, 3, "link", message, at)

    add("too early", FIRED - timedelta(minutes=3))
    add("link down", FIRED - timedelta(seconds=30))
    add("other device", FIRED, device="web-server")
    add("link up", FIRED + timedelta(minutes=4))
    add("after the end", datetime.now(UTC) + timedelta(hours=1))
    send(client, alert())
    assert timeline(client) == ["link: link down", "link: link up"]
    send(client, alert("resolved"))
    assert timeline(client) == ["link: link down", "link: link up"]


def test_timeline_is_in_time_order_and_names_the_severity(client, store):
    send(client, alert())
    store.add_log("edge-router", 3, "link", "down", FIRED)
    [incident] = incidents(client)
    first, second = client.get(f"/api/v1/incidents/{incident['id']}").json()["events"]
    assert (first["kind"], first["severity"]) == ("syslog", "error")
    assert (second["kind"], second["severity"]) == ("opened", None)


def test_noisy_device_does_not_push_out_severe_logs(client, store):
    for number in range(150):
        store.add_log("edge-router", 6, "chat", str(number), FIRED + timedelta(seconds=number))
    store.add_log("edge-router", 3, "link", "down", FIRED + timedelta(seconds=200))
    send(client, alert("resolved"))
    logs = timeline(client)
    assert len(logs) == 100
    assert logs[-1] == "link: down"
