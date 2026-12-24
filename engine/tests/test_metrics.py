from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from netmon_engine import metrics
from netmon_engine.app import create_app
from netmon_engine.metrics import render
from netmon_engine.models import Alert
from netmon_engine.store import IncidentStore


@pytest.fixture
def store(tmp_path):
    return IncidentStore(str(tmp_path / "test.db"))


def incident(store, number, *, ago=100, recovered=False, device="edge-router"):
    now = datetime.now(UTC)
    incident_id = store.record(
        Alert(
            status="firing",
            fingerprint=str(number),
            labels={"alertname": "DeviceDown", "device": device},
            startsAt=now - timedelta(seconds=ago),
            endsAt=now,
        )
    )
    if recovered:
        store.clear(incident_id, now)
        [cleared_at] = [i["cleared_at"] for i in store.open_incidents() if i["id"] == incident_id]
        store.close(incident_id, cleared_at, [])
    return incident_id


def values(store):
    lines = [line for line in render(store).splitlines() if not line.startswith("#")]
    return dict(line.rsplit(" ", 1) for line in lines)


def test_empty_database_reports_zero(store):
    assert values(store) == {"netmon_open_incidents": "0"}


def test_counts_and_recovery_times(store):
    incident(store, 1, ago=100, recovered=True)
    incident(store, 2, ago=300, recovered=True)
    last = incident(store, 3, ago=50)
    store.add_diagnosis(last, "device_unreachable", "", "", [])
    found = values(store)
    assert found["netmon_open_incidents"] == "1"
    assert found['netmon_incidents_total{alertname="DeviceDown",device="edge-router"}'] == "3"
    assert float(found['netmon_recovery_seconds_sum{alertname="DeviceDown"}']) == pytest.approx(
        400, abs=2
    )
    assert found['netmon_recovery_seconds_count{alertname="DeviceDown"}'] == "2"
    [duration] = [value for key, value in found.items() if 'status="open"' in key]
    assert float(duration) == pytest.approx(50, abs=2)
    assert any('cause="device_unreachable"' in key for key in found)


def test_only_recent_incidents_are_listed_but_all_open_ones_come_first(store, monkeypatch):
    monkeypatch.setattr(metrics, "RECENT", 5)
    still_open = incident(store, 0)
    for number in range(1, 10):
        incident(store, number, recovered=True)
    listed = [key for key in values(store) if key.startswith("netmon_incident_seconds")]
    assert len(listed) == 5
    assert f'id="{still_open}"' in listed[0]


def test_labels_are_escaped(store):
    incident(store, 1, device='a"b\\c\nd')
    assert 'device="a\\"b\\\\c\\nd"' in render(store)


def test_metrics_need_the_token(store):
    client = TestClient(create_app(store, "token"))
    assert client.get("/metrics").status_code == 401
    answer = client.get("/metrics", headers={"Authorization": "Bearer token"})
    assert answer.status_code == 200
    assert "netmon_open_incidents 0" in answer.text
