import json
import urllib.error
from datetime import UTC, datetime, timedelta

import pytest

from netmon_engine import notify
from netmon_engine.models import Alert
from netmon_engine.notify import Notifier, encode
from netmon_engine.store import IncidentStore

SLACK = "https://hooks.slack.com/services/SECRET"
DISCORD = "https://discord.com/api/webhooks/1/SECRET"


@pytest.fixture
def store(tmp_path):
    return IncidentStore(str(tmp_path / "test.db"))


@pytest.fixture
def inbox():
    return []


@pytest.fixture
def notifier(store, inbox):
    return Notifier(store, SLACK, lambda _url, body: inbox.append(json.loads(body)["text"]))


def incident(store, *, ago=5, device="edge-router", diagnosed=True, number=1):
    now = datetime.now(UTC)
    incident_id = store.record(
        Alert(
            status="firing",
            fingerprint=f"{device}-{number}",
            labels={"alertname": "DeviceDown", "device": device},
            annotations={"summary": f"{device} is down"},
            startsAt=now - timedelta(seconds=ago),
            endsAt=now,
        )
    )
    if diagnosed:
        store.add_diagnosis(incident_id, "device_unreachable", "It is off", "Check the power", [])
    return incident_id


def recover(store, incident_id):
    store.clear(incident_id, datetime.now(UTC))
    [cleared_at] = [i["cleared_at"] for i in store.open_incidents() if i["id"] == incident_id]
    store.close(incident_id, cleared_at, [])


def test_one_message_when_it_opens_and_one_when_it_recovers(store, notifier, inbox):
    incident_id = incident(store)
    for _ in range(3):
        notifier.run_once()
    assert inbox == [
        f"🔴 Incident {incident_id}: edge-router is down\n"
        "Probable cause: It is off\nNext step: Check the power"
    ]
    recover(store, incident_id)
    for _ in range(3):
        notifier.run_once()
    assert len(inbox) == 2
    assert "edge-router has recovered" in inbox[1]
    assert "DeviceDown lasted 5 s" in inbox[1]


def test_waits_for_the_diagnosis_but_not_forever(store, notifier, inbox):
    incident_id = incident(store, diagnosed=False)
    notifier.run_once()
    assert inbox == []
    store.add_diagnosis(incident_id, "x", "It is off", "Check", [])
    notifier.run_once()
    assert len(inbox) == 1
    # Alerts about the monitoring itself never get a diagnosis.
    incident(store, device="snmp-exporter", diagnosed=False, ago=60)
    notifier.run_once()
    assert inbox[1].endswith("snmp-exporter is down")


@pytest.mark.parametrize("state", ["failed", "refused"])
def test_failed_repairs_are_reported(store, notifier, inbox, state):
    incident_id = incident(store)
    store.begin_response(incident_id, "restart-snmp", "running")
    notifier.run_once()
    assert len(inbox) == 1  # nothing to report while it runs
    store.finish_response(incident_id, state, "no answer")
    notifier.run_once()
    notifier.run_once()
    assert inbox[1:] == [
        f"🟠 Incident {incident_id}: automated repair of edge-router {state}\nno answer"
    ]


def test_successful_repair_is_part_of_the_recovery_message(store, notifier, inbox):
    incident_id = incident(store)
    store.begin_response(incident_id, "restart-snmp", "running")
    store.finish_response(incident_id, "succeeded", "done")
    notifier.run_once()
    recover(store, incident_id)
    notifier.run_once()
    assert len(inbox) == 2
    assert "Repaired automatically" in inbox[1]


def test_turning_it_on_sends_no_old_news(store, notifier, inbox):
    for number in range(5):
        recover(store, incident(store, number=number))
    notifier.run_once()
    assert inbox == []


def test_old_recovery_is_no_longer_news(store, notifier, inbox, monkeypatch):
    incident_id = incident(store)
    notifier.run_once()
    recover(store, incident_id)
    monkeypatch.setattr(notify, "MAX_AGE", timedelta(0))
    notifier.run_once()
    assert len(inbox) == 1


def test_failed_delivery_is_tried_again_later(store, inbox, monkeypatch, caplog):
    clock = [1000.0]
    monkeypatch.setattr(notify.time, "monotonic", lambda: clock[0])
    calls = []

    def flaky(url, body):
        calls.append(1)
        if len(calls) < 3:
            raise urllib.error.HTTPError(url, 503, f"busy {url}", {}, None)
        inbox.append(json.loads(body)["text"])

    notifier = Notifier(store, SLACK, flaky)
    incident(store)
    notifier.run_once()
    notifier.run_once()
    assert len(calls) == 1  # it waits before trying again
    for _ in range(2):
        clock[0] += 60
        notifier.run_once()
    assert len(calls) == 3
    assert len(inbox) == 1
    assert "503" in caplog.text
    assert "SECRET" not in caplog.text


def test_restart_sends_nothing_twice(store, notifier, inbox):
    incident(store)
    notifier.run_once()
    Notifier(store, SLACK, lambda _url, body: inbox.append(body)).run_once()
    assert len(inbox) == 1


def test_text_cannot_mention_people_or_format():
    text = ["<!channel> <@U1> a & b", "@everyone [x](http://evil) *bold*"]
    slack = json.loads(encode(SLACK, text))
    assert slack["text"].startswith("&lt;!channel&gt; &lt;@U1&gt; a &amp; b")
    assert slack["mrkdwn"] is False
    discord = json.loads(encode(DISCORD, text))
    assert discord["allowed_mentions"] == {"parse": []}
    assert "\\[x\\]\\(http://evil\\) \\*bold\\*" in discord["content"]
    assert len(json.loads(encode(DISCORD, ["*" * 5000]))["content"]) <= 2000


@pytest.mark.parametrize(
    "url", ["http://hooks.slack.com/SECRET", "file:///etc/SECRET", "SECRET", "https://", "http://"]
)
def test_unsafe_address_is_refused_without_repeating_it(store, url):
    with pytest.raises(ValueError, match="https") as error:
        Notifier(store, url)
    assert "SECRET" not in str(error.value)


def test_container_on_the_same_network_may_use_http(store):
    Notifier(store, "http://receiver:8080/hook")
