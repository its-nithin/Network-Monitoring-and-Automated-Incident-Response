import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from netmon_engine import capture
from netmon_engine.app import create_app
from netmon_engine.capture import Recorder, parse, summarize
from netmon_engine.models import Alert
from netmon_engine.store import IncidentStore

DEVICE, MONITOR, SINK = "172.22.0.3", "172.22.0.5", "172.22.0.6"
ALERT = 1000.0
END = 1010.0


def ip(at, source, target, *, icmp="", seq="", port="", again="", length=70):
    ident = "7" if icmp else ""
    return f"{at}\t{length}\t{source}\t{target}\t{icmp}\t{ident}\t{seq}\t{port}\t{again}\t\t\t"


def arp(at, opcode, source, target):
    return f"{at}\t42\t\t\t\t\t\t\t\t{opcode}\t{source}\t{target}"


def ping(at, seq, delay=0.0002):
    """A ping, and its reply unless delay is None."""
    lines = [ip(at, MONITOR, DEVICE, icmp="8", seq=seq)]
    if delay is not None:
        lines.append(ip(at + delay, DEVICE, MONITOR, icmp="0", seq=seq))
    return lines


def findings(lines):
    return summarize(parse("\n".join(lines)), DEVICE, ALERT, END)


def test_healthy_device():
    lines = [line for i in range(70) for line in ping(ALERT - 60 + i, i)]
    assert findings(lines) == [
        "140 packets, from 60 s before the alert to 9 s after the alert",
        "Pings: all 69 got a reply",  # the last one was too close to the end to count
        "Replies took 0.2 to 0.2 ms",
    ]


def test_loss_is_counted_and_located():
    lines = [
        line
        for i in range(60)
        for line in ping(ALERT - 60 + i, i, None if i >= 20 and i % 4 == 0 else 0.0002)
    ]
    text = findings(lines + ping(END - 5, 99))
    assert (
        "Pings: 10 of 61 got no reply, the first one 40 s before the alert (24% lost since then)"
        in text
    )
    assert any("check those first" in line for line in text)
    assert not any("last heard" in line for line in text)


def test_ping_without_time_to_answer_is_not_lost():
    assert "Pings: all 1 got a reply" in findings(ping(END - 4, 1) + ping(END - 1, 2, None))


def test_slow_replies():
    text = findings(ping(ALERT - 50, 1) + ping(END - 5, 2, 0.2004))
    assert "Replies took 0.2 to 200.4 ms" in text


def test_cut_link_leaves_unanswered_arp_requests():
    lines = [
        *ping(ALERT - 25, 1),
        arp(ALERT - 25, "1", DEVICE, MONITOR),
        *(arp(ALERT - 20 + i, "1", MONITOR, DEVICE) for i in range(12)),
    ]
    text = findings(lines)
    assert "The device was last heard 25 s before the alert" in text
    assert "12 ARP requests for its address then got no answer" in text


def test_device_that_never_spoke():
    text = findings([arp(ALERT, "1", MONITOR, DEVICE)])
    assert "The device sent nothing at all" in text
    assert "1 ARP requests for its address then got no answer" in text


def test_busiest_flow_and_retransmissions():
    bulk = [ip(ALERT + i / 100, DEVICE, SINK, port="5001", length=1514) for i in range(900)]
    acks = [ip(ALERT + i / 100, SINK, DEVICE, port="41678", length=66) for i in range(99)]
    again = [ip(END, DEVICE, SINK, port="5001", again="1", length=1514)]
    text = findings(bulk + acks + again)
    assert f"Busiest flow: {DEVICE} to {SINK}, TCP port 5001, 1.4 MB (100% of the traffic)" in text
    assert "TCP: 1 of 1000 packets were retransmissions" in text


def test_no_packets():
    assert findings([]) == ["No packets to or from the device were seen"]


def resolve(url, _headers):
    """Answer like the blackbox exporter with debug=true."""
    if "edge-router" in url:
        return 200, f'level=DEBUG msg="Resolved target address" target=edge-router ip={DEVICE}\n'
    return 200, 'level=ERROR msg="Resolution with IP protocol failed" target=x\n'


@pytest.fixture
def store(tmp_path):
    return IncidentStore(str(tmp_path / "test.db"))


@pytest.fixture
def recorder(store, tmp_path):
    recorder = Recorder(store, tmp_path, "http://blackbox", ["edge-router", "web-server"], resolve)
    recorder.learn_addresses(recorder._devices)
    recorder.start()
    yield recorder
    recorder.stop()


@pytest.fixture
def analyzer(tmp_path):
    """Plays the analyzer container: answers every request with the given files."""
    now = time.time()
    answer = {"tsv": "\n".join([f"{now - 90}", *ping(now - 10, 1)]), "failed": None}
    requests = []
    stop = threading.Event()

    def serve():
        while not stop.wait(0.05):
            for path in (tmp_path / "requests").glob("[0-9]*"):
                requests.append((path.name, path.read_text()))
                path.unlink()
                if answer["failed"]:
                    (tmp_path / "results" / f"{path.name}.failed").write_text(answer["failed"])
                else:
                    (tmp_path / "files" / f"{path.name}.pcapng").write_bytes(b"packets")
                    draft = tmp_path / "results" / f"{path.name}.part"
                    draft.write_text(answer["tsv"])
                    draft.rename(draft.with_suffix(".tsv"))

    thread = threading.Thread(target=serve)
    thread.start()
    yield answer, requests
    stop.set()
    thread.join()


def open_incident(store, device="edge-router", *, name="PacketLoss", ago=5, resolved_ago=None):
    now = datetime.now(UTC)
    opened = store.record(
        Alert(
            status="firing" if resolved_ago is None else "resolved",
            fingerprint=f"fp-{name}-{device}",
            labels={"alertname": name, "device": device},
            startsAt=now - timedelta(seconds=ago),
            endsAt=now - timedelta(seconds=resolved_ago or 0),
        )
    )
    for incident in store.open_incidents():
        if incident["cleared_at"]:
            store.close(incident["id"], incident["cleared_at"], [])
    return opened


def wait_for_capture(store, incident_id):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if found := store.get(incident_id)["capture"]:
            return found
        time.sleep(0.01)
    pytest.fail("no capture")


def test_capture_is_saved_with_its_findings(store, recorder, analyzer):
    _, requests = analyzer
    incident_id = open_incident(store)
    recorder.submit(incident_id)
    saved = wait_for_capture(store, incident_id)
    assert saved["packets"] == 2
    assert "Pings: all 1 got a reply" in saved["findings"]
    [(name, request)] = requests
    address, start, end = request.split()
    assert (name, address) == (str(incident_id), DEVICE)
    assert 66 <= int(end) - int(start) <= 69  # 60 s before the alert, until just after now
    assert "captured" in [event["kind"] for event in store.get(incident_id)["events"]]


def test_capture_leaves_out_the_previous_failure(store, recorder, analyzer):
    _, requests = analyzer
    open_incident(store, name="DataLinkDown", ago=70, resolved_ago=35)
    open_incident(store, "web-server", name="DataLinkDown", ago=70, resolved_ago=10)
    open_incident(store, name="HighLatency", ago=20, resolved_ago=1)  # ended after the alert
    incident_id = open_incident(store)
    recorder.submit(incident_id)
    wait_for_capture(store, incident_id)
    [(_, request)] = requests
    _, start, end = request.split()
    assert 36 <= int(end) - int(start) <= 39


def test_recording_that_began_late_says_so(store, recorder, analyzer):
    answer, _ = analyzer
    answer["tsv"] = f"{time.time() - 15}"  # recorded other traffic, but none of this device
    incident_id = open_incident(store)
    recorder.submit(incident_id)
    assert wait_for_capture(store, incident_id)["findings"] == [
        "The recording only began 10 s before the alert, so the start may be missing",
        "No packets to or from the device were seen",
    ]


def test_empty_recording_is_a_failed_capture(store, recorder, analyzer):
    answer, _ = analyzer
    answer["tsv"] = "\n"
    incident_id = open_incident(store)
    recorder.submit(incident_id)
    saved = wait_for_capture(store, incident_id)
    assert (saved["packets"], saved["findings"]) == (None, ["The packet tap recorded no traffic"])


def test_missing_recording_is_not_reported_as_silence(store, recorder, analyzer):
    answer, _ = analyzer
    answer["failed"] = "tap\n"
    incident_id = open_incident(store)
    recorder.submit(incident_id)
    saved = wait_for_capture(store, incident_id)
    assert saved["packets"] is None
    assert saved["findings"] == ["The packet tap is not recording"]


def test_analyzer_that_does_not_answer(store, recorder, monkeypatch, tmp_path):
    monkeypatch.setattr(capture, "ANSWER_TIMEOUT", 0.1)
    incident_id = open_incident(store)
    recorder.submit(incident_id)
    saved = wait_for_capture(store, incident_id)
    assert saved["findings"] == ["The capture analyzer did not answer"]
    assert list((tmp_path / "requests").iterdir()) == []


def test_restart_captures_what_was_missed(store, tmp_path, analyzer):
    incident_id = open_incident(store)
    store.add_diagnosis(incident_id, "packet_loss", "summary", "action", [])

    def slow_resolve(url, headers):
        time.sleep(0.2)
        return resolve(url, headers)

    recorder = Recorder(store, tmp_path, "http://blackbox", ["edge-router"], slow_resolve)
    (tmp_path / "results").mkdir()
    (tmp_path / "results" / "7.tsv").write_text("left over")
    recorder.start()  # knows no addresses yet
    assert wait_for_capture(store, incident_id)["packets"] == 2
    recorder.stop()
    assert store.uncaptured() == []
    assert list((tmp_path / "results").iterdir()) == []


def test_planted_links_are_not_followed(store, recorder, analyzer, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("secret")
    incident_id = open_incident(store)
    try:
        (tmp_path / "requests" / f".{incident_id}").symlink_to(secret)
        (tmp_path / "files" / "99.pcapng").symlink_to(secret)
    except OSError:
        pytest.skip("Windows allows links only in developer mode")
    recorder.submit(incident_id)
    assert wait_for_capture(store, incident_id)["packets"] == 2
    assert secret.read_text() == "secret"
    assert recorder.file(99) is None


def test_unknown_address(store, recorder):
    incident_id = open_incident(store, "web-server")
    recorder.submit(incident_id)
    assert wait_for_capture(store, incident_id)["packets"] is None


def test_address_of_a_stopped_device_is_remembered_until_reused(store, tmp_path):
    current = {"edge-router": DEVICE}

    def fetch(url, _headers):
        device = "edge-router" if "edge-router" in url else "web-server"
        address = current.get(device)
        return 200, f'msg="Resolved target address" ip={address}\n' if address else ""

    recorder = Recorder(store, tmp_path, "http://blackbox", ["edge-router", "web-server"], fetch)
    recorder.learn_addresses(recorder._devices)
    current.clear()
    recorder.learn_addresses(recorder._devices)
    assert recorder._addresses == {"edge-router": DEVICE}
    current["web-server"] = DEVICE
    recorder.learn_addresses(recorder._devices)
    assert recorder._addresses == {"web-server": DEVICE}


def test_forged_address_is_ignored(store, tmp_path):
    def fetch(_url, _headers):
        return 200, 'msg="Resolved target address" ip=1.2.3.4;reboot\n'

    recorder = Recorder(store, tmp_path, "http://blackbox", ["edge-router"], fetch)
    recorder.learn_addresses(recorder._devices)
    assert recorder._addresses == {}


def test_old_captures_are_deleted(recorder, tmp_path, monkeypatch):
    for number in range(1, 13):
        (tmp_path / "files" / f"{number}.pcapng").write_bytes(b"x" * 10)

    def left():
        return sorted(int(path.stem) for path in (tmp_path / "files").iterdir())

    monkeypatch.setattr(capture, "MAX_FILES", 10)
    recorder._prune()
    assert left() == list(range(3, 13))
    monkeypatch.setattr(capture, "MAX_TOTAL_BYTES", 25)
    recorder._prune()
    assert left() == [11, 12]


def test_download_needs_the_token(store, recorder, tmp_path):
    (tmp_path / "files" / "1.pcapng").write_bytes(b"packets")
    client = TestClient(create_app(store, "token", recorder=recorder))
    path = "/api/v1/incidents/{}/capture"
    assert client.get(path.format(1)).status_code == 401
    client.headers["Authorization"] = "Bearer token"
    assert client.get(path.format(1)).content == b"packets"
    assert client.get(path.format(2)).status_code == 404
    assert client.get(path.format("..%2F1")).status_code in (404, 422)
