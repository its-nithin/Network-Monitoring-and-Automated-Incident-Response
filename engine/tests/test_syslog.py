import socket
import time
from datetime import UTC, datetime

import pytest

from netmon_engine.store import IncidentStore
from netmon_engine.syslog import BURST, RATE, SyslogReceiver, SyslogServer, parse

ADDRESSES = {"edge-router": "10.0.0.1", "core-switch": "10.0.0.2"}


def packet(host="edge-router", text="Interface data0, changed state to down", pri=27):
    return f"<{pri}>1 2026-01-01T10:00:00.5+00:00 {host} link-monitor - - - {text}".encode()


class Lab:
    """A receiver with a fake clock and fake name lookups."""

    def __init__(self, path):
        self.now = 1000.0
        self.addresses = dict(ADDRESSES)
        self.lookups = 0
        self.store = IncidentStore(path)
        self.receiver = SyslogReceiver(self.store, ADDRESSES, self.resolve, lambda: self.now)

    def resolve(self, name):
        self.lookups += 1
        if name not in self.addresses:
            raise socket.gaierror("unknown name")
        return self.addresses[name]

    def send(self, data, source="10.0.0.1"):
        self.receiver.receive(data, source)

    def logs(self, device="edge-router"):
        return [entry["message"] for entry in self.store.logs(device)]


@pytest.fixture
def lab(tmp_path):
    return Lab(str(tmp_path / "test.db"))


@pytest.mark.parametrize(
    "data",
    [
        b'<27>1 2026-01-01T10:00:00Z r1 link-monitor - - [timeQuality tzKnown="1"] Link down',
        b"<27>1 2026-01-01T10:00:00Z r1 link-monitor 42 ID7 - Link down",
        b'<27>1 - r1 link-monitor - - [a b="x\\]y"][c d="1"] Link down',
        b"<27>Jan  1 10:00:00 r1 link-monitor: Link down",
        b"<27>Jan 11 10:00:00 r1 link-monitor[42]: Link down\n",
    ],
)
def test_parse_both_standard_formats(data):
    message = parse(data)
    assert (message.hostname, message.app) == ("r1", "link-monitor")
    assert (message.severity, message.text) == (3, "Link down")


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"hello",
        b"<27>",
        b"<999>1 - r1 app - - - x",
        b"<27>1 - r1",
        b"\xff\xfe\x00",
        b"<" * 9000,
    ],
)
def test_parse_rejects_garbage(data):
    assert parse(data) is None


def test_parse_removes_control_characters():
    message = parse(packet(text="ok\x1b[2J\x07\r\nfake line\u202e"))
    assert message.text == "ok [2J fake line"


def test_parse_survives_bad_encoding_and_long_text():
    assert "\ufffd" in parse(packet(text="") + b"\xff\xfe").text
    assert len(parse(packet(text="x" * 60000)).text) == 1000


def test_message_from_a_device_is_stored(lab):
    lab.send(packet())
    [entry] = lab.store.logs("edge-router")
    assert entry["app"] == "link-monitor"
    assert entry["severity"] == 3


def test_device_cannot_write_as_another_device(lab):
    lab.send(packet("edge-router"), source=ADDRESSES["core-switch"])
    assert lab.logs("edge-router") == lab.logs("core-switch") == []


def test_unknown_device_is_dropped_without_a_lookup(lab):
    lab.send(packet("attacker"), source="10.0.0.9")
    assert lab.logs("attacker") == []
    assert lab.lookups == 0


def test_device_that_changed_address_is_accepted(lab):
    lab.send(packet(text="before"))
    lab.addresses["edge-router"] = "10.0.0.7"
    lab.now += 5
    lab.send(packet(text="after"), source="10.0.0.7")
    assert lab.logs() == ["before", "after"]


def test_forged_messages_neither_flood_lookups_nor_block_the_real_device(lab):
    for _ in range(50):
        lab.send(packet(text="forged"), source="10.0.0.9")
    assert lab.lookups == 1
    lab.send(packet(text="real"))
    assert lab.logs() == ["real"]


def test_unresolvable_device_is_dropped(lab):
    del lab.addresses["edge-router"]
    lab.send(packet())
    assert lab.logs() == []


def test_flood_is_limited_per_device(lab):
    for _ in range(BURST + 50):
        lab.send(packet())
    assert len(lab.logs()) == BURST
    lab.send(packet("core-switch"), source=ADDRESSES["core-switch"])
    assert len(lab.logs("core-switch")) == 1
    lab.now += 1
    for _ in range(50):
        lab.send(packet())
    assert len(lab.logs()) == BURST + RATE


def test_dropped_messages_are_reported_once_a_minute(lab, caplog):
    for _ in range(BURST + 50):
        lab.send(packet())
    lab.receiver.report_dropped()
    assert caplog.messages == []
    lab.now += 60
    lab.receiver.report_dropped()
    lab.receiver.report_dropped()
    assert caplog.messages == ["Dropped syslog messages: {'too many': 50}"]


def test_old_logs_are_pruned(tmp_path, monkeypatch):
    monkeypatch.setattr("netmon_engine.store.MAX_LOGS_PER_DEVICE", 100)
    store = IncidentStore(str(tmp_path / "test.db"))
    store.add_log("core-switch", 6, "app", "kept", datetime.now(UTC))
    for number in range(350):
        store.add_log("edge-router", 6, "app", str(number), datetime.now(UTC))
    logs = store.logs("edge-router")
    assert 100 <= len(logs) <= 200
    assert logs[-1]["message"] == "349"
    assert len(store.logs("core-switch")) == 1


def test_server_keeps_running_after_errors(tmp_path, monkeypatch):
    store = IncidentStore(str(tmp_path / "test.db"))
    receiver = SyslogReceiver(store, ["edge-router"], resolve=lambda _: "127.0.0.1")
    original = receiver.receive

    def receive(data, source):
        if data == b"crash":
            raise RuntimeError("bug")
        original(data, source)

    monkeypatch.setattr(receiver, "receive", receive)
    server = SyslogServer(("127.0.0.1", 0), receiver)
    server.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            for data in (b"crash", b"", b"garbage", packet(text="x" * 60000), packet(text="last")):
                sender.sendto(data, server.server_address)
        deadline = time.monotonic() + 5
        while len(store.logs("edge-router")) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        server.stop()
    assert [len(entry["message"]) for entry in store.logs("edge-router")] == [1000, 4]
