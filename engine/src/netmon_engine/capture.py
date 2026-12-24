"""Attaches a packet capture to each incident, and says what it shows.

The engine never parses packets itself. A separate container without network access or
privileges runs tshark (see capture/). Both sides exchange small files in one directory.
"""

import logging
import re
import threading
import time
import urllib.parse
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from http.client import HTTPException
from ipaddress import IPv4Address
from pathlib import Path

from .checks import Fetch, http_get
from .store import IncidentStore

log = logging.getLogger("uvicorn.error")

LEAD = 60  # seconds of traffic from before the alert, to include the start of the failure
TAIL = 60  # and at most this much from after it
SETTLE = 2  # a ping this close to the end may still get its reply
SILENT = 5  # devices are pinged every second, so this long without a packet is unusual
ANSWER_TIMEOUT = 90
ADDRESS_INTERVAL = 30
MAX_FILES = 50
MAX_TOTAL_BYTES = 200_000_000
REASONS = {
    "tap": "The packet tap is not recording",
    "expired": "The recording no longer covers this incident",
    "analysis": "The recorded packets could not be analyzed",
}


@dataclass(frozen=True)
class Packet:
    time: float
    length: int
    source: str
    target: str
    icmp_type: str
    ping: tuple[str, str]  # identifier and sequence number, the same in request and reply
    tcp_port: str
    retransmitted: bool
    arp: str  # "1" is a request, "2" a reply


def parse(text: str) -> list[Packet]:
    """Read the fields that capture/analyze.sh asks tshark for."""
    packets = []
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 12:
            continue
        at, length, source, target, icmp, ident, seq, port, again, arp, arp_from, arp_to = fields
        packets.append(
            Packet(
                time=float(at),
                length=int(length),
                source=source or arp_from,
                target=target or arp_to,
                icmp_type=icmp,
                ping=(ident, seq),
                tcp_port=port,
                retransmitted=bool(again),
                arp=arp,
            )
        )
    return packets


def summarize(packets: list[Packet], address: str, alert_at: float, end: float) -> list[str]:
    """Say in words what the packets to and from one device show."""
    if not packets:
        return ["No packets to or from the device were seen"]

    def when(at: float) -> str:
        return f"{abs(at - alert_at):.0f} s {'before' if at < alert_at else 'after'} the alert"

    lines = [f"{len(packets)} packets, from {when(packets[0].time)} to {when(packets[-1].time)}"]
    lines += _describe_pings(packets, address, end, when)

    heard = [packet.time for packet in packets if packet.source == address]
    if not heard:
        lines.append("The device sent nothing at all")
    elif end - heard[-1] > SILENT:
        lines.append(f"The device was last heard {when(heard[-1])}")
    if not heard or end - heard[-1] > SILENT:
        since = heard[-1] if heard else 0
        asked = sum(p.arp == "1" and p.target == address and p.time > since for p in packets)
        if asked:
            lines.append(f"{asked} ARP requests for its address then got no answer")

    tcp = [packet for packet in packets if packet.tcp_port]
    if tcp:
        flows = Counter()
        for packet in tcp:
            flows[packet.source, packet.target, packet.tcp_port] += packet.length
        [((source, target, port), size)] = flows.most_common(1)
        share = size / sum(packet.length for packet in packets)
        lines.append(
            f"Busiest flow: {source} to {target}, TCP port {port}, "
            f"{size / 1e6:.1f} MB ({share:.0%} of the traffic)"
        )
        again = sum(packet.retransmitted for packet in tcp)
        lines.append(f"TCP: {again} of {len(tcp)} packets were retransmissions")
    return lines


def _describe_pings(packets: list[Packet], address: str, end: float, when) -> list[str]:
    replies = {p.ping: p.time for p in packets if p.icmp_type == "0" and p.source == address}
    requests = [
        p for p in packets if p.icmp_type == "8" and p.target == address and p.time <= end - SETTLE
    ]
    if not requests:
        return []
    delays = [replies[p.ping] - p.time for p in requests if p.ping in replies]
    lost = [p for p in requests if p.ping not in replies]
    lines = []
    if lost:
        # The capture begins before the failure, so give the rate from the first loss on.
        since = [p for p in requests if p.time >= lost[0].time]
        lines.append(
            f"Pings: {len(lost)} of {len(requests)} got no reply, "
            f"the first one {when(lost[0].time)} ({len(lost) / len(since):.0%} lost since then)"
        )
        # The tap saw these requests on their way to the device, and no reply coming back.
        lines.append(
            "They passed the tap, so they were lost at the device or on its link: check those first"
        )
    else:
        lines.append(f"Pings: all {len(requests)} got a reply")
    if delays:
        lines.append(f"Replies took {min(delays) * 1000:.1f} to {max(delays) * 1000:.1f} ms")
    return lines


def _is_plain_file(path: Path) -> bool:
    """The analyzer shares the directory. If it were taken over, it could plant links."""
    return path.is_file() and not path.is_symlink()


class Recorder:
    """Requests a capture for each incident on background threads, and keeps the files."""

    def __init__(
        self,
        store: IncidentStore,
        directory: Path,
        blackbox_url: str,
        devices: Iterable[str],
        fetch: Fetch = http_get,
    ) -> None:
        self._store = store
        self._directory = directory
        self._blackbox_url = blackbox_url
        self._devices = tuple(devices)
        self._fetch = fetch
        self._addresses: dict[str, str] = {}
        self._pool = ThreadPoolExecutor(4, thread_name_prefix="capture")
        self._stopping = threading.Event()
        self._watcher = threading.Thread(target=self._watch_addresses, daemon=True)

    def start(self) -> None:
        for name in ("requests", "files", "results"):
            (self._directory / name).mkdir(exist_ok=True)
        for leftover in (self._directory / "results").iterdir():
            leftover.unlink()  # answers to the previous run; what is missing is asked for again
        self._watcher.start()
        for incident_id in self._store.uncaptured():
            self.submit(incident_id)

    def submit(self, incident_id: int) -> None:
        self._pool.submit(self._run, incident_id, time.time())

    def stop(self) -> None:
        self._stopping.set()
        self._pool.shutdown(cancel_futures=True)

    def file(self, incident_id: int) -> Path | None:
        path = self._directory / "files" / f"{incident_id}.pcapng"
        return path if _is_plain_file(path) else None

    def _watch_addresses(self) -> None:
        while not self._stopping.is_set():
            self.learn_addresses(self._devices)
            self._stopping.wait(ADDRESS_INTERVAL)

    def learn_addresses(self, devices: Iterable[str]) -> None:
        """Remember each device's data address. A stopped device can no longer be looked up."""
        for device in devices:
            url = f"{self._blackbox_url}/probe?" + urllib.parse.urlencode(
                {"module": "icmp", "target": device, "debug": "true"}
            )
            try:
                _, body = self._fetch(url, {"X-Prometheus-Scrape-Timeout-Seconds": "1"})
                found = re.search(r'msg="Resolved target address".* ip=(\S+)', body)
                if not found:
                    continue
                address = str(IPv4Address(found[1]))
            except (OSError, HTTPException, ValueError):
                continue
            # An address can move to another device while its old owner is stopped.
            kept = {d: a for d, a in self._addresses.items() if a != address}
            self._addresses = {**kept, device: address}

    def _run(self, incident_id: int, now: float) -> None:
        try:
            incident = self._store.get(incident_id)
            if incident is None:
                return
            alert_at = datetime.fromisoformat(incident["started_at"]).timestamp()
            end = min(now + SETTLE, alert_at + TAIL)  # include the pings of the diagnosis
            start = alert_at - LEAD
            if previous := self._store.previous_end(incident_id):
                # Packets from an earlier failure would look like part of this one.
                start = max(start, datetime.fromisoformat(previous).timestamp())
            self.learn_addresses([incident["device"]])  # it may have changed, or be new to us
            address = self._addresses.get(incident["device"])
            if address is None:
                self._give_up(incident_id, "The device's address is not known")
                return
            result = self._request(incident_id, address, start, end)
            if result is None:
                return
            began, _, rest = result.partition("\n")
            if not began:
                self._give_up(incident_id, "The packet tap recorded no traffic")
                return
            packets = parse(rest)
            findings = summarize(packets, address, alert_at, end)
            if float(began) > start + SILENT:
                offset = float(began) - alert_at
                findings.insert(
                    0,
                    f"The recording only began {abs(offset):.0f} s "
                    f"{'before' if offset < 0 else 'after'} the alert, so the start may be missing",
                )
            self._store.add_capture(incident_id, len(packets), findings)
            self._prune()
            log.info("Saved %d packets for incident %d", len(packets), incident_id)
        except Exception:
            log.exception("Failed to capture packets for incident %d", incident_id)
            self._give_up(incident_id, "The capture failed. See the engine's log")

    def _give_up(self, incident_id: int, reason: str) -> None:
        log.warning("No packet capture for incident %d: %s", incident_id, reason)
        self._store.add_capture(incident_id, None, [reason])

    def _request(self, incident_id: int, address: str, start: float, end: float) -> str | None:
        """Ask the analyzer for the packets. Return tshark's output, or None if it failed."""
        request = self._directory / "requests" / str(incident_id)
        draft = request.with_name(f".{incident_id}")  # the analyzer skips hidden files
        draft.unlink(missing_ok=True)
        with draft.open("x", encoding="ascii") as file:  # "x" never writes through a link
            file.write(f"{address} {start:.0f} {end:.0f}\n")
        draft.replace(request)

        result = self._directory / "results" / f"{incident_id}.tsv"
        failed = result.with_suffix(".failed")
        deadline = time.monotonic() + ANSWER_TIMEOUT
        while time.monotonic() < deadline and not self._stopping.is_set():
            if _is_plain_file(result):
                text = result.read_text(encoding="utf-8")
                result.unlink()
                return text
            if _is_plain_file(failed):
                reason = failed.read_text(encoding="utf-8").strip()
                failed.unlink()
                self._give_up(incident_id, REASONS.get(reason, REASONS["analysis"]))
                return None
            time.sleep(0.5)
        request.unlink(missing_ok=True)
        if not self._stopping.is_set():  # after a restart, start() asks again
            self._give_up(incident_id, "The capture analyzer did not answer")
        return None

    def _prune(self) -> None:
        """Delete the oldest captures, because they are large and can hold sensitive data."""
        files = (self._directory / "files").glob("*.pcapng")
        total = 0
        for count, path in enumerate(sorted(files, key=lambda p: int(p.stem), reverse=True), 1):
            total += path.stat().st_size
            if count > MAX_FILES or (count > 1 and total > MAX_TOTAL_BYTES):
                path.unlink()
