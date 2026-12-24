"""Receives syslog from the devices over UDP.

Syslog has no authentication, so everything that arrives is treated as untrusted. A
message is stored only if it names a device in the inventory and was sent from that
device's address. This keeps one device from writing into another's incidents.
"""

import logging
import re
import socket
import socketserver
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from .store import IncidentStore

log = logging.getLogger("uvicorn.error")

MAX_PACKET = 2048
MAX_TEXT = 1000
MAX_APP = 48
# Each device may send this many messages a second, with short bursts on top.
RATE = 10
BURST = 100
LOOKUP_INTERVAL = 1  # seconds between address lookups of the same device
REPORT_INTERVAL = 60  # seconds between log lines about dropped messages

# RFC 5424: <pri>1 time host app procid msgid [structured data] text
RFC5424 = re.compile(
    r"<(\d{1,3})>1 \S+ (\S+) (\S+) \S+ \S+ (?:-|(?:\[(?:[^\]\\]|\\.)*\])+)(?: (.*))?", re.DOTALL
)
# RFC 3164: <pri>Mmm dd hh:mm:ss host app[pid]: text
RFC3164 = re.compile(
    r"<(\d{1,3})>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (\S+) ([^\s:\[]+)(?:\[\d+\])?: ?(.*)",
    re.DOTALL,
)


@dataclass(frozen=True)
class Message:
    hostname: str
    app: str
    severity: int  # 0 is an emergency, 7 is debug
    text: str


def _clean(text: str, limit: int) -> str:
    """Remove control characters, which could otherwise act on a terminal."""
    printable = "".join(char if char.isprintable() else " " for char in text)
    return " ".join(printable.split())[:limit]


def parse(data: bytes) -> Message | None:
    text = data[:MAX_PACKET].decode("utf-8", errors="replace")
    match = RFC5424.fullmatch(text) or RFC3164.fullmatch(text)
    if match is None:
        return None
    priority, hostname, app, body = match.groups()
    if int(priority) > 191:
        return None
    return Message(hostname, _clean(app, MAX_APP), int(priority) % 8, _clean(body or "", MAX_TEXT))


class SyslogReceiver:
    """Decides which messages to keep, and stores them."""

    def __init__(
        self,
        store: IncidentStore,
        devices: Iterable[str],
        resolve: Callable[[str], str] = socket.gethostbyname,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store = store
        self._devices = frozenset(devices)
        self._resolve = resolve
        self._clock = clock
        self._addresses: dict[str, str] = {}
        self._looked_up: dict[str, float] = {}
        self._budgets: dict[str, tuple[float, float]] = {}
        self._dropped: Counter[str] = Counter()
        self._reported = clock()

    def receive(self, data: bytes, source: str) -> None:
        reason = self._store_or_reject(data, source)
        if reason:
            self._dropped[reason] += 1

    def report_dropped(self) -> None:
        """Log one summary a minute, so that a flood cannot fill the engine's own log."""
        if self._dropped and self._clock() - self._reported >= REPORT_INTERVAL:
            log.warning("Dropped syslog messages: %s", dict(self._dropped))
            self._dropped.clear()
            self._reported = self._clock()

    def _store_or_reject(self, data: bytes, source: str) -> str | None:
        """Store the message, or return the reason why it was dropped."""
        message = parse(data)
        if message is None:
            return "malformed"
        if message.hostname not in self._devices:
            return "unknown device"
        if not self._sent_by(message.hostname, source):
            return "wrong address"
        if not self._within_rate(message.hostname):
            return "too many"
        self._store.add_log(
            message.hostname, message.severity, message.app, message.text, datetime.now(UTC)
        )
        return None

    def _sent_by(self, device: str, source: str) -> bool:
        """Check the sender. Look the address up again if it differs: it may have changed."""
        if self._addresses.get(device) == source:
            return True
        now = self._clock()
        if now - self._looked_up.get(device, -LOOKUP_INTERVAL) < LOOKUP_INTERVAL:
            return False
        self._looked_up[device] = now
        try:
            self._addresses[device] = self._resolve(device)
        except OSError:
            return False
        return self._addresses[device] == source

    def _within_rate(self, device: str) -> bool:
        now = self._clock()
        budget, updated = self._budgets.get(device, (BURST, now))
        budget = min(BURST, budget + (now - updated) * RATE)
        allowed = budget >= 1
        self._budgets[device] = (budget - 1 if allowed else budget, now)
        return allowed


class SyslogServer(socketserver.UDPServer):
    """Feeds UDP packets to a receiver from a background thread."""

    max_packet_size = 65535  # the largest datagram; parse() reads only the start of it

    def __init__(self, address: tuple[str, int], receiver: SyslogReceiver) -> None:
        super().__init__(address, socketserver.BaseRequestHandler)
        self._receiver = receiver
        self._thread = threading.Thread(target=self.serve_forever, name="syslog", daemon=True)

    def finish_request(self, request, client_address) -> None:
        self._receiver.receive(request[0], client_address[0])

    def service_actions(self) -> None:
        """Called about twice a second, also when nothing arrives."""
        self._receiver.report_dropped()

    def handle_error(self, request, client_address) -> None:
        log.exception("Failed to handle a syslog message")

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        self._thread.join()
