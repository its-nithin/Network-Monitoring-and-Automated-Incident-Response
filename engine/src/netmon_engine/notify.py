"""Tells people about incidents through a Slack or Discord webhook.

There is one message when an incident opens, one if an automated repair fails, and one when
the recovery is verified. A failed delivery is tried again and never affects an incident.
"""

import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from http.client import HTTPException

from .store import IncidentStore

log = logging.getLogger("uvicorn.error")

INTERVAL = 2  # seconds between looks at the database
PATIENCE = timedelta(seconds=20)  # wait this long for a diagnosis before sending without it
MAX_AGE = timedelta(hours=1)  # an older recovery is no longer news
MAX_BACKOFF = 300
TIMEOUT = 5
MAX_TEXT = 1900  # Discord refuses more than 2000 characters

Post = Callable[[str, bytes], None]


def http_post(url: str, body: bytes) -> None:
    # Discord rejects the default User-Agent of urllib.
    headers = {"Content-Type": "application/json", "User-Agent": "netmon-engine/1.0"}
    request = urllib.request.Request(url, body, headers)  # noqa: S310 - checked in Notifier
    with urllib.request.urlopen(request, timeout=TIMEOUT):  # noqa: S310
        pass


def _duration(start: str, end: str) -> str:
    seconds = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
    return f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.0f} min"


def compose(kind: str, incident: dict) -> list[str]:
    """Write a message. Device logs are left out, because anyone on a device can write them."""
    number, device = incident["id"], incident["device"]
    diagnosis, response = incident["diagnosis"], incident["response"]
    if kind == "opened":
        lines = [f"🔴 Incident {number}: {incident['summary']}"]
        if diagnosis:
            lines += [
                f"Probable cause: {diagnosis['summary']}",
                f"Next step: {diagnosis['action']}",
            ]
        return lines
    if kind == "repair":
        return [f"🟠 Incident {number}: automated repair of {device} {response['state']}",
                response["detail"]]  # fmt: skip
    took = _duration(incident["started_at"], incident["recovery"]["verified_at"])
    lines = [f"🟢 Incident {number}: {device} has recovered, confirmed by a fresh check"]
    if response and response["state"] == "succeeded":
        lines.append("Repaired automatically")
    return [*lines, f"{incident['alertname']} lasted {took}"]


def encode(url: str, lines: list[str]) -> bytes:
    """Format a message for its service, so that no text in it can mention people or link."""
    text = "\n".join(lines)[:MAX_TEXT]
    host = urllib.parse.urlsplit(url).hostname or ""
    if host in ("discord.com", "discordapp.com"):
        escaped = re.sub(r"([\\*_~`|>\[\]()#])", r"\\\1", text)[:MAX_TEXT]
        return json.dumps({"content": escaped, "allowed_mentions": {"parse": []}}).encode()
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return json.dumps({"text": escaped, "mrkdwn": False}).encode()


class Notifier:
    def __init__(self, store: IncidentStore, url: str, post: Post = http_post) -> None:
        parts = urllib.parse.urlsplit(url)
        # A name without a dot is a container on the same Docker network.
        local = parts.scheme == "http" and "." not in (parts.hostname or ".")
        if not parts.hostname or not (parts.scheme == "https" or local):
            # The address is a secret, so do not repeat it.
            raise ValueError("The notification webhook must be an https:// address")
        self._store = store
        self._url = url
        self._post = post
        self._failures = 0
        self._not_before = 0.0
        self._stopping = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stopping.set()
        self._thread.join(TIMEOUT + 1)

    def _loop(self) -> None:
        while not self._stopping.wait(INTERVAL):
            try:
                self.run_once()
            except Exception:
                log.exception("Notifications failed")

    def run_once(self) -> None:
        if time.monotonic() < self._not_before:
            return
        now = datetime.now(UTC)
        for incident_id, kind in self._store.unnotified(now - PATIENCE, now - MAX_AGE):
            incident = self._store.get(incident_id)
            try:
                self._post(self._url, encode(self._url, compose(kind, incident)))
            except (OSError, HTTPException) as error:
                self._failures += 1
                delay = min(5 * 2**self._failures, MAX_BACKOFF)
                self._not_before = time.monotonic() + delay
                # Only the kind of error. Its text could contain the secret address.
                reason = getattr(error, "code", None) or type(error).__name__
                log.warning("Notification failed (%s). Next attempt in %d s", reason, delay)
                return
            self._failures = 0
            self._store.add_notification(incident_id, kind)
            log.info("Sent the %s notification for incident %d", kind, incident_id)
