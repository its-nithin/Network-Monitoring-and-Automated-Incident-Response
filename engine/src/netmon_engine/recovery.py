"""Closes incidents, but only after checking that the device has really recovered.

A cleared alert is not proof. The alert may have cleared because the failure changed into
another one, or its "resolved" message may never arrive. So this compares the open incidents
with the alerts that are firing, and checks the devices itself.
"""

import logging
import threading
from collections import defaultdict
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from .checks import Checks
from .diagnosis import describe, diagnose
from .store import IncidentStore

log = logging.getLogger("uvicorn.error")

INTERVAL = 10  # seconds between checks while an incident is open


class RecoveryChecker:
    def __init__(self, store: IncidentStore, checks: Checks, devices: Iterable[str]) -> None:
        self._store = store
        self._checks = checks
        self._devices = frozenset(devices)
        self._wake = threading.Event()
        self._stopping = False
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def wake(self) -> None:
        """Check now, because an alert has just cleared."""
        self._wake.set()

    def stop(self) -> None:
        self._stopping = True
        self._wake.set()
        self._thread.join()

    def _loop(self) -> None:
        while not self._stopping:
            try:
                self.run_once()
            except Exception:
                log.exception("The recovery check failed")
            self._wake.wait(INTERVAL)
            self._wake.clear()

    def run_once(self) -> None:
        incidents = self._store.open_incidents()
        if not incidents:
            return
        firing = self._checks.firing()
        if firing is None:
            log.warning("Cannot check for recovery: Prometheus does not answer")
            return

        cleared = defaultdict(list)
        for incident in incidents:
            if (incident["alertname"], incident["device"]) in firing:
                if incident["cleared_at"]:
                    self._store.unclear(incident["id"])
                continue
            if not incident["cleared_at"]:
                # Its "resolved" message is late or was lost. That alone closes nothing.
                self._store.clear(incident["id"], datetime.now(UTC))
            cleared[incident["device"]].append(incident["id"])
        if cleared:
            with ThreadPoolExecutor(4) as pool:
                list(pool.map(self._check, cleared.keys(), cleared.values()))

    def _check(self, device: str, incident_ids: list[int]) -> None:
        # Read the times before the check. If an alert fires again meanwhile, they change,
        # and the incident stays open.
        cleared_at = {i["id"]: i["cleared_at"] for i in self._store.open_incidents()}
        problem, evidence = self._examine(device)
        for incident_id in incident_ids:
            if not cleared_at.get(incident_id):
                continue
            if problem:
                self._store.recovery_failed(incident_id, cleared_at[incident_id], problem, evidence)
            elif self._store.close(incident_id, cleared_at[incident_id], evidence):
                log.info("Closed incident %d after verifying %s", incident_id, device)

    def _examine(self, device: str) -> tuple[str | None, list[str]]:
        """Return what is still wrong with a device, if anything, and the evidence."""
        if device not in self._devices:
            if device in (self._checks.running_components() or ()):
                return None, [f"Prometheus can reach {device}"]
            return f"{device} is not confirmed to be running", []
        facts = self._checks.run(device, datetime.now(UTC))
        result = diagnose(facts)
        return None if result.cause == "cleared" else result.summary, describe(facts)
