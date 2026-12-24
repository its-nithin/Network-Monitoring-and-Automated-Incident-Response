"""Repairs what is safe to repair automatically.

Only causes listed in ACTIONS get a response. Each one is a fixed command that the device
itself restricts, so not even a stolen key can run anything else. By default nothing is
executed: dry-run mode only records what would have been done.
"""

import logging
import subprocess
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from .checks import Checks
from .store import IncidentStore

log = logging.getLogger("uvicorn.error")

ACTIONS = {"snmp_unavailable": "restart-snmp"}
MODES = ("dry-run", "active")
# If a repair is needed this often, it does not help, and a person has to look.
MAX_REPAIRS = 3
REPAIR_WINDOW = timedelta(minutes=10)
CONFIRM_TIMEOUT = 30  # seconds for the agent to answer again

Run = Callable[[str, str], str | None]


@dataclass(frozen=True)
class SshRunner:
    """Runs an action on a device. Returns None on success, or else what went wrong."""

    keys: Path

    def command(self, device: str, action: str) -> list[str]:
        options = {
            "IdentityFile": self.keys / "id",
            "IdentitiesOnly": "yes",
            "UserKnownHostsFile": self.keys / "known_hosts",
            "HostKeyAlias": device,
            "StrictHostKeyChecking": "yes",
            "BatchMode": "yes",
            "ConnectTimeout": 5,
            "LogLevel": "ERROR",
        }
        flags = [part for key, value in options.items() for part in ("-o", f"{key}={value}")]
        return ["ssh", "-F", "none", "-T", "-p", "2222", *flags, "--", f"repair@{device}", action]

    def __call__(self, device: str, action: str) -> str | None:
        try:
            result = subprocess.run(  # noqa: S603 - fixed arguments, and no shell
                self.command(device, action),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=15,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return "the device did not answer over SSH"
        except OSError as error:
            return f"SSH could not be started ({error.strerror})"
        if result.returncode == 0:
            return None
        # The last line gives the reason. Anything before it is a banner.
        lines = result.stderr.strip().splitlines() or [f"SSH ended with code {result.returncode}"]
        return "".join(c if c.isprintable() else " " for c in lines[-1])[:200]


class Responder:
    def __init__(
        self,
        store: IncidentStore,
        checks: Checks,
        run: Run,
        devices: Iterable[str],
        mode: str = "dry-run",
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"The response mode must be one of {MODES}, not {mode!r}")
        self.mode = mode
        self._store = store
        self._checks = checks
        self._run_action = run
        self._devices = frozenset(devices)
        self._pool = ThreadPoolExecutor(2, thread_name_prefix="response")

    def start(self) -> None:
        log.info("Automated responses: %s", self.mode)
        # An action that a restart interrupted may have run or not. Never repeat it.
        self._store.fail_interrupted_responses("Interrupted by a restart of the engine")
        for incident_id in self._store.unanswered(list(ACTIONS)):
            self.submit(incident_id)

    def submit(self, incident_id: int) -> None:
        self._pool.submit(self._respond, incident_id)

    def stop(self) -> None:
        self._pool.shutdown(cancel_futures=True)

    def _respond(self, incident_id: int) -> None:
        try:
            incident = self._store.get(incident_id)
            if incident is None or incident["status"] != "open" or incident["recovery"]:
                return
            device = incident["device"]
            action = ACTIONS.get((incident["diagnosis"] or {}).get("cause"))
            if action is None or device not in self._devices:
                return
            if self._checks.answers_snmp(device) is not False:
                return  # it works again, or cannot be checked
            state, detail = self._act(incident_id, device, action)
            if state:
                self._store.finish_response(incident_id, state, detail)
                log.info("Response to incident %d: %s, %s", incident_id, state, detail)
        except Exception:
            log.exception("Failed to respond to incident %d", incident_id)
            self._store.finish_response(incident_id, "failed", "Internal error, see the log")

    def _act(self, incident_id: int, device: str, action: str) -> tuple[str | None, str]:
        # Record the attempt before acting, so that a crash can never cause a second one.
        if self.mode != "active":
            if not self._store.begin_response(incident_id, action, "dry-run"):
                return None, ""
            return "dry-run", f"Would run {action} on {device}"
        if self._store.repairs(device, REPAIR_WINDOW) >= MAX_REPAIRS:
            if not self._store.begin_response(incident_id, action, "refused"):
                return None, ""
            return "refused", (
                f"{action} already ran {MAX_REPAIRS} times in "
                f"{REPAIR_WINDOW.seconds // 60} minutes. A person has to look at {device}"
            )
        if not self._store.begin_response(incident_id, action, "running"):
            return None, ""
        if error := self._run_action(device, action):
            return "failed", f"{action} failed: {error}"
        # That the command was accepted proves nothing. The agent has to answer.
        deadline = time.monotonic() + CONFIRM_TIMEOUT
        while time.monotonic() < deadline:
            if self._checks.answers_snmp(device):
                return "succeeded", f"Ran {action}, and the SNMP agent answers again"
            time.sleep(1)
        return "failed", f"Ran {action}, but the SNMP agent still does not answer"
