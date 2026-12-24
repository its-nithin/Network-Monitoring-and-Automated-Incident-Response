"""Runs fresh checks on a device, and diagnoses new incidents in the background.

The checks go through the existing exporters over HTTP. The engine therefore needs no
shell commands and no SNMP credentials.
"""

import json
import logging
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from http.client import HTTPException

from .diagnosis import Facts, describe, diagnose
from .store import IncidentStore

log = logging.getLogger("uvicorn.error")

INTERFACE = "data0"
# Enough pings to see 30% loss reliably. Six at a time keeps a dead device to about 3 s.
PINGS = 30
PARALLEL_PINGS = 6
TIMEOUT = 5  # seconds
QUOTED_LOGS = 3

Fetch = Callable[[str, dict[str, str]], tuple[int, str]]


def http_get(url: str, headers: dict[str, str]) -> tuple[int, str]:
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 - URLs come from compose.yaml
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, ""


@dataclass(frozen=True)
class Checks:
    blackbox_url: str
    snmp_url: str
    prometheus_url: str
    fetch: Fetch = http_get

    def run(self, device: str, started_at: datetime) -> Facts:
        with ThreadPoolExecutor(3) as pool:
            ping = pool.submit(self._ping, device)
            snmp = pool.submit(self._snmp, device)
            metrics = pool.submit(self._metrics, device, started_at)
            found = ping.result() | snmp.result() | metrics.result()
        if not found["snmp"]:
            # Prometheus may still hold a reading from before SNMP stopped answering.
            found |= {"load_in": None, "load_out": None, "errors": None}
        return Facts(**found)

    def answers_snmp(self, device: str) -> bool | None:
        return self._snmp(device)["snmp"]

    def firing(self) -> set[tuple[str, str]] | None:
        """Return (alert name, device) of every firing alert, or None if that is unknown."""
        try:
            rows = self._query('ALERTS{alertstate="firing"}')
        except (OSError, HTTPException, ValueError, KeyError):
            return None
        return {(row.get("alertname", ""), row.get("device", "")) for row, _ in rows}

    def running_components(self) -> set[str] | None:
        """Return the parts of the monitoring that are up, or None if that is unknown."""
        try:
            rows = self._query('up{job=~"platform|engine"} == 1')
        except (OSError, HTTPException, ValueError, KeyError):
            return None
        return {row.get("device", "") for row, _ in rows}

    def _ping(self, device: str) -> dict:
        url = f"{self.blackbox_url}/probe?" + urllib.parse.urlencode(
            {"module": "icmp", "target": device}
        )

        def one(_number: int) -> float | None:
            """Return the round trip, 0 for a lost ping, or None if the exporter failed."""
            try:
                status, body = self.fetch(url, {"X-Prometheus-Scrape-Timeout-Seconds": "1"})
            except (OSError, HTTPException):
                return None
            if status != 200:
                return None
            if "\nprobe_success 1" not in body:
                return 0.0
            match = re.search(r'^probe_icmp_duration_seconds{phase="rtt"} (\S+)', body, re.M)
            return float(match[1]) if match else None

        with ThreadPoolExecutor(PARALLEL_PINGS) as pool:
            results = [result for result in pool.map(one, range(PINGS)) if result is not None]
        answered = [result for result in results if result > 0]
        return {
            "pings": len(results) or None,
            "answered": len(answered),
            "round_trip": sum(answered) / len(answered) if answered else None,
        }

    def _snmp(self, device: str) -> dict:
        url = f"{self.snmp_url}/snmp?" + urllib.parse.urlencode(
            {"module": "if_mib", "auth": "netmon_v3", "target": device}
        )
        try:
            status, body = self.fetch(url, {})
        except urllib.error.URLError:
            return {"snmp": None}  # no connection to the exporter
        except TimeoutError:
            return {"snmp": False}  # the exporter is still waiting for the device
        except (OSError, HTTPException):
            return {"snmp": None}
        if status != 200:
            # The exporter answers 500 when the device does not respond.
            return {"snmp": False if status == 500 else None}

        def is_up(metric: str) -> bool | None:
            match = re.search(rf'^{metric}{{[^}}]*ifName="{INTERFACE}"[^}}]*}} (\S+)', body, re.M)
            return float(match[1]) == 1 if match else None

        return {"snmp": True, "enabled": is_up("ifAdminStatus"), "link_up": is_up("ifOperStatus")}

    def _metrics(self, device: str, started_at: datetime) -> dict:
        interface = f'{{device="{device}", ifName="{INTERFACE}"}}'
        counters = ("ifInErrors", "ifOutErrors")
        before = started_at.timestamp() - 120  # clear of the failure itself
        try:
            load = self._query(f'device:link_utilization:ratio30s{{device="{device}"}}')
            errors = self._query(
                " + ".join(f"sum(increase({counter}{interface}[5m]))" for counter in counters)
            )
            usual = self._query(
                "quantile_over_time(0.5, "
                f'device:ping_rtt:seconds30s{{device="{device}"}}[30m] @ {before:.0f})'
            )
        except (OSError, HTTPException, ValueError, KeyError):
            return {"metrics": False}
        loads = {labels.get("direction"): value for labels, value in load}
        return {
            "metrics": True,
            "load_in": loads.get("in"),
            "load_out": loads.get("out"),
            "errors": round(errors[0][1]) if errors else None,
            "usual_round_trip": usual[0][1] if usual else None,
        }

    def _query(self, expression: str) -> list[tuple[dict[str, str], float]]:
        url = f"{self.prometheus_url}/api/v1/query?" + urllib.parse.urlencode({"query": expression})
        status, body = self.fetch(url, {})
        if status != 200:
            raise ValueError(f"Prometheus answered {status}")
        rows = [
            (row["metric"], float(row["value"][1])) for row in json.loads(body)["data"]["result"]
        ]
        return [(labels, value) for labels, value in rows if not math.isnan(value)]


class Diagnoser:
    """Diagnoses incidents on background threads, so that alerts are never kept waiting."""

    def __init__(
        self,
        store: IncidentStore,
        checks: Checks,
        devices: Iterable[str],
        done: Callable[[int], None] = lambda _incident_id: None,
    ) -> None:
        self._store = store
        self._checks = checks
        self._devices = frozenset(devices)
        self._done = done  # called after each attempt, even a failed one
        self._pool = ThreadPoolExecutor(4, thread_name_prefix="diagnosis")

    def start(self) -> None:
        """Pick up incidents that a restart left without a diagnosis."""
        for incident_id in self._store.undiagnosed():
            self.submit(incident_id)

    def submit(self, incident_id: int) -> None:
        self._pool.submit(self._run, incident_id)

    def stop(self) -> None:
        self._pool.shutdown(cancel_futures=True)

    def _run(self, incident_id: int) -> None:
        incident = self._store.get(incident_id)
        # Only devices from the inventory are ever probed. Alerts about the monitoring
        # itself name a component instead, and need no diagnosis.
        if incident is None or incident["device"] not in self._devices:
            return
        try:
            began = time.monotonic()
            started_at = datetime.fromisoformat(incident["started_at"])
            facts = self._checks.run(incident["device"], started_at)
            result = diagnose(facts)
            evidence = describe(facts) + self._quote_logs(incident_id, started_at)
            self._store.add_diagnosis(
                incident_id, result.cause, result.summary, result.action, evidence
            )
            log.info(
                "Diagnosed incident %d as %s in %.1f s",
                incident_id,
                result.cause,
                time.monotonic() - began,
            )
        except Exception:
            log.exception("Failed to diagnose incident %d", incident_id)
        self._done(incident_id)

    def _quote_logs(self, incident_id: int, started_at: datetime) -> list[str]:
        """Quote the device's latest messages. Read them now, after the checks."""
        incident = self._store.get(incident_id) or {"events": []}
        lines = []
        for event in [e for e in incident["events"] if e["kind"] == "syslog"][-QUOTED_LOGS:]:
            offset = (datetime.fromisoformat(event["at"]) - started_at).total_seconds()
            when = f"{abs(offset):.0f} s {'before' if offset < 0 else 'after'} the alert"
            lines.append(f'Device log, {when}: "{event["message"]}"')
        return lines
