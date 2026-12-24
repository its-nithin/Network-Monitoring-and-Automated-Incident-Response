"""Publishes the incidents as Prometheus metrics, for the Grafana dashboard.

Everything is calculated from the database on each scrape, so a restart loses nothing.
"""

from collections import Counter, defaultdict
from datetime import UTC, datetime

from .store import IncidentStore

RECENT = 20  # each listed incident is a time series of its own, so keep this small


def _seconds(start: str, end: str) -> float:
    return (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()


def _line(name: str, value: float, **labels: str) -> str:
    def escape(text: str) -> str:
        return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    inside = ",".join(f'{key}="{escape(text)}"' for key, text in labels.items())
    return f"{name}{{{inside}}} {value:g}" if inside else f"{name} {value:g}"


def render(store: IncidentStore) -> str:
    history = store.history()
    now = datetime.now(UTC).isoformat()
    counts = Counter((i["alertname"], i["device"]) for i in history)
    recoveries = defaultdict(list)
    for i in history:
        # Incidents from before the recovery check existed have no verified end.
        if i["verified_at"]:
            recoveries[i["alertname"]].append(_seconds(i["started_at"], i["verified_at"]))
    responses = Counter(i["response"] for i in history if i["response"])
    unresolved = [i for i in history if i["status"] == "open"]
    listed = (unresolved + [i for i in history if i["status"] != "open"])[:RECENT]

    lines = [
        "# HELP netmon_open_incidents Incidents that are open now.",
        "# TYPE netmon_open_incidents gauge",
        _line("netmon_open_incidents", len(unresolved)),
        "# HELP netmon_incidents_total Incidents so far.",
        "# TYPE netmon_incidents_total counter",
        *(
            _line("netmon_incidents_total", count, alertname=alertname, device=device)
            for (alertname, device), count in sorted(counts.items())
        ),
        "# HELP netmon_recovery_seconds Time from the alert to the verified recovery.",
        "# TYPE netmon_recovery_seconds summary",
    ]
    for alertname, times in sorted(recoveries.items()):
        lines.append(_line("netmon_recovery_seconds_sum", sum(times), alertname=alertname))
        lines.append(_line("netmon_recovery_seconds_count", len(times), alertname=alertname))
    lines += [
        "# HELP netmon_responses_total Automated responses so far, by result.",
        "# TYPE netmon_responses_total counter",
        *(
            _line("netmon_responses_total", count, state=state)
            for state, count in sorted(responses.items())
        ),
        f"# HELP netmon_incident_seconds Duration of open and recent incidents, {RECENT} at most.",
        "# TYPE netmon_incident_seconds gauge",
        *(
            _line(
                "netmon_incident_seconds",
                _seconds(i["started_at"], i["verified_at"] or i["resolved_at"] or now),
                id=str(i["id"]),
                alertname=i["alertname"],
                device=i["device"],
                cause=i["cause"] or "not diagnosed",
                status=i["status"],
                response=i["response"] or "none",
            )
            for i in listed
        ),
    ]
    return "\n".join(lines) + "\n"
