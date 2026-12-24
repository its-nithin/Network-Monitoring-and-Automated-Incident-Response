"""Control the lab from the host. Needs only Python and Docker (plus uv for `check`).

python scripts/lab.py up                     start everything
python scripts/lab.py status                 show devices and open incidents
python scripts/lab.py show                   show the latest incident (or: show 12)
python scripts/lab.py capture                save its packet capture for Wireshark (or: capture 12)
python scripts/lab.py break edge-router      stop a device
python scripts/lab.py break edge-router --fault latency   or link, loss, congestion, snmp
python scripts/lab.py restore edge-router    undo any fault
python scripts/lab.py smoke                  inject every fault and check the alerts
python scripts/lab.py check                  run every static check and unit test
"""

import argparse
import json
import math
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"
INVENTORY = json.loads(
    (ROOT / "monitoring/prometheus/targets/devices.json").read_text(encoding="utf-8")
)
DEVICES = [device for group in INVENTORY for device in group["targets"]]
CAPTURES = ROOT / "captures"
# Each fault, the one alert it must raise, and the cause the engine must find.
FAULTS = {
    "device": ("DeviceDown", "device_unreachable"),
    "link": ("DataLinkDown", "interface_disabled"),
    "latency": ("HighLatency", "slow_path"),
    "loss": ("PacketLoss", "packet_loss"),
    "congestion": ("LinkSaturated", "link_saturated"),
    "snmp": ("SnmpUnavailable", "snmp_unavailable"),
}
# What the packets must show for each fault.
IN_PACKETS = {
    "device": r"The device was last heard \d+ s before the alert",
    # Pings go unanswered until the sender forgets the device's hardware address. Then it
    # asks for that address with ARP instead.
    "link": r"\d+ got no reply|ARP requests for its address then got no answer",
    "latency": r"Replies took .* to 2\d\d\.\d ms",
    "loss": r"Pings: \d+ of \d+ got no reply",
    "congestion": r"Busiest flow: .* TCP port 5001",
    "snmp": r"Pings: all \d+ got a reply",
}
SECRETS = ("SNMP_AUTH_PASSWORD", "SNMP_PRIV_PASSWORD", "ENGINE_TOKEN", "GRAFANA_ADMIN_PASSWORD")


def compose(*args: str, quiet: bool = False) -> str:
    """Run docker compose. With quiet, show its output only if it fails."""
    result = subprocess.run(
        ["docker", "compose", *args], cwd=ROOT, capture_output=quiet, text=True, encoding="utf-8"
    )
    if result.returncode != 0:
        sys.exit(f"docker compose {' '.join(args)} failed\n{result.stderr or ''}")
    return result.stdout or ""


def inject(device: str, fault: str, quiet: bool = False) -> None:
    if fault == "device":
        compose("stop", "--timeout", "2", device, quiet=quiet)
    else:
        compose("exec", "-T", device, "fault", fault, quiet=quiet)


def restore(device: str, quiet: bool = False) -> None:
    if compose("ps", "--quiet", "--status", "running", device, quiet=True).strip():
        compose("exec", "-T", device, "fault", "clear", quiet=quiet)
    else:
        compose("start", device, quiet=quiet)  # a device always starts with a healthy link


def ensure_env() -> None:
    """Create .env with random secrets. An existing file is never changed."""
    if ENV_FILE.exists():
        return
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()[2:]
    filled = [
        f"{line}{secrets.token_hex(16)}" if line.rstrip("=") in SECRETS else line for line in lines
    ]
    ENV_FILE.write_text("\n".join(filled) + "\n", encoding="utf-8", newline="\n")
    print("Created .env with new random secrets")


def env() -> dict[str, str]:
    if not ENV_FILE.exists():
        sys.exit("No .env yet. Run: python scripts/lab.py up")
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))


def get(port_name: str, path: str, token: str | None = None) -> bytes:
    request = urllib.request.Request(f"http://127.0.0.1:{env()[port_name]}{path}")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.read()


def get_json(port_name: str, path: str, token: str | None = None):
    return json.loads(get(port_name, path, token))


def query(expr: str) -> dict[str, float]:
    """Run a PromQL query and return {device: value}."""
    path = "/api/v1/query?" + urllib.parse.urlencode({"query": expr})
    result = get_json("PROMETHEUS_PORT", path)["data"]["result"]
    return {row["metric"]["device"]: float(row["value"][1]) for row in result}


def incidents(status: str = "") -> list[dict]:
    path = "/api/v1/incidents" + (f"?status={status}" if status else "")
    return get_json("ENGINE_PORT", path, env()["ENGINE_TOKEN"])


def incident(incident_id: int) -> dict:
    return get_json("ENGINE_PORT", f"/api/v1/incidents/{incident_id}", env()["ENGINE_TOKEN"])


def packet_capture(incident_id: int) -> bytes:
    return get("ENGINE_PORT", f"/api/v1/incidents/{incident_id}/capture", env()["ENGINE_TOKEN"])


def device_health() -> dict[str, tuple[bool, bool]]:
    """Return {device: (ping ok, SNMP ok)}."""
    ping, snmp = query("device:ping_up:max10s"), query('up{job="snmp"}')
    return {d: (ping.get(d) == 1, snmp.get(d) == 1) for d in DEVICES}


def wait_for(what: str, condition, timeout: int):
    """Poll until condition() is truthy. Return its value and the seconds it took."""
    start = time.monotonic()
    while (elapsed := time.monotonic() - start) < timeout:
        try:
            if value := condition():
                return value, elapsed
        except (urllib.error.URLError, OSError, ValueError):
            pass  # the service is still starting
        time.sleep(1)
    sys.exit(f"Timed out after {timeout}s waiting for: {what}")


def all_healthy() -> bool:
    get_json("GRAFANA_PORT", "/api/health")
    get_json("ENGINE_PORT", "/healthz")
    return all(all(health) for health in device_health().values())


def cmd_up(_args) -> None:
    ensure_env()
    compose("up", "-d", "--build")
    _, seconds = wait_for("all services and devices to be healthy", all_healthy, 120)
    ports = env()
    print(f"\nLab is healthy ({seconds:.0f}s after start)")
    print(f"  Grafana       http://localhost:{ports['GRAFANA_PORT']}  (admin, password in .env)")
    print(f"  Prometheus    http://localhost:{ports['PROMETHEUS_PORT']}")
    print(f"  Alertmanager  http://localhost:{ports['ALERTMANAGER_PORT']}")
    print(f"  Engine API    http://localhost:{ports['ENGINE_PORT']}/docs")


def cmd_down(args) -> None:
    compose("down", *(["--volumes"] if args.wipe else []))


def cmd_status(_args) -> None:
    loss, rtt = query("device:ping_loss:ratio30s"), query("device:ping_rtt:seconds30s")
    load = query("max by (device) (device:link_utilization:ratio30s)")

    def show(values: dict[str, float], device: str, scale: int, unit: str) -> str:
        value = values.get(device, math.nan)
        return "-" if math.isnan(value) else f"{value * scale:.1f}{unit}"

    print(f"{'device':<13}{'ping':<7}{'snmp':<7}{'round trip':<13}{'loss':<9}link load")
    for device, (ping, snmp) in device_health().items():
        print(
            f"{device:<13}{'ok' if ping else 'FAIL':<7}{'ok' if snmp else 'FAIL':<7}"
            f"{show(rtt, device, 1000, ' ms'):<13}{show(loss, device, 100, '%'):<9}"
            f"{show(load, device, 100, '%')}"
        )
    open_incidents = incidents("open")
    print(f"\nOpen incidents: {len(open_incidents)}")
    for item in open_incidents:
        print(
            f"  #{item['id']} [{item['severity']}] {item['summary']} (since {item['started_at']})"
        )


def chosen_incident(args) -> dict:
    """Return the incident named on the command line, or else the latest one."""
    latest = next(iter(incidents()), None)
    if args.id is None and latest is None:
        sys.exit("No incidents yet")
    try:
        return incident(args.id or latest["id"])
    except urllib.error.HTTPError as error:
        sys.exit(f"No incident {args.id}" if error.code == 404 else str(error))


def cmd_capture(args) -> None:
    item = chosen_incident(args)
    try:
        packets = packet_capture(item["id"])
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        found = item["capture"]
        failed = found and found["packets"] is None
        reason = found["findings"][0] if failed else "It is not ready, or was deleted as too old"
        sys.exit(f"No packet capture for incident {item['id']}: {reason}")
    CAPTURES.mkdir(exist_ok=True)
    path = CAPTURES / f"incident-{item['id']}.pcapng"
    path.write_bytes(packets)
    print(f"Saved {path.relative_to(ROOT)} ({len(packets) / 1000:.0f} kB). Open it in Wireshark.")


def cmd_show(args) -> None:
    item = chosen_incident(args)
    print(f"#{item['id']} {item['alertname']} on {item['device']}: {item['status']}")
    print(item["summary"])
    if diagnosis := item["diagnosis"]:
        print(f"\nProbable cause: {diagnosis['summary']}")
        print(f"Next step:      {diagnosis['action']}")
        print("Evidence:")
        for line in diagnosis["evidence"]:
            print(f"  - {line}")
    elif item["device"] not in DEVICES:
        print("\nNo diagnosis: this alert is about the monitoring itself, not a network device")
    elif item["status"] == "open":
        print("\nThe diagnosis is still running. Try again in a few seconds.")
    else:
        print("\nThis incident was not diagnosed")
    if found := item["capture"]:
        print("\nPackets on the data network:")
        for line in found["findings"]:
            print(f"  - {line}")
        if found["packets"] is not None:
            print(f"  Get the file: python scripts/lab.py capture {item['id']}")
    elif diagnosis and item["status"] == "open":
        print("\nThe packet capture is still being cut. Try again in a few seconds.")
    print("\nTimeline:")
    for event in item["events"]:
        at = datetime.fromisoformat(event["at"]).astimezone()
        kind = event["kind"] + (f" ({event['severity']})" if event["severity"] else "")
        print(f"  {at:%H:%M:%S}  {kind:<17} {event['message']}")


def cmd_break(args) -> None:
    inject(args.device, args.fault)
    print(f"Injected the {args.fault} fault on {args.device}. Expect {FAULTS[args.fault][0]}.")


def cmd_restore(args) -> None:
    restore(args.device)
    print(f"Repaired {args.device}")


def cmd_smoke(_args) -> None:
    """Inject every fault. Each must raise only its own alert, be explained, and recover."""
    if not all_healthy() or incidents("open"):
        sys.exit("Start from a healthy lab with no open incidents (see: lab.py status)")
    # Outages come first, so that a false alarm during their recovery is still noticed.
    plan = {
        "edge-router": ["device", "congestion"],
        "core-switch": ["latency", "loss"],
        "web-server": ["link", "snmp"],
    }
    last_id = max((i["id"] for i in incidents()), default=0)

    def new_incidents(device: str) -> list[dict]:
        return [i for i in incidents() if i["id"] > last_id and i["device"] == device]

    def explained(device: str, count: int) -> bool:
        found = new_incidents(device)
        if len(found) < count:
            return False
        latest = incident(found[0]["id"])
        return latest["diagnosis"] is not None and latest["capture"] is not None

    def run_device(device: str) -> None:
        for count, fault in enumerate(plan[device], start=1):
            inject(device, fault, quiet=True)
            # Repair only after the diagnosis and capture, or they would show a healthy device.
            _, detect = wait_for(
                f"{FAULTS[fault][0]} on {device}", lambda n=count: explained(device, n), 90
            )
            restore(device, quiet=True)
            _, recover = wait_for(
                f"{device} to recover from {fault}",
                lambda: all(i["status"] == "resolved" for i in new_incidents(device)),
                90,
            )
            print(
                f"{device:<12} {fault:<11} explained {detect:3.0f}s   closed {recover:3.0f}s",
                flush=True,
            )

    print("Testing every fault. This takes about two and a half minutes.", flush=True)
    try:
        with ThreadPoolExecutor() as pool:
            list(pool.map(run_device, plan))
    finally:
        for device in plan:
            restore(device, quiet=True)

    failed = False
    for device, faults in plan.items():
        expected = [FAULTS[fault] for fault in faults]
        found = [incident(i["id"]) for i in reversed(new_incidents(device))]
        actual = [(i["alertname"], (i["diagnosis"] or {}).get("cause")) for i in found]
        if actual != expected:
            failed = True
            print(f"FAIL  {device}: expected {expected}, got {actual}")
        for fault, item in zip(faults, found, strict=False):
            findings = (item["capture"] or {}).get("findings", [])
            if not re.search(IN_PACKETS[fault], "\n".join(findings)):
                failed = True
                print(f"FAIL  {device}: the packets do not show the {fault} fault: {findings}")
            elif packet_capture(item["id"])[:4] != b"\x0a\x0d\x0d\x0a":  # the pcapng signature
                failed = True
                print(f"FAIL  {device}: the {fault} capture is not a Wireshark file")

    # The cut link must be confirmed by the device's own log messages.
    logs = [
        event["message"]
        for item in new_incidents("web-server")
        for event in incident(item["id"])["events"]
        if event["kind"] == "syslog"
    ]
    expected = [f"link-monitor: Interface data0, changed state to {s}" for s in ("down", "up")]
    if logs[-2:] != expected:
        failed = True
        print(f"FAIL  web-server: expected its logs to end with {expected}, got {logs}")
    if failed:
        sys.exit("Smoke test failed")
    print("Smoke test passed")


def cmd_check(_args) -> None:
    ensure_env()
    run = ["docker", "compose", "run", "--rm", "--no-deps", "-T", "--entrypoint"]
    rule_tests = sorted((ROOT / "monitoring/prometheus/tests").glob("*.yml"))
    prom, engine = "/etc/prometheus", ["uv", "run", "--directory", "engine"]
    checks = {
        "compose file": ["docker", "compose", "config", "--quiet"],
        "prometheus config": [*run, "promtool", "prometheus", "check", "config",
                              f"{prom}/prometheus.yml"],
        "alert rule tests": [*run, "promtool", "prometheus", "test", "rules",
                             *(f"{prom}/tests/{path.name}" for path in rule_tests)],
        "alertmanager config": [*run, "amtool", "alertmanager", "check-config",
                                "/etc/alertmanager/alertmanager.yml"],
        "engine tests": [*engine, "pytest", "-q"],
        "python lint": [*engine, "ruff", "check", ".", "../scripts"],
        "python format": [*engine, "ruff", "format", "--check", ".", "../scripts"],
    }  # fmt: skip
    # Install once first, so the three engine checks do not race to build the environment.
    subprocess.run(["uv", "sync", "--quiet", "--directory", "engine"], cwd=ROOT, check=True)

    def run_check(command: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            command, cwd=ROOT, check=False, capture_output=True, text=True, encoding="utf-8"
        )

    with ThreadPoolExecutor() as pool:
        results = dict(zip(checks, pool.map(run_check, checks.values()), strict=True))
    for name, result in results.items():
        print(f"{'pass' if result.returncode == 0 else 'FAIL'}  {name}")
        if result.returncode != 0:
            print(result.stdout + result.stderr)
    sys.exit(any(r.returncode for r in results.values()))


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(required=True, metavar="command")
    for name, func, text in (
        ("up", cmd_up, "build and start the lab, then wait until it is healthy"),
        ("down", cmd_down, "stop the lab"),
        ("status", cmd_status, "show device health and open incidents"),
        ("show", cmd_show, "show an incident's cause, evidence, packets and timeline"),
        ("capture", cmd_capture, "save an incident's packets for Wireshark"),
        ("break", cmd_break, "inject a fault"),
        ("restore", cmd_restore, "undo a fault"),
        ("smoke", cmd_smoke, "end-to-end test on the running lab"),
        ("check", cmd_check, "static checks and unit tests"),
    ):
        command = sub.add_parser(name, help=text)
        command.set_defaults(func=func)
        if name in ("break", "restore"):
            command.add_argument("device", choices=DEVICES)
        if name in ("show", "capture"):
            command.add_argument("id", type=int, nargs="?", help="default: the latest incident")
        if name == "break":
            command.add_argument("--fault", choices=FAULTS, default="device")
        if name == "down":
            command.add_argument("--wipe", action="store_true", help="also delete stored data")
    args = parser.parse_args()
    try:
        args.func(args)
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
    except urllib.error.URLError as error:
        sys.exit(f"Cannot reach the lab ({error.reason}). Is it running? Try: lab.py up")


if __name__ == "__main__":
    main()
