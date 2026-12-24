"""Control the lab from the host. Needs only Python and Docker (plus uv for `check`).

python scripts/lab.py up                     start everything
python scripts/lab.py status                 show devices and open incidents
python scripts/lab.py show                   show the latest incident (or: show 12)
python scripts/lab.py capture                save its packet capture for Wireshark (or: capture 12)
python scripts/lab.py break edge-router      stop a device
python scripts/lab.py break edge-router --fault latency   or link, loss, congestion, snmp
python scripts/lab.py restore edge-router    undo any fault
python scripts/lab.py smoke                  run every failure scenario and print the results
python scripts/lab.py check                  run every static check and unit test
python scripts/lab.py scan                   look for known vulnerabilities in the lab's images
"""

import argparse
import json
import math
import re
import secrets
import subprocess
import sys
import tempfile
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
# The images that this project builds, by the service that builds each one.
IMAGES = {
    "engine": "netmon-engine:dev",
    "keygen": "netmon-device:dev",
    "tap": "netmon-capture:dev",
}
# Grype 0.124.0, pinned to its content, because a scanner is a good target for attackers.
SCANNER = "anchore/grype@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77"
SCANNER_VOLUME = "netmon-grype"
# Each fault, the one alert it must raise, and the cause the engine must find.
FAULTS = {
    "device": ("DeviceDown", "device_unreachable"),
    "link": ("DataLinkDown", "interface_disabled"),
    "latency": ("HighLatency", "slow_path"),
    "loss": ("PacketLoss", "packet_loss"),
    "congestion": ("LinkSaturated", "link_saturated"),
    "snmp": ("SnmpUnavailable", "snmp_unavailable"),
}
# The failure scenarios of `smoke`. Devices are tested at the same time. Outages come first,
# so that a false alarm during their recovery is still noticed.
SCENARIOS = {
    "edge-router": ["device", "congestion", "link then device"],
    "core-switch": ["latency", "loss"],
    "web-server": ["link", "snmp"],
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
    running = compose("ps", "--services", "--status", "running", quiet=True).split()
    for device in DEVICES:
        if device in running:
            restore(device, quiet=True)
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
    if args.wipe:  # the scanner's database is not part of the Compose project
        subprocess.run(["docker", "volume", "rm", "--force", SCANNER_VOLUME], check=True)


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
    engine = get_json("ENGINE_PORT", "/healthz")
    print(f"\nAutomated responses: {engine['responses']}")
    print(f"Notifications: {engine['notifications']}")
    open_incidents = incidents("open")
    print(f"Open incidents: {len(open_incidents)}")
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
    if response := item["response"]:
        print(f"\nAutomated response ({response['state']}): {response['detail']}")
    if recovery := item["recovery"]:
        if recovery["verified_at"]:
            print("\nRecovery: confirmed by a fresh check")
        else:
            problem = recovery["problem"] or "the device is being checked"
            print(f"\nRecovery: the alert has cleared, but not confirmed yet: {problem}")
        for line in recovery["evidence"]:
            print(f"  - {line}")
    print("\nTimeline:")
    for event in item["events"]:
        at = datetime.fromisoformat(event["at"]).astimezone()
        kind = event["kind"] + (f" ({event['severity']})" if event["severity"] else "")
        print(f"  {at:%H:%M:%S}  {kind:<18} {event['message']}")


def cmd_break(args) -> None:
    inject(args.device, args.fault)
    print(f"Injected the {args.fault} fault on {args.device}. Expect {FAULTS[args.fault][0]}.")


def cmd_restore(args) -> None:
    restore(args.device)
    print(f"Repaired {args.device}")


def cmd_smoke(_args) -> None:
    """Run every scenario. Each must raise only its own alerts, be explained, and recover."""
    if not all_healthy() or incidents("open"):
        sys.exit("Start from a healthy lab with no open incidents (see: lab.py status)")
    last_id = max((i["id"] for i in incidents()), default=0)

    def run_device(device: str) -> list[dict]:
        results = []
        for scenario in SCENARIOS[device]:
            result = run_scenario(device, scenario)
            print(f"  finished: {scenario} on {device}", flush=True)
            results.append(result)
        return results

    print("Running every scenario. This takes about four minutes.", flush=True)
    try:
        with ThreadPoolExecutor() as pool:
            results = [result for part in pool.map(run_device, SCENARIOS) for result in part]
    finally:
        for device in SCENARIOS:
            restore(device, quiet=True)

    print("\nDetected: from the fault to the incident. Recovered: from the repair to the")
    print("incident's verified end.\n")
    print(f"{'fault':<19}{'device':<13}{'detected':>8}{'recovered':>11}  {'repaired by':<13}alert")
    for r in results:
        print(
            f"{r['scenario']:<19}{r['device']:<13}{r['detected']:>7.0f}s{r['recovered']:>10.0f}s"
            f"  {r['repaired_by']:<13}{', '.join(alert for alert, _ in r['found'])}"
        )
    print()

    problems = [f"{r['scenario']} on {r['device']}: {p}" for r in results for p in r["problems"]]
    seen = {number for r in results for number in r["ids"]}
    problems += [
        f"unexpected {i['alertname']} on {i['device']} (incident {i['id']})"
        for i in incidents()
        if i["id"] > last_id and i["id"] not in seen
    ]
    for problem in problems:
        print(f"FAIL  {problem}")
    if problems:
        sys.exit("Smoke test failed")
    print("Smoke test passed")


def run_scenario(device: str, scenario: str) -> dict:
    """Break a device, let the engine work, repair it if the engine did not, and judge."""
    faults = scenario.split(" then ")
    before = {i["id"] for i in incidents()}

    def new() -> list[dict]:
        """Return this scenario's incidents in full, oldest first."""
        ids = sorted(
            i["id"] for i in incidents() if i["device"] == device and i["id"] not in before
        )
        return [incident(number) for number in ids]

    def explained(count: int) -> bool:
        found = new()
        return len(found) >= count and all(i["diagnosis"] and i["capture"] for i in found)

    problems = []
    for count, fault in enumerate(faults, start=1):
        start = time.monotonic()
        inject(device, fault, quiet=True)
        wait_for(f"{FAULTS[fault][0]} on {device}", lambda n=count: len(new()) >= n, 90)
        if count == 1:
            detected = time.monotonic() - start
        # Repair only after the diagnosis and capture, or they would show a healthy device.
        wait_for(f"{device} to be explained", lambda n=count: explained(n), 60)

    if len(faults) > 1:
        # The first alert has cleared, because the failure changed. Nothing is repaired, so
        # its incident must stay open.
        wait_for(
            f"the recovery check to reject {device}",
            lambda: new()[0]["recovery"] and new()[0]["recovery"]["problem"],
            60,
        )
        if any(i["status"] != "open" for i in new()):
            problems.append("an incident closed although the device was still broken")

    repaired_by = "lab.py"
    if faults == ["snmp"]:
        wait_for(
            "the automated response",
            lambda: new()[0]["response"] and new()[0]["response"]["state"] != "running",
            60,
        )
        state = new()[0]["response"]["state"]
        if state == "succeeded":
            repaired_by = "engine"
        elif state != "dry-run":
            problems.append(f"the automated response {state}: {new()[0]['response']['detail']}")
    start = time.monotonic()
    if repaired_by != "engine":  # otherwise lab.py must not help, or it would hide a failure
        restore(device, quiet=True)
    wait_for(
        f"{device} to recover from {scenario}",
        lambda: all(i["status"] == "resolved" for i in new()),
        120,
    )
    recovered = time.monotonic() - start

    items = new()
    if repaired_by == "engine":
        times = (items[0]["response"]["at"], items[0]["recovery"]["verified_at"])
        began, ended = (datetime.fromisoformat(at) for at in times)
        recovered = (ended - began).total_seconds()
    found = [(i["alertname"], (i["diagnosis"] or {}).get("cause")) for i in items]
    expected = [FAULTS[fault] for fault in faults]
    if found != expected:
        problems.append(f"expected {expected}, got {found}")
    if not all(i["recovery"] and i["recovery"]["verified_at"] for i in items):
        problems.append("an incident closed without a recovery check")
    findings = "\n".join(items[0]["capture"]["findings"])
    if not re.search(IN_PACKETS[faults[0]], findings):
        problems.append(f"the packets do not show the fault: {findings}")
    elif packet_capture(items[0]["id"])[:4] != b"\x0a\x0d\x0d\x0a":  # the pcapng signature
        problems.append("the capture is not a Wireshark file")
    if scenario == "link":
        # The device's own log messages must confirm the cut link.
        logs = [e["message"] for e in items[0]["events"] if e["kind"] == "syslog"]
        wanted = [f"link-monitor: Interface data0, changed state to {s}" for s in ("down", "up")]
        if logs[-2:] != wanted:
            problems.append(f"expected its logs to end with {wanted}, got {logs}")
    return {
        "scenario": scenario,
        "device": device,
        "detected": detected,
        "recovered": recovered,
        "repaired_by": repaired_by,
        "found": found,
        "ids": [i["id"] for i in items],
        "problems": problems,
    }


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


def cmd_scan(_args) -> None:
    """Fail if an image has a known vulnerability of high or critical severity with a fix."""
    ensure_env()
    compose("build", "--quiet", *IMAGES, quiet=True)
    grype = ["docker", "run", "--rm", "--env", "GRYPE_CHECK_FOR_APP_UPDATE=false",
             "--volume", f"{SCANNER_VOLUME}:/db", "--env", "GRYPE_DB_CACHE_DIR=/db"]  # fmt: skip
    print("Updating the vulnerability database. The first time takes a minute or two.", flush=True)
    subprocess.run([*grype, SCANNER, "--quiet", "db", "update"], check=True)

    with tempfile.TemporaryDirectory() as folder:

        def scan(name: str) -> subprocess.CompletedProcess:
            # The scanner gets a copy of the image, no network, and no access to Docker.
            image = IMAGES[name]
            subprocess.run(["docker", "save", image, "-o", f"{folder}/{name}.tar"], check=True)
            return subprocess.run(
                [*grype, "--network", "none", "--volume", f"{folder}:/in:ro",
                 "--env", "GRYPE_DB_AUTO_UPDATE=false", SCANNER, "--quiet",
                 f"docker-archive:/in/{name}.tar", "--only-fixed", "--fail-on", "high"],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )  # fmt: skip

        with ThreadPoolExecutor() as pool:
            results = dict(zip(IMAGES.values(), pool.map(scan, IMAGES), strict=True))
    for image, result in results.items():
        print(f"{'pass' if result.returncode == 0 else 'FAIL'}  {image}")
        if result.returncode != 0:
            print(result.stdout + result.stderr)
    if any(r.returncode for r in results.values()):
        sys.exit("To install the newest fixes, run: docker compose build --no-cache --pull")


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
        (
            "smoke",
            cmd_smoke,
            "run every failure scenario on the running lab, and print the results",
        ),
        ("check", cmd_check, "static checks and unit tests"),
        ("scan", cmd_scan, "look for known vulnerabilities in the lab's images"),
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
