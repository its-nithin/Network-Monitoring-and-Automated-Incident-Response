"""Works out the probable cause of an incident from what the checks measured.

The rules never see the alert's name. They judge only fresh evidence, so a misleading
alert cannot bias them. Device logs are quoted as evidence but decide nothing, because
syslog can be forged.
"""

from dataclasses import dataclass

# The same levels as the alert rules in monitoring/prometheus/rules/performance.yml.
MAX_LOSS = 0.05
MAX_ROUND_TRIP = 0.1  # seconds
MAX_LOAD = 0.8


@dataclass(frozen=True)
class Facts:
    """What the checks found. None means that a check could not run.

    That is different from a check that ran and failed: a broken exporter says nothing
    about the device.
    """

    pings: int | None = None
    answered: int = 0
    round_trip: float | None = None
    usual_round_trip: float | None = None
    snmp: bool | None = None
    enabled: bool | None = None  # ifAdminStatus: is the interface switched on?
    link_up: bool | None = None  # ifOperStatus: does it have a working link?
    metrics: bool = False  # could Prometheus be queried?
    load_in: float | None = None
    load_out: float | None = None
    errors: int | None = None  # interface errors in the last 5 minutes

    @property
    def loss(self) -> float:
        return 1 - self.answered / self.pings if self.pings else 0.0


@dataclass(frozen=True)
class Diagnosis:
    cause: str
    summary: str
    action: str


def _monitoring_fault(missing: str) -> Diagnosis:
    return Diagnosis(
        "monitoring_fault",
        f"Inconclusive: {missing} could not be checked, so the monitoring itself has a problem",
        "Repair the monitoring first: check that Prometheus and both exporters are running.",
    )


def diagnose(facts: Facts) -> Diagnosis:
    """Apply the rules in order. The first match wins."""
    if not facts.pings:
        return _monitoring_fault("ping")
    if facts.answered == 0:
        return _diagnose_outage(facts)
    if facts.snmp is False:
        return Diagnosis(
            "snmp_unavailable",
            "The device is running, but its SNMP agent is stopped or hung, "
            "or its management link is down",
            "Restart the SNMP agent. If that fails, check its credentials and management link.",
        )
    return _diagnose_performance(facts)


def _diagnose_outage(facts: Facts) -> Diagnosis:
    if facts.snmp is None:
        return _monitoring_fault("SNMP")
    if not facts.snmp:
        return Diagnosis(
            "device_unreachable",
            "The device is off, has crashed, or has lost both of its networks",
            "Check the device's power and console, then its network connections.",
        )
    if facts.enabled is False:
        return Diagnosis(
            "interface_disabled",
            "The device is running, but its data interface has been switched off",
            "Find out who disabled the interface and why, then enable it again.",
        )
    if facts.link_up is False:
        return Diagnosis(
            "link_lost",
            "The device is running and its data interface is on, but the link is dead",
            "Check the cable, the transceiver and the port at the far end.",
        )
    return Diagnosis(
        "path_blocked",
        "The device and its link are up, but nothing gets through to it",
        "Check the routing and firewall rules on the way to the device.",
    )


def _diagnose_performance(facts: Facts) -> Diagnosis:
    # Saturation first: a full link also causes loss and delay.
    for direction, load in (("outbound", facts.load_out), ("inbound", facts.load_in)):
        if load is not None and load > MAX_LOAD:
            return Diagnosis(
                "link_saturated",
                f"The data link is full of {direction} traffic",
                "Find the source of the traffic, then limit it or add capacity.",
            )

    load_known = facts.load_in is not None and facts.load_out is not None
    if not load_known:
        load = "but its link load could not be checked"
    else:
        load = "and its link is not full"
    lossy = facts.loss > MAX_LOSS
    slow = facts.round_trip is not None and facts.round_trip > MAX_ROUND_TRIP
    if lossy and facts.errors:
        return Diagnosis(
            "faulty_interface",
            "The device's data interface is reporting errors and packets are being lost",
            "Replace the cable or transceiver, then check the port.",
        )
    if lossy and slow:
        return Diagnosis(
            "degraded_path",
            f"The path to the device is both losing and delaying packets, {load}",
            "Check each hop on the way to the device for faults or overload.",
        )
    if lossy:
        return Diagnosis(
            "packet_loss",
            f"Packets are being dropped on the path to the device, {load}",
            "Check each hop on the way to the device for faults.",
        )
    if slow:
        return Diagnosis(
            "slow_path",
            f"Something on the path to the device is delaying packets, {load}",
            "Check the way to the device for a detour or an overloaded hop.",
        )
    if facts.snmp is None:
        return _monitoring_fault("SNMP")
    if not facts.metrics:
        return _monitoring_fault("link load")
    if not load_known:
        return Diagnosis(
            "no_reading",
            "Inconclusive: there is no reading of the link load yet",
            "Wait half a minute. If there is still no reading, check the SNMP agent.",
        )
    return Diagnosis(
        "cleared",
        "Inconclusive: everything was working again by the time of the checks",
        "Nothing to repair now. If it comes back, look for an intermittent fault.",
    )


def describe(facts: Facts) -> list[str]:
    """List the facts in words, including the checks that could not run."""
    lines = []
    if not facts.pings:
        lines.append("Ping: could not be checked")
    else:
        line = f"Ping: {facts.answered} of {facts.pings} answered"
        if facts.round_trip is not None:
            line += f", {facts.round_trip * 1000:.1f} ms on average"
            if facts.usual_round_trip is not None:
                line += f" (usually {facts.usual_round_trip * 1000:.1f} ms)"
        lines.append(line)

    snmp = {True: "answered", False: "no answer", None: "could not be checked"}[facts.snmp]
    lines.append(f"SNMP: {snmp}")
    if facts.enabled is not None and facts.link_up is not None:
        lines.append(
            f"Data interface: switched {'on' if facts.enabled else 'off'}, "
            f"link {'up' if facts.link_up else 'down'}"
        )
    if facts.load_in is not None and facts.load_out is not None:
        lines.append(f"Link load: {facts.load_out:.0%} outbound, {facts.load_in:.0%} inbound")
    if facts.errors is not None:
        lines.append(f"Interface errors in the last 5 minutes: {facts.errors}")
    return lines
