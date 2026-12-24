# Roadmap

Each phase ends in something you can demo. Do them in order, because later phases use the data from earlier ones.

## Where the project stands against its description

| Claim | Phase | Status |
|---|---|---|
| Centralized platform using Prometheus, Grafana and SNMP | 1 | done |
| Track device availability | 1 | done |
| Automated alerts for network failures | 1 | done |
| Track latency | 2 | done |
| Track bandwidth utilization | 2 | done |
| Track packet loss | 2 | done |
| Automated alerts for performance anomalies | 2 | done, with fixed thresholds |
| Syslog integration | 3 | done |
| Diagnostic workflows and root cause | 4 | done, with written rules |
| Wireshark traffic analysis | 5 | done, automated with `tshark` |
| Automated incident response | 6 | done for one safe repair: restarting an SNMP agent |
| Validate recovery through simulated failures | 6 | done |

## Phase 1: Working skeleton (done)

One path working end to end: a device fails, an alert fires, an incident opens, the device recovers, the incident closes.

**Done when:** `lab.py check` and `lab.py smoke` pass.

## Phase 2: Performance metrics and alerts (done)

- Latency, packet loss and congestion faults, using Linux traffic control and `iperf`.
- `HighLatency`, `PacketLoss` and `LinkSaturated` alerts, each with rule tests.
- Loss and utilization panels in Grafana, with the alert level drawn on each graph.

**Done when:** each fault raises its own alert and no other. `lab.py smoke` checks this.

## Phase 3: Syslog (done)

- A syslog listener in the engine, for both standard formats (RFC 3164 and RFC 5424).
- A link monitor in each device that reports link changes and restarts.
- Protection against forged, malformed and excessive messages.
- Device messages in the incident's timeline. See them with `lab.py show`.

**Done when:** cutting a link shows the device's own "link down" message in the incident. `lab.py smoke` checks this.

## Phase 4: Automated diagnosis (done)

- When an incident opens, the engine runs fresh checks: ping, SNMP interface state and recent metrics.
- Written rules turn the results into a probable cause, with the evidence and a next step.
- The checks go through the existing exporters, so the engine runs no shell commands.
- A frozen SNMP agent as a sixth fault, so that every device alert can be tested.

**Done when:** every fault gets the right cause. Unit tests cover each rule, and `lab.py smoke` checks all six faults.

## Phase 5: Packet capture and Wireshark (done)

- A tap records the data network all the time into a two-minute ring, so a capture includes the start of the failure.
- When an incident opens, `tshark` analyzes the device's packets: unanswered pings, reply times, unanswered ARP requests, busiest flow and retransmissions.
- The `.pcapng` file is saved with the incident and opens in Wireshark. Old captures are deleted automatically.
- `tshark` runs in a container without network access, privileges or secrets.

**Done when:** a packet loss incident links to a capture that shows the loss. `lab.py smoke` checks this, and what the packets show for the other five faults.

## Phase 6: Recovery validation and scenarios (done)

- After an alert clears, the engine checks the device again. The incident stays open until the check passes.
- The engine compares open incidents with the alerts that are actually firing, so a lost "resolved" message leaves nothing behind.
- Restarting a frozen SNMP agent is automated, over an SSH connection that can do nothing else. It starts in dry-run mode, has a limit, and logs every action.
- Seven scripted scenarios, including a failure that changes into another one.

**Done when:** one command runs every scenario and prints a results table. That is `lab.py smoke`.

## Phase 7: Hardening and presentation (done)

- GitHub Actions runs `lab.py check` and an image vulnerability scan on every push, and once a week.
- Notifications to Slack or Discord when an incident opens, a repair fails, or a recovery is confirmed.
- A Grafana dashboard with open incidents, mean time to recover, and automated repairs.
- A demo recording and the measured results in the README.

**Done when:** someone else can clone the repository and run the demo from the README.

## Ideas for later

- Alert levels that learn what is normal for each device, instead of fixed ones.
- Run the failure scenarios on GitHub too, if its machines support the network faults.
- Syslog over TLS, and real devices or GNS3 in the inventory.
