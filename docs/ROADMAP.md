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
| Syslog integration | 3 | not started |
| Diagnostic workflows and root cause | 4 | not started |
| Wireshark traffic analysis | 5 | not started |
| Validate recovery through simulated failures | 6 | basic version in `lab.py smoke` |

## Phase 1: Working skeleton (done)

One path working end to end: a device fails, an alert fires, an incident opens, the device recovers, the incident closes.

**Done when:** `lab.py check` and `lab.py smoke` pass.

## Phase 2: Performance metrics and alerts (done)

- Latency, packet loss and congestion faults, using Linux traffic control and `iperf`.
- `HighLatency`, `PacketLoss` and `LinkSaturated` alerts, each with rule tests.
- Loss and utilization panels in Grafana, with the alert level drawn on each graph.

**Done when:** each fault raises its own alert and no other. `lab.py smoke` checks this.

## Phase 3: Syslog

- Send device logs to a syslog listener in the engine, over `mgmt`.
- Add a small link watcher to the device image, because containers do not log link changes on their own.
- Parse and store messages. Treat them as untrusted: limit size and rate, and never run anything from them.
- Attach messages from around the failure to the incident's timeline.

**Done when:** cutting a link shows the device's own "link down" message in the incident.

## Phase 4: Automated diagnosis

- When an incident opens, run checks from the engine: ping, SNMP interface state, recent syslog and recent metrics.
- Turn the results into a probable cause with written rules, and list the evidence for it.
- Pass arguments to diagnostic commands as lists, never through a shell, and only for devices in the inventory.

**Done when:** every fault type gets the right cause, proven by tests.

## Phase 5: Packet capture and Wireshark

- Capture a short, size-limited trace on the data network when an incident opens.
- Analyze it with `tshark`: retransmissions, unanswered pings, top talkers.
- Save the `.pcapng` file with the incident so it opens in Wireshark. Delete old captures automatically, because they can hold sensitive data.

**Done when:** a packet loss incident links to a capture that shows the loss.

## Phase 6: Recovery validation and scenarios

- After an alert clears, probe the device again before closing the incident. Reopen it if the check fails.
- When the engine starts, compare open incidents with the alerts that are actually firing, and close the stale ones.
- Script the failure scenarios, and record time to detect and time to recover for each.
- Add safe automated responses, such as restarting an SNMP agent. Start in dry-run mode, allow only listed actions, and log every one.

**Done when:** one command runs every scenario and prints a results table.

## Phase 7: Hardening and presentation

- Run `lab.py check` and an image vulnerability scan in GitHub Actions.
- Add notifications to Slack, Discord or email.
- Add a Grafana view of incidents and mean time to recover.
- Record a demo, and put the measured results from phase 6 in the README.

**Done when:** someone else can clone the repository and run the demo from the README.
