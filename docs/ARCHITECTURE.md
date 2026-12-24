# Architecture

## How a failure becomes an incident

```
 devices ──ping──> blackbox-exporter ─┐
    └─────SNMPv3──> snmp-exporter ────┴─> Prometheus ──alert──> Alertmanager
                                              │                      │ webhook + token
                                              v                      v
                                           Grafana             incident engine ──> SQLite
                                                                     ^
 devices ──syslog (UDP)──────────────────────────────────────────────┘
```

1. Prometheus pings each device every second and reads its interface counters every 5.
2. Recording rules turn those samples into availability, loss, round trip and link utilization. The alerts and the dashboard both use these numbers, so they always agree.
3. Alert rules act on them. A condition must hold for a while before it fires, so one lost ping raises nothing.
4. Alertmanager groups alerts by device and posts them to the engine.
5. The engine opens one incident per failure and closes it when the alert clears.
6. Devices also send their own logs to the engine, which shows them in the incident's timeline.

## Telling failures apart

| Ping (data network) | SNMP (management network) | Alert |
|---|---|---|
| fails | fails | `DeviceDown` |
| fails | works | `DataLinkDown` |
| works | fails | `SnmpUnavailable` |

This only works because ping and SNMP travel over different networks. With one network, a cut cable and a dead device look the same.

## Performance alerts

| Alert | Fires when | Measured over |
|---|---|---|
| `HighLatency` | the average round trip is above 100 ms | 30 seconds of answered pings |
| `PacketLoss` | more than 5% of pings are lost | 30 seconds of pings |
| `LinkSaturated` | traffic is above 80% of the link's capacity | 30 seconds of SNMP counters |

Three rules keep one problem from raising several alerts:

- **Loss is not an outage.** A device counts as down only after 10 seconds without a single reply.
- **An outage is not loss.** After a repair, the 30-second loss window still holds failed pings. `PacketLoss` must hold for 35 seconds, so they age out before it can fire.
- **Saturation comes first.** A full link causes delay and loss, so `LinkSaturated` hides the other two.

These conditions are written into the alert rules, not into Alertmanager's inhibition. Inhibition can also mute the "resolved" message, which would leave an incident open.

## Device logs

Alerts say what the monitoring sees from outside. Syslog adds what the device says itself.

- **What devices send.** A link monitor in each device watches the kernel, and logs when the data link goes down or up. It also logs when the device starts. It knows nothing about the injected faults, so its messages are real evidence.
- **What incidents show.** The device's messages from two minutes before the alert until it clears. The alert fires about 20 seconds or more after the failure, so the "link down" message always comes first.
- **When a device is too noisy.** An incident shows at most 100 messages, and keeps the most severe.
- **Whose clock counts.** The engine orders messages by when it received them, because a device's clock may be wrong.

Some incidents have no messages, and that is correct. A device that loses power cannot say so, and Linux does not log latency, packet loss or congestion.

Syslog over UDP has no authentication, so the engine treats every message as untrusted:

| Risk | What the engine does |
|---|---|
| A device writes into another's incidents | Accepts a message only if it names a device in the inventory and comes from that device's address |
| Terminal codes or fake lines in the text | Removes control characters |
| Floods | Allows each device 10 messages a second, with bursts of 100, and stores its latest 10,000 |
| Oversized or malformed messages | Truncates or drops them |

The engine's own log counts the messages it dropped, once a minute.

## How the lab simulates a real link

- Each device's data link is capped at 10 Mbit/s with Linux traffic control. The device reports that capacity over SNMP, as real hardware does. Virtual links otherwise claim 10 Gbit/s, and utilization would always read as zero.
- The cap covers traffic leaving the device. Traffic coming in is limited by the sender.
- Faults are set by `lab/device/fault.sh`, which runs inside the device.
- `traffic-sink` receives the congestion traffic. It is not monitored, so only the congested device raises an alert.

## Networks

| Network | Carries | Internet access |
|---|---|---|
| `mgmt` | SNMP and syslog | no |
| `data` | ping and test traffic; faults are injected here | no |
| `ops` | the monitoring stack; devices are not attached to it | yes |

## Security decisions

- **SNMPv3 with authentication and encryption.** v1 and v2c send their password in clear text, so the devices reject them. The SNMP user is read-only and sees only the system and interface tables.
- **SNMP listens on the management network only.**
- **No default passwords.** `lab.py` generates them into `.env`, which git ignores.
- **The incident API needs a token.** The engine is on the management network to receive syslog, so devices can reach its API too. Without the token they can see only the API's documentation and health check.
- **Ports are published on 127.0.0.1 only.** Prometheus and Alertmanager have no sign-in, so they must stay local. Exposing them needs a reverse proxy with authentication.
- **The engine cannot control Docker.** Access to the Docker socket amounts to root on the host. Faults are injected from the host by `lab.py`.
- **Containers drop all Linux capabilities.** Devices get back two: one to bind port 161 and one to change their own links.

## Design choices

| Choice | Instead of | Why |
|---|---|---|
| Docker devices | GNS3 or real hardware | Starts in seconds, and failures can be scripted. The SNMP side works the same against real equipment. |
| Prometheus polling exporters | A custom Python poller | Storage, alerting and graphs come for free. Python is kept for incident logic. |
| SQLite | PostgreSQL | One engine writes, at a limited rate, and storage is capped. |

## Known limits

- If `snmp-exporter` dies, every device raises `SnmpUnavailable` as well as `MonitoringComponentDown`.
- If `blackbox-exporter` dies, dead devices are not detected. `MonitoringComponentDown` is the warning sign.
- If a fault is repaired while the monitoring stack is stopped, its incident stays open, because the "resolved" message is never sent. Repair faults and wait for 0 open incidents before running `down`.
- An incident closes when its alert clears. Phase 6 adds an independent recovery check.
- Syslog over UDP is not encrypted, and messages can be lost, for example while the engine restarts. The sender's address can be forged by anything that controls the management network. Real networks that need more use syslog over TLS.
- A heavy flood can overflow the system's network buffer before the engine reads it. Those losses are not counted, and can include other devices' messages. In tests, another device's 20 messages all arrived during floods of about 2,000 and 10,000 messages a second, and 15 of 20 during about 170,000 a second.
- The hostname that a device puts in its messages must match its name in the inventory.
- A ping that takes longer than 500 ms counts as lost, because devices are probed every second.
- Pinging every second suits a small lab. For many devices, use a slower interval with longer windows, or a dedicated tool such as `smokeping_prober`.
- Alert timings are tuned for demos. Use longer ones on a real network.
