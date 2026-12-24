# Architecture

## How a failure becomes an incident

```
 devices ──ping──> blackbox-exporter ─┐
    └─────SNMPv3──> snmp-exporter ────┴─> Prometheus ──alert──> Alertmanager
                                              │                      │ webhook + token
                                              v                      v
                                           Grafana             incident engine ──> SQLite
```

1. Prometheus pings each device every second and reads its interface counters every 5.
2. Recording rules turn those samples into availability, loss, round trip and link utilization. The alerts and the dashboard both use these numbers, so they always agree.
3. Alert rules act on them. A condition must hold for a while before it fires, so one lost ping raises nothing.
4. Alertmanager groups alerts by device and posts them to the engine.
5. The engine opens one incident per failure and closes it when the alert clears.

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

## How the lab simulates a real link

- Each device's data link is capped at 10 Mbit/s with Linux traffic control. The device reports that capacity over SNMP, as real hardware does. Virtual links otherwise claim 10 Gbit/s, and utilization would always read as zero.
- The cap covers traffic leaving the device. Traffic coming in is limited by the sender.
- Faults are set by `lab/device/fault.sh`, which runs inside the device.
- `traffic-sink` receives the congestion traffic. It is not monitored, so only the congested device raises an alert.

## Networks

| Network | Carries | Internet access |
|---|---|---|
| `mgmt` | SNMP | no |
| `data` | ping and test traffic; faults are injected here | no |
| `ops` | the monitoring stack; devices are not attached to it | yes |

## Security decisions

- **SNMPv3 with authentication and encryption.** v1 and v2c send their password in clear text, so the devices reject them. The SNMP user is read-only and sees only the system and interface tables.
- **SNMP listens on the management network only.**
- **No default passwords.** `lab.py` generates them into `.env`, which git ignores.
- **The incident API needs a token.** Without it, anything on the network could forge or read incidents.
- **Ports are published on 127.0.0.1 only.** Prometheus and Alertmanager have no sign-in, so they must stay local. Exposing them needs a reverse proxy with authentication.
- **The engine cannot control Docker.** Access to the Docker socket amounts to root on the host. Faults are injected from the host by `lab.py`.
- **Containers drop all Linux capabilities.** Devices get back two: one to bind port 161 and one to change their own links.

## Design choices

| Choice | Instead of | Why |
|---|---|---|
| Docker devices | GNS3 or real hardware | Starts in seconds, and failures can be scripted. The SNMP side works the same against real equipment. |
| Prometheus polling exporters | A custom Python poller | Storage, alerting and graphs come for free. Python is kept for incident logic. |
| SQLite | PostgreSQL | One writer and few rows. |

## Known limits

- If `snmp-exporter` dies, every device raises `SnmpUnavailable` as well as `MonitoringComponentDown`.
- If `blackbox-exporter` dies, dead devices are not detected. `MonitoringComponentDown` is the warning sign.
- If a fault is repaired while the monitoring stack is stopped, its incident stays open, because the "resolved" message is never sent. Repair faults and wait for 0 open incidents before running `down`.
- An incident closes when its alert clears. Phase 6 adds an independent recovery check.
- A ping that takes longer than 500 ms counts as lost, because devices are probed every second.
- Pinging every second suits a small lab. For many devices, use a slower interval with longer windows, or a dedicated tool such as `smokeping_prober`.
- Alert timings are tuned for demos. Use longer ones on a real network.
