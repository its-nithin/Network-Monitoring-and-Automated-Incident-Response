# Network Monitoring & Automated Incident Response

[![checks](https://github.com/its-nithin/Network-Monitoring-and-Automated-Incident-Response/actions/workflows/checks.yml/badge.svg)](https://github.com/its-nithin/Network-Monitoring-and-Automated-Incident-Response/actions/workflows/checks.yml)

A network monitoring lab that detects failures, works out the cause, and tracks each one as an incident until a fresh check confirms that the network has recovered. It can repair a frozen SNMP agent by itself.

It runs entirely in Docker: three simulated devices, Prometheus, Alertmanager, Grafana, and a Python incident engine.

![A link is cut and restored by hand, then a frozen SNMP agent is repaired by the engine](docs/demo.gif)

*The recording is sped up. First a link is cut and restored by hand. Then an SNMP agent freezes, and the engine repairs it.*

## Measured results

`python scripts/lab.py smoke` breaks the lab in seven ways and measures each one. This is one run on a laptop, with automated repairs switched on:

| Fault | Detected | Recovered | Repaired by |
|---|---|---|---|
| Device stopped | 25 s | 23 s | `lab.py` |
| Link cut | 26 s | 11 s | `lab.py` |
| Link cut, then the device stopped | 29 s | 23 s | `lab.py` |
| Latency of 200 ms | 47 s | 24 s | `lab.py` |
| Packet loss of 30% | 50 s | 40 s | `lab.py` |
| Link congestion | 51 s | 21 s | `lab.py` |
| SNMP agent frozen | 47 s | 16 s | **the engine** |

- **Detected** is the time from the fault to the open incident.
- **Recovered** is the time from the repair to the verified end of the incident. It does not include the time that a person needs to notice and react.

These are times from a small lab with short alert delays, not from a real network. [Architecture](docs/ARCHITECTURE.md) explains how it works and lists its known limits, and the [roadmap](docs/ROADMAP.md) shows how it was built.

## Requirements

- Docker Desktop, running (tested with Docker 29.8 and Compose 5.5)
- Python 3.13 or newer
- [uv](https://docs.astral.sh/uv/), for the engine's tests
- Optional: [Wireshark](https://www.wireshark.org/), to open the packet captures

## Quick start

```powershell
git clone https://github.com/its-nithin/Network-Monitoring-and-Automated-Incident-Response.git
cd Network-Monitoring-and-Automated-Incident-Response
python scripts/lab.py up
```

The first run creates `.env` with random passwords, builds the images, and waits until every device is healthy.

| Service | Address | Sign-in |
|---|---|---|
| Grafana | http://localhost:3001 | `admin`, with `GRAFANA_ADMIN_PASSWORD` from `.env` |
| Prometheus | http://localhost:9090 | none |
| Alertmanager | http://localhost:9093 | none |
| Incident API | http://localhost:8000/docs | `ENGINE_TOKEN` from `.env` |

If a port is taken, change it in `.env` and run `up` again.

Grafana has two dashboards: **Network overview**, and **Incidents**, which shows open incidents, the mean time to recover, and what the engine repaired.

## Break something

```powershell
python scripts/lab.py break web-server --fault link
```

Watch Grafana. After about 30 seconds, see the incident:

```powershell
python scripts/lab.py show
```

You get the probable cause, the evidence for it, a suggested next step, what the packets on the network showed, and a timeline that includes the device's own log messages.

To look at the packets yourself, save the incident's capture and open it in Wireshark:

```powershell
python scripts/lab.py capture
```

It covers the minute before the alert, so it includes the start of the failure. These display filters help:

| Filter | Shows |
|---|---|
| `icmp.resp_not_found` | Pings that got no reply |
| `icmp.resptime > 100` | Replies that took longer than 100 ms |
| `arp.opcode == 1` | Requests for an address, which can repeat without an answer when a link is cut |
| `tcp.analysis.retransmission` | TCP data that had to be sent again |

Then repair it:

```powershell
python scripts/lab.py restore web-server
```

The incident does not close when the alert clears. It closes when the engine has checked the device again and found it healthy, usually within 30 seconds of the repair.

| Fault | What it does | Alert | Diagnosed cause |
|---|---|---|---|
| `device` (default) | Stops the device | `DeviceDown` | The device is off, has crashed, or has lost both networks |
| `link` | Switches off its data interface | `DataLinkDown` | The interface has been switched off |
| `latency` | Delays every reply by 200 ms | `HighLatency` | Something on the path delays packets |
| `loss` | Drops 30% of its packets | `PacketLoss` | Packets are dropped on the path |
| `congestion` | Fills its 10 Mbit/s link with traffic | `LinkSaturated` | The link is full of outbound traffic |
| `snmp` | Freezes its SNMP agent | `SnmpUnavailable` | The SNMP agent is stopped or hung |

A device has one fault at a time. A new fault replaces the old one, except that a stopped device must be restored first.

## Automated repairs

The engine can repair one cause by itself: a stopped or frozen SNMP agent. By default it runs in **dry-run** mode, and only records what it would have done. To let it act, set this in `.env` (add the line if it is missing), then run `up`:

```
RESPONSE_MODE=active
```

Then freeze an agent, and watch the engine restart it:

```powershell
python scripts/lab.py break web-server --fault snmp
```

Every action is listed in the incident. [Architecture](docs/ARCHITECTURE.md#automated-responses) explains what keeps this safe.

## Notifications

The engine can post to a Slack or Discord channel when an incident opens, when an automated repair fails, and when a recovery is confirmed. Create an incoming webhook in [Slack](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) or [Discord](https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks), put its address in `.env`, then run `up`:

```
NOTIFY_WEBHOOK_URL=https://...
```

Treat the address like a password: anyone who has it can post to your channel. `lab.py status` shows whether notifications are on.

## Commands

| Command | What it does |
|---|---|
| `up` | Build and start the lab, undo any fault, then wait until it is healthy |
| `status` | Show each device's health, round trip, loss and link load, plus the response mode, notifications and open incidents |
| `show [id]` | Show an incident's cause, evidence, packet findings, automated response, recovery and timeline. The default is the latest incident |
| `capture [id]` | Save an incident's packets to `captures/` for Wireshark. The default is the latest incident |
| `break <device> --fault <fault>` | Inject one of the faults above |
| `restore <device>` | Undo any fault |
| `smoke` | Run every failure scenario and print the results: time to detect, time to recover, and who repaired it. Checks the alert, cause, packets and recovery of each |
| `check` | Validate all config, test the alert rules, run the engine tests, and lint the Python code |
| `scan` | Look for known vulnerabilities in the images that this project builds. Fails if a serious one has a fix |
| `down` | Stop the lab. Add `--wipe` to delete stored data too |

Edited alert rules and dashboards are picked up within 30 seconds. For any other config change, run `docker compose restart <service>`. The device inventory is `monitoring/prometheus/targets/devices.json`; after editing it, restart `engine`.

Run `down` when you finish. After a Docker restart the monitoring services come back on their own but the devices do not, so they show as down until you run `up`.

GitHub runs `check` and `scan` on every push to `main`, on pull requests, and once a week.

In VS Code, the same commands are under **Terminal > Run Task**.

## Layout

```
compose.yaml          every service, and the three networks
lab/device/           the simulated network device
capture/              the packet tap and its tshark analyzer
monitoring/           Prometheus, Alertmanager, Grafana and exporter config
engine/               the Python incident engine and its tests
scripts/lab.py        controls the lab
.github/workflows/    the checks that run on GitHub
docs/                 architecture and roadmap
```

## License

[MIT](LICENSE)
