# Network Monitoring & Automated Incident Response

A network monitoring lab that detects failures, works out what kind of failure it is, and tracks each one as an incident until the network recovers.

It runs entirely in Docker: three simulated devices, Prometheus, Alertmanager, Grafana, and a Python incident engine.

**Status:** phases 1 to 5 of 7 are done. See the [roadmap](docs/ROADMAP.md) for what is built and what is not.

## Requirements

- Docker Desktop, running (tested with Docker 29.8 and Compose 5.5)
- Python 3.13 or newer
- [uv](https://docs.astral.sh/uv/), for the engine's tests
- Optional: [Wireshark](https://www.wireshark.org/), to open the packet captures

## Quick start

```powershell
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

| Fault | What it does | Alert | Diagnosed cause |
|---|---|---|---|
| `device` (default) | Stops the device | `DeviceDown` | The device is off, has crashed, or has lost both networks |
| `link` | Switches off its data interface | `DataLinkDown` | The interface has been switched off |
| `latency` | Delays every reply by 200 ms | `HighLatency` | Something on the path delays packets |
| `loss` | Drops 30% of its packets | `PacketLoss` | Packets are dropped on the path |
| `congestion` | Fills its 10 Mbit/s link with traffic | `LinkSaturated` | The link is full of outbound traffic |
| `snmp` | Freezes its SNMP agent | `SnmpUnavailable` | The SNMP agent is stopped or hung |

A device has one fault at a time. A new fault replaces the old one, except that a stopped device must be restored first.

## Commands

| Command | What it does |
|---|---|
| `up` | Build and start the lab, then wait until it is healthy |
| `status` | Show each device's health, round trip, loss and link load, plus open incidents |
| `show [id]` | Show an incident's cause, evidence, packet findings and timeline. The default is the latest incident |
| `capture [id]` | Save an incident's packets to `captures/` for Wireshark. The default is the latest incident |
| `break <device> --fault <fault>` | Inject one of the faults above |
| `restore <device>` | Undo any fault |
| `smoke` | Inject every fault, and check the alert, the diagnosed cause, the captured packets and the recovery |
| `check` | Validate all config, test the alert rules, run the engine tests, and lint the Python code |
| `down` | Stop the lab. Add `--wipe` to delete stored data too |

Edited alert rules and dashboards are picked up within 30 seconds. For any other config change, run `docker compose restart <service>`. The device inventory is `monitoring/prometheus/targets/devices.json`; after editing it, restart `engine`.

Run `down` when you finish. After a Docker restart the monitoring services come back on their own but the devices do not, so they show as down until you run `up`.

In VS Code, the same commands are under **Terminal > Run Task**.

## Layout

```
compose.yaml          every service, and the three networks
lab/device/           the simulated network device
capture/              the packet tap and its tshark analyzer
monitoring/           Prometheus, Alertmanager, Grafana and exporter config
engine/               the Python incident engine and its tests
scripts/lab.py        controls the lab
docs/                 architecture and roadmap
```
