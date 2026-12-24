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
5. The engine opens one incident per failure.
6. The engine then checks the device again itself, and works out the probable cause.
7. It also saves the packets from around the failure, and says what they show.
8. If the cause is one that is safe to repair, it repairs it, or records what it would have done.
9. When the alert clears, the engine checks the device again, and closes the incident only if it is healthy.
10. Devices also send their own logs to the engine, which shows them in the incident's timeline.
11. If notifications are on, the engine posts the start, the end, and any failed repair to Slack or Discord.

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

## Diagnosis

An alert says what is wrong. The diagnosis says why, and what to do next.

When an incident opens, a background worker runs fresh checks, which take a few seconds:

| Check | Through | Tells |
|---|---|---|
| 30 pings | `blackbox-exporter` | loss and round trip right now |
| Interface state | `snmp-exporter` | whether the data interface is switched on, and has a link |
| Link load, interface errors, usual round trip | Prometheus | whether the link is full or faulty, and what is normal |

Rules then turn the results into a cause. The first match wins:

| Evidence | Cause |
|---|---|
| Ping could not be checked | Inconclusive: repair the monitoring first |
| No ping, no SNMP | The device is off, has crashed, or has lost both networks |
| No ping, interface switched off | Someone disabled the interface |
| No ping, interface on, no link | Cable, transceiver or far end |
| No ping, interface and link fine | Routing or filtering on the way to the device |
| Ping works, no SNMP | SNMP agent or management link |
| Link load above 80% | The link is full, with the direction |
| Loss, with interface errors | Faulty cable, transceiver or port |
| Loss, delay, or both | A problem on the path |
| Nothing wrong, but a check could not run | Inconclusive: repair the monitoring first |
| Nothing wrong, but no link load reading yet | Inconclusive: wait for a reading |
| Nothing wrong | Inconclusive: it cleared before the checks |

Design rules:

- **Evidence only.** The rules never see the alert's name, so a misleading alert cannot bias them.
- **"Failed" is not "unknown".** If an exporter is down, the diagnosis blames the monitoring, not the device.
- **Logs are quoted, not trusted.** Syslog can be forged, so device messages appear as evidence but never decide the cause.
- **No shell and no SNMP passwords.** The checks are HTTP requests to the exporters. The only command that the engine ever runs is the restricted SSH call described under [Automated responses](#automated-responses).
- **Inventory devices only.** The name in an alert is never probed unless it is in the inventory.

## Recovery check

A cleared alert does not prove a repair. Cut a device's link and then switch the device off: `DataLinkDown` clears, because the failure has changed into `DeviceDown`, but nothing has been fixed.

So the engine keeps an incident open until two things are true:

1. Prometheus is no longer firing its alert.
2. A fresh round of the diagnosis checks finds nothing wrong with the device. A check that could not run counts as not healthy.

While an incident is open, the engine repeats this every 10 seconds.

- **Lost messages do no harm.** The engine asks Prometheus which alerts are firing, so an incident also closes if Alertmanager's "resolved" message never arrives, for example because the lab was stopped.
- **An alert that fires again during the check** keeps the incident open.
- **The recorded end** is when the alert cleared, and the time of the confirmation is stored next to it. A new failure in between opens its own incident.
- **Alerts about the monitoring itself** close when Prometheus reaches the component again.

## Automated responses

The engine repairs only what is on a fixed list. Today that is one entry:

| Diagnosed cause | Action |
|---|---|
| SNMP agent stopped or hung | `restart-snmp` |

Restarting an agent interrupts monitoring for a second and does not touch traffic. Other causes need a person: the engine cannot know, for example, whether an interface was switched off on purpose.

What keeps it safe:

- **Dry-run by default.** `RESPONSE_MODE=active` turns it on. Any other unknown value stops the engine from starting.
- **The device decides what may run.** The engine connects over SSH on the management network, and the device's server runs the same script for every login. It accepts the word `restart-snmp` and nothing else: no shell, no file transfer, no port forwarding, no password.
- **No root over SSH.** The SSH server runs as an unprivileged user. Its script only leaves a request, and a separate loop on the device restarts the agent.
- **Both sides are verified.** The device accepts only the engine's key, and the engine accepts only the device's known host key. The keys are created on the first start, and each private key stays in a Docker volume that only its owner can read.
- **Checked before and after.** The engine first confirms that the agent still does not answer. Afterwards, only an SNMP answer counts as success.
- **Never in a loop.** Each incident gets one attempt. It is recorded before it runs, so a crash cannot repeat it. After 3 repairs of a device in 10 minutes the engine refuses, and says that a person has to look.
- **Everything is logged.** The incident shows each step, and the device reports the request in its own log.

## Notifications

The engine sends these messages itself, not Alertmanager, because only the engine knows the probable cause and whether a recovery was verified.

- **Three kinds of message.** An incident opened, an automated repair failed or was refused, and a recovery was confirmed. Each is sent once per incident.
- **Waits for the cause.** The first message waits up to 20 seconds for the diagnosis.
- **No old news.** Turning notifications on announces only incidents that are still open. A recovery is sent only if its start was announced.
- **Failures do no harm.** If the channel cannot be reached, the engine tries again later, at most 5 minutes apart. Incidents are not affected.
- **The address is a secret.** It must use HTTPS, and the engine never writes it to its log.
- **Device logs are left out,** because anyone who controls a device can write them. Other text is escaped, so it cannot mention people or format itself.

## Incident metrics

Prometheus reads the engine's `/metrics`, and the Incidents dashboard shows them. The engine calculates them from its database each time, so a restart loses nothing.

- **Mean time to recover** runs from the alert to the verified recovery, so it includes the time until somebody repairs the fault. `lab.py smoke` measures from the repair instead.
- **The token goes only to the engine.** It has its own scrape job, so the exporters never see it.
- **Few time series.** Only the open and the latest incidents are listed one by one, 20 at most.
- **A dead engine shows as "NO DATA",** never as "no incidents", and raises `MonitoringComponentDown` in Prometheus.

## Packet capture

The diagnosis says what the checks measured. The packets show what happened on the network, including the start of the failure.

```
 data network ──> tap ──> ring (last 2 minutes) ──> capture-analyzer ──> engine
                                                     tshark, no network   findings + .pcapng
```

- **Always recording.** An alert fires 20 to 60 seconds after the failure, so a capture that starts with the alert would miss the beginning. The tap records all the time into a ring of small files and overwrites the oldest.
- **What an incident gets.** The affected device's packets, from one minute before the alert until the diagnosis is done. If the device's previous incident ended within that minute, the capture starts there, so one failure is never mistaken for another.
- **What the engine reports.** Unanswered pings and when they started, reply times, when the device was last heard, unanswered ARP requests, the busiest TCP flow and its retransmissions.
- **What it can locate.** The tap sits on the virtual switch, between the monitoring and the device. If a ping passes the tap and no reply comes back, it was lost at the device or on its link.
- **No false silence.** If the tap is not recording, the incident says so. If the recording began late, for example after a restart, it says that too.
- **Separate from the diagnosis.** The packets do not decide the cause, and a failed capture does not affect the incident.

Packets are untrusted input, and programs that parse them have had many security bugs. The work is therefore split:

| Part | Can | Cannot |
|---|---|---|
| `tap` | capture packets | listen on a port, take input, or write anywhere except the ring |
| `capture-analyzer` | read the ring, run `tshark` with only the protocols it needs | reach any network, use any privilege, or see the engine's token and database |
| `engine` | read `tshark`'s text output, serve the file to holders of the token | parse packets or capture them |

Captures can hold sensitive data. They keep only the first 128 bytes of each packet, the API needs the token to download them, and the engine deletes the oldest when there are more than 50 or they exceed 200 MB.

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
- **The engine cannot control Docker.** Access to the Docker socket amounts to root on the host. Faults are injected from the host by `lab.py`, and repairs go through SSH, as they would on real devices.
- **Containers drop all Linux capabilities.** Devices get back four: one to bind port 161, one to change their own links, and two that let the SSH server give up root. The packet tap gets back one, to capture.
- **The packet tap runs in Docker's host network.** It has to, to see the virtual switch. An attacker who took it over could also capture the traffic of other containers on the machine, which is why it takes no input. Do not run the lab next to containers with sensitive traffic.

## Supply chain

- **`lab.py scan` checks the three images that this project builds** with Grype. It fails if a vulnerability of high or critical severity has a fix. Findings without a fix are not listed, because nothing can be done about them yet.
- **The scanner gets little access.** It is pinned to its content, reads a copy of each image, and scans without a network. It never gets the Docker socket.
- **Images install security updates when they are built,** on top of a pinned base image.
- **On GitHub,** actions are pinned to commits and the job can only read the repository. The scan also runs weekly, because new vulnerabilities appear without a commit.

## Design choices

| Choice | Instead of | Why |
|---|---|---|
| Docker devices | GNS3 or real hardware | Starts in seconds, and failures can be scripted. The SNMP side works the same against real equipment. |
| Prometheus polling exporters | A custom Python poller | Storage, alerting and graphs come for free. Python is kept for incident logic. |
| SQLite | PostgreSQL | One engine writes, at a limited rate, and storage is capped. |

## Known limits

- The images from other projects (Prometheus, Alertmanager, Grafana and the exporters) are pinned to a version but not scanned. Update them by hand.
- If the engine is down, nobody is notified. A real setup needs a second system that watches this one.
- If the engine stops right after sending a message, it can send that message again after the restart.
- If `snmp-exporter` dies, every device raises `SnmpUnavailable` as well as `MonitoringComponentDown`. The diagnosis of each says that the monitoring is at fault, not the device.
- If `blackbox-exporter` dies, dead devices are not detected. `MonitoringComponentDown` is the warning sign.
- An incident cannot close while Prometheus or an exporter is down, because recovery cannot be confirmed.
- The recovery check judges the whole device. If a second problem starts, the first incident stays open until both are fixed.
- The recovery check is a snapshot of a few seconds. A fault that comes and goes can pass it, and then opens a new incident.
- A diagnosis is made once, when the incident opens. It is not updated if the situation changes.
- The rules name one cause. If a device has two problems at once, the evidence shows both, but the first matching rule wins.
- With 30 pings, loss close to the 5% alert level can look healthy, and the diagnosis then says "inconclusive".
- Only the data network is captured. For an SNMP problem the packets show a healthy device, because SNMP uses the management network.
- The ring holds two minutes, or less if traffic is heavy. A capture says which period it covers.
- `lab.py down --wipe` also deletes the SSH keys. The next `up` creates new ones.
- After an engine restart, the address of a device that is stopped at that moment is not known, so its incident gets no capture.
- Docker Desktop's virtual machine can have a slow clock that is corrected in jumps. On the test machine it jumped about 2 seconds every half minute, so times in timelines and captures can be off by that much.
- The checks measure from one place, so they can blame the path but not name the faulty hop.
- Syslog over UDP is not encrypted, and messages can be lost, for example while the engine restarts. The sender's address can be forged by anything that controls the management network. Real networks that need more use syslog over TLS.
- A heavy flood can overflow the system's network buffer before the engine reads it. Those losses are not counted, and can include other devices' messages. In tests, another device's 20 messages all arrived during floods of about 2,000 and 10,000 messages a second, and 15 of 20 during about 170,000 a second.
- The hostname that a device puts in its messages must match its name in the inventory.
- A ping that takes longer than 500 ms counts as lost, because devices are probed every second.
- Pinging every second suits a small lab. For many devices, use a slower interval with longer windows, or a dedicated tool such as `smokeping_prober`.
- Alert timings are tuned for demos. Use longer ones on a real network.
