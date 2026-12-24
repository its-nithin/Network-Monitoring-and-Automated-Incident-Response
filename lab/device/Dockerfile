FROM alpine:3.25.1
# net-snmp: the SNMP agent. iproute2: ip and tc, used to cap and break the link.
# iperf: generates traffic for the congestion fault. logger: sends syslog messages.
RUN apk add --no-cache net-snmp iproute2 iperf logger
COPY entrypoint.sh /entrypoint.sh
COPY fault.sh /usr/local/bin/fault
COPY link-monitor.sh /usr/local/bin/link-monitor
RUN chmod 0755 /entrypoint.sh /usr/local/bin/fault /usr/local/bin/link-monitor
ENTRYPOINT ["/entrypoint.sh"]
