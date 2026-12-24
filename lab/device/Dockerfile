FROM alpine:3.25.1
# net-snmp: the SNMP agent. iproute2: ip and tc, used to cap and break the link.
# iperf: generates traffic for the congestion fault.
RUN apk add --no-cache net-snmp iproute2 iperf
COPY entrypoint.sh /entrypoint.sh
COPY fault.sh /usr/local/bin/fault
RUN chmod 0755 /entrypoint.sh /usr/local/bin/fault
ENTRYPOINT ["/entrypoint.sh"]
