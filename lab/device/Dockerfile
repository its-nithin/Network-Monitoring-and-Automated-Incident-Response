FROM alpine:3.25.1
# net-snmp: the SNMP agent. iproute2: ip and tc, used to cap and break the link.
# iperf: generates traffic for the congestion fault. logger: sends syslog messages.
# openssh and setpriv: accept automated repairs, without root rights.
# upgrade: security fixes that are newer than the base image.
RUN apk upgrade --no-cache && apk add --no-cache net-snmp iproute2 iperf logger openssh-server openssh-keygen setpriv
# "*" means that no password works. The default "!" would lock the account for keys too.
RUN adduser -D -H -h / -s /bin/sh -u 10002 repair && sed -i 's/^repair:!/repair:*/' /etc/shadow \
    && install -d -m 0770 -o root -g repair /run/repair
COPY entrypoint.sh /entrypoint.sh
COPY fault.sh /usr/local/bin/fault
COPY link-monitor.sh /usr/local/bin/link-monitor
COPY repair.sh /usr/local/bin/repair
COPY keygen.sh /usr/local/bin/keygen
COPY sshd_config /etc/netmon-sshd_config
RUN chmod 0755 /entrypoint.sh /usr/local/bin/* && chmod 0644 /etc/netmon-sshd_config
ENTRYPOINT ["/entrypoint.sh"]
