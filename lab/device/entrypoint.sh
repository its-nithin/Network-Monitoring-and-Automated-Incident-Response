#!/bin/sh
# Starts a simulated network device: an SNMPv3 agent and a restricted SSH server on the
# management interface, and a link monitor that reports over syslog.
set -eu
: "${DEVICE_ROLE:?}" "${LINK_CAPACITY_MBIT:?}" "${SNMP_AUTH_PASSWORD:?}" "${SNMP_PRIV_PASSWORD:?}"

# Bind SNMP to the management address only, so it is not reachable on the data network.
mgmt_ip=$(ip -4 -o addr show dev mgmt0 | awk '{split($4, a, "/"); print a[1]; exit}')
[ -n "$mgmt_ip" ] || { echo "mgmt0 has no IPv4 address" >&2; exit 1; }

# Cap the data link, then report that capacity over SNMP. Virtual links always claim
# 10 Gbit/s, which would make utilization read as zero.
fault clear
data_index=$(cat /sys/class/net/data0/ifindex)

umask 077
cat > /run/snmpd.conf <<CONF
agentaddress udp:${mgmt_ip}:161
sysName $(hostname)
sysDescr netmon lab ${DEVICE_ROLE}
sysLocation netmon-lab
createUser netmon SHA-256 "${SNMP_AUTH_PASSWORD}" AES "${SNMP_PRIV_PASSWORD}"
# Read-only access to the system and interface tables, nothing else.
view netmon_ro included .1.3.6.1.2.1.1
view netmon_ro included .1.3.6.1.2.1.2
view netmon_ro included .1.3.6.1.2.1.31
rouser netmon priv -V netmon_ro
# ifHighSpeed of data0, in Mbit/s
override .1.3.6.1.2.1.31.1.1.1.15.${data_index} uinteger ${LINK_CAPACITY_MBIT}
CONF

link-monitor &

# The SSH server needs no root rights, because it only ever runs /usr/local/bin/repair.
setpriv --reuid repair --regid repair --clear-groups \
  /usr/sbin/sshd -D -e -f /etc/netmon-sshd_config -o "ListenAddress=${mgmt_ip}" &

# Act on repair requests. Only the file's existence counts, never its content. A frozen
# agent ignores every signal except KILL.
while sleep 1; do
  if [ -e /run/repair/restart-snmp ]; then
    rm -f /run/repair/restart-snmp
    pkill -KILL -x snmpd || true
  fi
done &

while :; do
  snmpd -f -Lo -C -c /run/snmpd.conf || true
  echo "The SNMP agent stopped. Starting it again." >&2
  sleep 1
done
