#!/bin/sh
# Breaks or repairs this device: fault clear|link|latency|loss|congestion|snmp
# Every call first repairs everything, so a device has at most one fault at a time.
set -eu

pkill -x iperf || true
pkill -CONT -x snmpd || true
ip link set data0 up

# Cap the link at its nominal capacity. Always rebuild the cap from the root: deleting
# only the netem child leaves a queue that silently drops every packet.
tc qdisc del dev data0 root 2>/dev/null || true
tc qdisc add dev data0 root handle 1: tbf rate "${LINK_CAPACITY_MBIT}mbit" burst 32kbit latency 50ms

case "${1:-}" in
  clear) ;;
  link) ip link set data0 down ;;
  # Must stay well under the 500 ms after which a ping counts as lost.
  latency) tc qdisc add dev data0 parent 1:1 handle 10: netem delay 200ms ;;
  loss) tc qdisc add dev data0 parent 1:1 handle 10: netem loss 30% ;;
  congestion) iperf -c traffic-sink -t 86400 >/dev/null 2>&1 & ;;
  snmp) pkill -STOP -x snmpd ;; # freeze the agent, so that it accepts requests but never answers
  *) echo "usage: fault clear|link|latency|loss|congestion|snmp" >&2; exit 2 ;;
esac
