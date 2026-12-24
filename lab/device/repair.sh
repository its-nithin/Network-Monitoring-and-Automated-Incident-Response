#!/bin/sh
# The only thing that the incident engine can run on this device. sshd starts it for every
# login, whatever the client asked for. It runs as an unprivileged user, so it cannot
# restart anything itself: it leaves a request that entrypoint.sh acts on.
if [ "${SSH_ORIGINAL_COMMAND:-}" != restart-snmp ]; then
  echo "not allowed" >&2
  exit 2
fi
: >/run/repair/restart-snmp
logger --server engine --port 5514 --udp --priority daemon.notice --tag repair \
  "SNMP agent restart requested over SSH" || true
echo "restart requested"
