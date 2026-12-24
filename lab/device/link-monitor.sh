#!/bin/sh
# Sends a syslog message whenever the data link changes state, as a real router does.
# It watches the kernel and knows nothing about the faults that lab.py injects.
report() { # severity, app, text
  # UDP: if the engine is not running, the message is lost.
  logger --server engine --port 5514 --udp --priority "daemon.$1" --tag "$2" "$3" || true
}

report notice system "System started"

state=up
ip -o monitor link dev data0 | while read -r _ _ flags _; do
  case "$flags" in
    *LOWER_UP*) new=up level=notice ;;
    *) new=down level=err ;;
  esac
  [ "$new" = "$state" ] && continue
  state=$new
  report "$level" link-monitor "Interface data0, changed state to $state"
done
