#!/bin/sh
# Creates the SSH keys for automated repairs, once. Every private key stays in the volume
# of its owner: /keys/engine for the engine, and /keys/<device> for each device.
set -eu
generate() { # file, owner
  [ -f "$1" ] || ssh-keygen -q -t ed25519 -N '' -C '' -f "$1"
  chown "$2" "$1"
}

generate /keys/engine/id 10001
: >/keys/engine/known_hosts.new
for device in "$@"; do
  generate "/keys/$device/host_key" repair
  cp /keys/engine/id.pub "/keys/$device/engine.pub"
  echo "$device $(cat "/keys/$device/host_key.pub")" >>/keys/engine/known_hosts.new
done
mv /keys/engine/known_hosts.new /keys/engine/known_hosts
