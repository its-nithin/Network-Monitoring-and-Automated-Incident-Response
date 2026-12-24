#!/bin/sh
# Records the data network into a ring of small files that covers about two minutes.
# When an alert fires, the start of the failure is therefore already on disk.
set -eu

# dumpcap only rotates files of its own run, so the previous run's have to go first.
rm -f /ring/tap_*.pcapng

# -s 128: keep the headers and drop most of the content, for privacy and size.
# -g: let the analyzer's group read the files.
exec /usr/local/bin/dumpcap -q -g -i "$TAP_INTERFACE" -s 128 \
  -b duration:5 -b filesize:5000 -b files:24 -w /ring/tap.pcapng
