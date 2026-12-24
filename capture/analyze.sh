#!/bin/sh
# Cuts captures out of the ring on request, and dissects them with tshark.
#
# The engine writes requests/<incident id> with "<address> <start> <end>", the times in
# epoch seconds. The answer is files/<id>.pcapng for Wireshark and results/<id>.tsv for
# the engine, whose first line is the time when the recording begins, or results/<id>.failed with the part that failed.
set -u
umask 077
cd /captures

# Dissect only what the engine needs. Every other protocol would be extra attack surface.
dissect() {
  timeout 30 tshark -n --disable-all-protocols --enable-protocol frame \
    --enable-protocol eth --enable-protocol ethertype --enable-protocol arp \
    --enable-protocol ip --enable-protocol icmp --enable-protocol tcp "$@"
}

recorded() { # wait until the tap has finished the file that contains the end
  for _ in $(seq 20); do
    newest=$(ls /ring | sed -n 's/^tap_[0-9]*_\([0-9]\{14\}\)\.pcapng$/\1/p' | sort | tail -n 1)
    [ "${newest:-0}" -gt "$last" ] && return 0
    sleep 1
  done
  return 1
}

cut_out() { # into $work/cut.pcapng and $work/result.tsv
  set --
  for file in /ring/tap_*.pcapng; do
    began=${file##*_}
    began=${began%.pcapng}
    [ "$began" -ge "$first" ] && [ "$began" -le "$last" ] && set -- "$@" "$file"
  done
  [ $# -gt 0 ] || { reason=expired && return 1; }
  only="frame.time_epoch >= $start && frame.time_epoch <= $end && (ip.addr == $address"
  only="$only || arp.src.proto_ipv4 == $address || arp.dst.proto_ipv4 == $address)"
  mergecap -w "$work/all.pcapng" "$@" &&
    dissect -r "$work/all.pcapng" -c 1 -T fields -e frame.time_epoch >"$work/result.tsv" &&
    dissect -r "$work/all.pcapng" -Y "$only" -w "$work/cut.pcapng" &&
    dissect -r "$work/cut.pcapng" -c 200000 -T fields -E occurrence=f \
      -e frame.time_epoch -e frame.len -e ip.src -e ip.dst \
      -e icmp.type -e icmp.ident -e icmp.seq -e tcp.dstport -e tcp.analysis.retransmission \
      -e arp.opcode -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 >>"$work/result.tsv"
}

handle() { # incident id; runs in its own subshell
  id=$1
  read -r address start end <"claimed/$id"
  rm -f "claimed/$id"
  printf '%s' "$id $address $start $end" |
    grep -qxE '[0-9]+ [0-9]{1,3}(\.[0-9]{1,3}){3} [0-9]{10} [0-9]{10}' || return
  first=$(date -u -d "@$((start - 6))" +%Y%m%d%H%M%S) # a file begins up to 5 s before its packets
  last=$(date -u -d "@$end" +%Y%m%d%H%M%S)
  work=$(mktemp -d) || return

  reason=analysis
  if ! recorded; then
    echo tap >"results/$id.failed"
  elif ! { cut_out && cp "$work/cut.pcapng" "files/$id.pcapng" &&
    cp "$work/result.tsv" "results/$id.part" && mv "results/$id.part" "results/$id.tsv"; }; then
    echo "$reason" >"results/$id.failed"
  fi
  rm -rf "$work"
}

mkdir -p requests claimed files results
while :; do
  for request in requests/*; do
    id=${request##*/}
    if [ -f "$request" ] && mv "$request" "claimed/$id"; then handle "$id" & fi
  done
  sleep 1
done
