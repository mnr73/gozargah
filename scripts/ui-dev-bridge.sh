#!/bin/sh
# Host side of scripts/ui-dev-lab.sh: 127.0.0.1:7878 on the host -> the lab's API. Runs until stopped.
T=${GZG_LOG_DIR:-${TMPDIR:-/tmp}/gzg-ui-lab}
[ -S "$T/bridge.sock" ] || { echo "no $T/bridge.sock: start scripts/netns-lab.sh scripts/ui-dev-lab.sh first"; exit 1; }
exec socat TCP-LISTEN:7878,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:"$T/bridge.sock"
