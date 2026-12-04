#!/bin/sh
# Many simultaneous captured connections must not kill the daemon. The SOFT file limit is forced to 1024, like a systemd
# service has by default. Before the fix: "tcp accept: Too many open files" in a loop and nothing is accepted any more.
# Run: scripts/netns-lab.sh crates/gozargahd/tests/e2e-fdlimit.sh        (env FD_N = number of flows, default 1500)
BIN="$LAB_DIR/target/debug"
T=${GZG_LOG_DIR:-/tmp}; N=${FD_N:-1500}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock" GOZARGAH_API_SOCKET="$T/api.sock"
GZG="$BIN/gzg"; fails=0
ok()   { echo "PASS  $1"; }
bad()  { echo "FAIL  $1"; fails=$((fails+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1  (got [$2] want [$3])"; fi; }
rm -f "$GOZARGAH_CONFIG" "$GOZARGAH_SOCKET" "$GOZARGAH_API_SOCKET" "$T/held"

# soft limit 1024, hard limit high (as under systemd with LimitNOFILE=65536)
( ulimit -S -n ${FD_SOFT:-1024}; ulimit -H -n 65536; exec "$BIN/gozargahd" 2>"$T/daemon.log" ) & DP=$!
sleep 0.8
"$GZG" proxy add lab socks5 10.0.0.2:10808 --id lab >/dev/null
"$GZG" rule add proxy:lab name=python3 >/dev/null
"$GZG" enable >/dev/null
line=$(grep -o 'open-file limit [0-9]* -> [0-9]*' "$T/daemon.log")
[ -n "$line" ] && ok "the daemon logged its limit: $line" || bad "no open-file line in the log"

# a server on the OTHER side of the lab (10.0.0.2 side) that accepts and never answers. $B runs a command in that namespace.
$B python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.5", 8081)); s.listen(4096)
keep = []
while True:
    keep.append(s.accept()[0])
' >/dev/null 2>&1 & HOLD=$!
sleep 0.6

# the clients: N connections, all kept open at once, then held for a few seconds
python3 - "$N" "$T/held" <<'PY' &
import socket, sys, time
n, out = int(sys.argv[1]), sys.argv[2]
socks, ok = [], 0
for _ in range(n):
    s = socket.socket(); s.settimeout(5)
    try:
        s.connect(("198.51.100.5", 8081)); s.send(b"x"); socks.append(s); ok += 1
    except OSError:
        pass
open(out, "w").write(str(ok))
time.sleep(5)
PY
CL=$!
for i in $(seq 1 40); do [ -s "$T/held" ] && break; sleep 0.5; done
held=$(cat "$T/held" 2>/dev/null); held=${held:-0}
echo "      flows held open at the same time: $held of $N"
want=$((N * 93 / 100))
check "at least 93% of the $N simultaneous flows were accepted" "$([ "$held" -ge "$want" ] && echo yes || echo no)" "yes"
check "no 'Too many open files' in the daemon log" "$(grep -c 'Too many open files' "$T/daemon.log")" "0"
st=$("$GZG" status 2>&1)
case "$st" in *"capture: enabled"*) ok "the daemon still answers and capture is enabled";; *) bad "status: $st";; esac
wait $CL 2>/dev/null
sleep 1
r=$(curl -s -m 6 http://198.51.100.5/ 2>/dev/null)
case "$r" in *dst=198.51.100.5*) ok "a new connection works after the burst";; *) bad "new connection after the burst: [$r]";; esac
# the shutdown WITH the burst's flows still open (they are open now: the clients hold them): how long does SIGTERM take?
python3 - "$N" <<'PY' &
import socket, sys, time
socks = []
for _ in range(int(sys.argv[1])):
    s = socket.socket(); s.settimeout(5)
    try: s.connect(("198.51.100.5", 8081)); s.send(b"x"); socks.append(s)
    except OSError: pass
time.sleep(12)
PY
CL2=$!
sleep 4
t0=$(date +%s.%N)
kill $HOLD 2>/dev/null
kill -TERM $DP
for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 $DP 2>/dev/null || break; sleep 0.5; done
if kill -0 $DP 2>/dev/null; then bad "SIGTERM did not end the daemon in 5 s (with $N flows open)"; kill -9 $DP
else
  took=$(python3 -c "import time;print(round(time.time()-$t0,1))"); ok "SIGTERM ended the daemon in ${took}s with $N flows still open"
fi
case "$(nft list tables 2>/dev/null)" in *"inet gozargah"*) bad "the rules are still there after SIGTERM";; *) ok "SIGTERM removed the firewall rules";; esac
kill $CL2 2>/dev/null
echo "== result: $fails failure(s)"
exit $fails
