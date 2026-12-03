#!/bin/sh
# A live, REAL daemon for UI work: runs in the rootless lab (real nftables in a private namespace, nothing on the host
# changes), enables capture through the lab SOCKS proxy and keeps generating traffic from differently named programs.
#
#   scripts/netns-lab.sh scripts/ui-dev-lab.sh          # then, on the host:  scripts/ui-dev-bridge.sh
#   UI:  cd ui && node node_modules/vite/bin/vite.js    # proxies /api to 127.0.0.1:7878, password: demo-password-1
#
# The API listens on 127.0.0.1:7878 INSIDE the lab (login required, like on a real machine). A unix socket on the
# shared filesystem carries it out to the host.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp/gzg-ui-lab}; mkdir -p "$T"
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock" GOZARGAH_API_SOCKET="$T/api.sock"
export GOZARGAH_AUTH="$T/auth.json" GOZARGAH_API_LISTEN="127.0.0.1:7878"
[ -n "$GZG_UI_DIR" ] && export GOZARGAH_UI_DIR="$GZG_UI_DIR"   # serve a production build instead of using the Vite dev server
GZG="$BIN/gzg"; # stale sockets from a previous run would end the wait below at once and every setup command would hit a dead socket
rm -f "$GOZARGAH_CONFIG" "$GOZARGAH_AUTH" "$T/bridge.sock" "$GOZARGAH_API_SOCKET" "$GOZARGAH_SOCKET"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!
for i in 1 2 3 4 5 6 7 8 9 10; do [ -S "$GOZARGAH_API_SOCKET" ] && break; sleep 0.3; done

echo "demo-password-1" | "$GZG" auth set-password >/dev/null || { echo "set-password failed: is the daemon up? see $T/daemon.log" >&2; exit 1; }
"$GZG" proxy add lab socks5 10.0.0.2:10808 --id lab >/dev/null
"$GZG" proxy add backup socks5 10.0.0.2:10809 --id backup >/dev/null      # nothing listens: shows a Down proxy
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null; "$GZG" dns route direct >/dev/null
"$GZG" rule add proxy:lab name=firefox >/dev/null
"$GZG" rule add direct name=code >/dev/null
"$GZG" rule add block domain=blocked.test >/dev/null
"$GZG" rule add proxy:lab suffix=example.com >/dev/null
"$GZG" profile add strict --default block >/dev/null 2>&1
"$GZG" profile add work --default direct >/dev/null 2>&1
"$GZG" bypass '*/fake-singbox' >/dev/null
"$GZG" enable >/dev/null

# programs with their own names: the daemon identifies them by executable
mkdir -p "$T/bin"; for n in firefox code python3 sync-agent; do cp "$(command -v curl)" "$T/bin/$n"; done
# a bridge from the host: unix socket (shared filesystem) -> the lab's loopback API port
socat UNIX-LISTEN:"$T/bridge.sock",fork,mode=666 TCP:127.0.0.1:7878 >/dev/null 2>&1 &
# a few connections that stay open: a server on :8081 that accepts and never answers, and programs (copies of bash
# with the right name, so the daemon identifies them) that connect to it. The lab target server on :80 replies and
# closes at once, so it cannot be used for this.
$B python3 -c '
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("198.51.100.5", 8081)); s.listen(32)
keep = []
while True:
    keep.append(s.accept()[0])
' >/dev/null 2>&1 &
sleep 0.5
hold() {
  d="$T/hold-$1"; mkdir -p "$d"; [ -x "$d/$1" ] || cp "$(command -v bash)" "$d/$1"   # once: a running copy cannot be overwritten
  "$d/$1" -c 'exec 3<>/dev/tcp/198.51.100.5/8081; read -t 3000 -u 3 _' >/dev/null 2>&1 &
}
hold firefox; hold firefox; hold code
echo "lab ready: bridge $T/bridge.sock, password demo-password-1, daemon $DP"
i=0
while kill -0 $DP 2>/dev/null; do
  i=$((i+1))
  "$T/bin/firefox"    -s -m 4 -o /dev/null -H 'Host: example.com'  http://198.51.100.5/ &
  "$T/bin/code"       -s -m 4 -o /dev/null -H 'Host: other.test'   http://198.51.100.5/ &
  [ $((i % 3)) = 0 ] && "$T/bin/python3"   -s -m 4 -o /dev/null -H 'Host: blocked.test' http://198.51.100.5/ &
  [ $((i % 4)) = 0 ] && "$T/bin/sync-agent" -s -m 4 -o /dev/null http://198.51.100.5:8080/ &
  [ $((i % 5)) = 0 ] && "$GZG" dns query app.test >/dev/null 2>&1 &
  [ $((i % 7)) = 0 ] && "$GZG" dns query other.test >/dev/null 2>&1 &
  sleep 2
done
