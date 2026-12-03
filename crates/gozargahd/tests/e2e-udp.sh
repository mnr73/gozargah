#!/bin/sh
# UDP through the REAL daemon: via proxy, no-UDP proxy => drop, direct, block. Run via scripts/netns-lab.sh
# (second run with GZG_SOCKS_OPTS=noudp). Exit code = failures.
BIN="$LAB_DIR/target/debug"
T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has() { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }
for n in proxy direct other; do cp "$(command -v socat)" "$T/socat-$n"; done
rm -f "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
"$GZG" proxy add lab socks5 10.0.0.2:10808 --id lab >/dev/null
"$GZG" rule add proxy:lab name=socat-proxy >/dev/null
"$GZG" rule add direct name=socat-direct >/dev/null
"$GZG" profile add Strict --default block >/dev/null
sid=$("$GZG" --json config | python3 -c "import sys,json;print([p['id'] for p in json.load(sys.stdin)['profiles'] if p['name']=='Strict'][0])")
"$GZG" rule add block name=socat-other --profile "$sid" >/dev/null
"$GZG" enable >/dev/null
tcpdump -Z root -ni veth0 -l -q udp 2>/dev/null >"$T/dump.txt" & TD=$!; sleep 0.5
q() { printf 'hi-%s' "$1" | timeout 4 "$T/$1" -T2 - UDP4:198.51.100.5:9999 2>&1; }
n() { grep -c '> 198.51.100.5.9999' "$T/dump.txt"; }
echo "== upstream UDP support: ${GZG_SOCKS_OPTS:-yes}"
c0=$(n); r=$(q socat-proxy); c1=$(n)
if [ -z "$GZG_SOCKS_OPTS" ]; then
  has "udp via proxy: reply comes from the proxy's exit IP" "$r" "src=192.0.2.1"
else
  check "udp to a proxy without UDP support: no reply (dropped)" "$r" ""
fi
check "udp via proxy: no datagram went directly to the target" "$((c1-c0))" "0"
r=$(q socat-direct); c2=$(n)
has "udp direct rule: reply source is us" "$r" "src=10.0.0.1"
check "udp direct: datagrams did go directly" "$([ $((c2-c1)) -gt 0 ] && echo yes)" "yes"
out=$("$GZG" status); "$GZG" profile use "$sid" >/dev/null
r=$(q socat-other); c3=$(n)
check "udp blocked by rule: no reply" "$r" ""
check "udp blocked: nothing reached the target" "$((c3-c2))" "0"
"$GZG" profile use direct >/dev/null
out=$("$GZG" conns --limit 6)
if [ -n "$GZG_SOCKS_OPTS" ]; then has "dropped connection is recorded with its reason" "$out" "dropped"; fi
kill $TD 2>/dev/null; "$GZG" disable >/dev/null; kill $DP 2>/dev/null
echo "== result: $fails failure(s)"; exit $fails
