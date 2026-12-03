#!/bin/sh
# End-to-end test of the REAL daemon + CLI inside the netns lab. Run: scripts/netns-lab.sh crates/gozargahd/tests/e2e.sh
# Prints PASS/FAIL per check; exit code = number of failures.
BIN="$LAB_DIR/target/debug"
T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"
fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has() { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }

cp "$(command -v curl)" "$T/othercurl"
rm -f "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!
sleep 0.7
tcpdump -Z root -ni veth0 -l -q tcp 2>/dev/null >"$T/dump.txt" & TD=$!

echo "== setup via CLI"
"$GZG" proxy add lab socks5 10.0.0.2:10808 --id lab >/dev/null
"$GZG" rule add proxy:lab name=curl >/dev/null
"$GZG" rule add direct name=othercurl >/dev/null
"$GZG" profile add Strict --default block --id strict >/dev/null 2>&1 || "$GZG" profile add Strict --default block >/dev/null
out=$("$GZG" status); has "status shows capture disabled before enable" "$out" "capture: disabled"
before=$(nft list ruleset | wc -l)
check "nothing installed before enable" "$(nft list tables | grep -c gozargah)" "0"

echo "== enable"
out=$("$GZG" enable); has "enable reports VERIFIED" "$out" "VERIFIED"
check "nft table exists" "$(nft list tables | grep -c 'inet gozargah')" "1"

echo "== per-app routing (proxy / direct)"
check "curl -> proxy (exit IP)" "$(curl -s -m 5 http://198.51.100.5/)" "src=192.0.2.1 dst=198.51.100.5:80"
check "othercurl -> direct" "$("$T/othercurl" -s -m 5 http://198.51.100.5/)" "src=10.0.0.1 dst=198.51.100.5:80"
out=$("$GZG" conns --limit 5); has "conns lists curl via proxy" "$out" "proxy:lab"
id=$("$GZG" --json conns --limit 5 | python3 -c "import sys,json;r=json.load(sys.stdin);print([c['id'] for c in r if c['exe'] and c['exe'].endswith('/curl')][0])")
out=$("$GZG" why "$id"); has "why names the matched rule" "$out" "matched"

echo "== Strict profile (default block)"
sid=$("$GZG" --json config | python3 -c "import sys,json;print([p['id'] for p in json.load(sys.stdin)['profiles'] if p['name']=='Strict'][0])")
"$GZG" profile use "$sid" >/dev/null
r=$(python3 -c "
import socket;s=socket.socket();s.settimeout(3)
try: s.connect(('198.51.100.5',80));s.sendall(b'x');print('RECV',s.recv(50))
except Exception as e: print('blocked')"); check "other app blocked under Strict profile" "$r" "blocked"
"$GZG" profile use direct >/dev/null

echo "== fail-closed: proxy dies"
sleep 0.5; base=$(grep -c '> 198.51.100.5.80' "$T/dump.txt")
check "sanity: sniffer saw earlier traffic" "$([ "$base" -gt 0 ] && echo yes)" "yes"
kill $SOCKS_PID; sleep 0.3
for i in 1 2 3 4; do
  ec=$(curl -s -m 4 -o /dev/null -w "%{exitcode}" http://198.51.100.5/)
  [ "$ec" != 0 ] && echo "     curl #$i failed (exit $ec)"
done
sleep 0.4
out=$("$GZG" status); has "proxy marked down after failures" "$out" "down"
out=$("$GZG" conns --limit 6); has "later attempts are blocked because the proxy is down" "$out" "block"
id=$("$GZG" --json conns --limit 1 | python3 -c "import sys,json;print(json.load(sys.stdin)[0]['id'])")
out=$("$GZG" why "$id"); has "why says BLOCKED instead of direct" "$out" "BLOCKED instead of going direct"
after=$(grep -c '> 198.51.100.5.80' "$T/dump.txt")
check "ZERO packets to the target while the proxy was down (4 curl attempts)" "$((after-base))" "0"
kill $TD 2>/dev/null; sleep 0.2

echo "== self-healing: someone deletes our table"
nft delete table inet gozargah
sleep 6.5
out=$("$GZG" status); has "verification restored the rules" "$out" "VERIFIED"
check "table is back" "$(nft list tables | grep -c 'inet gozargah')" "1"

echo "== crash (SIGKILL) leaves capture fail-closed; restart recovers"
kill -9 $DP; sleep 0.3
ec=$(curl -s -m 3 -o /dev/null -w "%{exitcode}" http://198.51.100.5/); check "rules stay after SIGKILL (curl does not go direct)" "$([ "$ec" != 0 ] && echo failed)" "failed"
check "table still present after crash" "$(nft list tables | grep -c 'inet gozargah')" "1"
"$BIN/gozargahd" 2>>"$T/daemon.log" & DP=$!; sleep 1
out=$("$GZG" status); has "restart re-applies saved enabled state" "$out" "VERIFIED"

echo "== disable removes everything"
"$GZG" disable >/dev/null
check "no gozargah table" "$(nft list tables | grep -c gozargah)" "0"
check "no fwmark rule" "$(ip rule | grep -c 0x4741)" "0"
check "ruleset identical to before" "$(nft list ruleset | wc -l)" "$before"

echo "== SIGTERM with capture enabled removes rules"
"$GZG" enable >/dev/null; kill -TERM $DP; sleep 1
check "table removed on SIGTERM" "$(nft list tables | grep -c gozargah)" "0"

echo "== broken config stops the daemon and is not overwritten"
echo "{ broken" > "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon2.log" & P2=$!; sleep 0.8
check "daemon refused to start" "$(kill -0 $P2 2>/dev/null && echo up || echo down)" "down"
check "broken file untouched" "$(cat $GOZARGAH_CONFIG)" "{ broken"
has "error mentions the file" "$(cat $T/daemon2.log)" "config.json"

echo "== result: $fails failure(s)"
exit $fails
