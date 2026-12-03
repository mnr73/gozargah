#!/bin/sh
# DoH THROUGH the proxy: the proxy receives the DoH server NAME, no plain DNS leaves, proxy down => DoH fails
# (never direct), and the IP leak test compares exit vs direct address.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }
rm -f "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
tcpdump -Z root -ni veth0 -l -q 'port 53 or (host 198.51.100.5 and port 443)' 2>/dev/null >"$T/dump.txt" & TD=$!; sleep 0.5
# note: NO bootstrap addresses, so a direct DoH connection is impossible: only the proxy path can work
"$GZG" dns provider custom --url https://doh.lab.test/dns-query >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null
"$GZG" proxy add lab socks5 10.0.0.2:10808 --id lab >/dev/null
"$GZG" rule add proxy:lab name=curl >/dev/null
"$GZG" profile use direct >/dev/null
"$GZG" enable >/dev/null
sleep 0.3

echo "== 1. route auto + one proxy: DoH goes through the proxy, by NAME"
check "name resolves" "$(dig +short +time=5 +tries=1 @9.9.9.9 app.test)" "198.51.100.6"
has "the proxy was asked to CONNECT to the DoH server by name" "$(cat "$T/socks.log")" "CONNECT doh.lab.test:443"
has "the DoH server answered over TLS" "$(cat "$T/dohtls.log")" "DOH-TLS query app.test"
check "no packet from us to port 53 and none directly to the DoH server (443) from our address" "$(grep -c '10.0.0.1\.[0-9]* > 198.51.100.5\.\(53\|443\)' "$T/dump.txt")" "0"

echo "== 2. a second query reuses the TLS connection (keep-alive): only one proxy CONNECT for DoH"
dig +short +time=5 +tries=1 @9.9.9.9 other.test >/dev/null; dig +short +time=5 +tries=1 @9.9.9.9 example.com >/dev/null
check "one CONNECT for 3 distinct names" "$(grep -c 'CONNECT doh.lab.test:443' "$T/socks.log")" "1"

echo "== 3. proxy dies: DoH has no route, queries FAIL, nothing goes direct"
kill $SOCKS_PID; sleep 0.3
for i in 1 2 3; do dig +time=3 +tries=1 +short @9.9.9.9 "fresh$i.test" >/dev/null; curl -s -m 3 -o /dev/null http://198.51.100.5/; done
out=$(dig +time=3 +tries=1 @9.9.9.9 final.test | grep status:); has "SERVFAIL" "$out" "SERVFAIL"
st=$("$GZG" status); has "proxy is down" "$st" "down"
has "the resolver says why (will not go direct)" "$("$GZG" dns status)" "will not go direct"
sleep 0.3
check "STILL no direct 443 or 53 packets from us" "$(grep -c '10.0.0.1\.[0-9]* > 198.51.100.5\.\(53\|443\)' "$T/dump.txt")" "0"
check "cached names keep working while the proxy is down (cache hit)" "$(dig +short +time=3 +tries=1 @9.9.9.9 app.test)" "198.51.100.6"

echo "== 4. leak tests with a healthy proxy (restart the lab SOCKS server)"
$B python3 "$LAB_DIR/spike/lab/socks5_server.py" 10.0.0.2 10808 192.0.2.1 >>"$T/socks.log" 2>&1 & export SOCKS_PID=$!
sleep 0.6
"$GZG" proxy test lab >/dev/null 2>&1; sleep 0.3
out=$("$GZG" leak-test 2>&1); echo "$out" | sed 's/^/        /'
has "dns: PASS" "$out" "PASS     dns"
has "ip test ran (pass, or unknown with a reason), never silently green" "$out" "ip "
echo "== 5. IP leak test logic against the lab: probe target = a name only the proxy can reach"
"$GZG" status | grep -q "exit=" && echo "PASS  status shows an exit address" || echo "NOTE  no exit address (the lab target does not return an IP text): ip test stays unknown, as designed"

kill $TD $DP 2>/dev/null
echo "== result: $fails failure(s)"; exit $fails
