#!/bin/sh
# Phase 2 end-to-end: DoH (real TLS), interception, fail-closed DNS, domain rules via DNS and via sniffing,
# leak tests, kill switch, IPv6 block, tamper healing. Run: scripts/netns-lab.sh crates/gozargahd/tests/e2e-dns.sh
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }
hasnt() { case "$2" in *"$3"*) echo "FAIL  $1  (found [$3] in [$2])"; fails=$((fails+1));; *) echo "PASS  $1";; esac; }
plain_seen() { grep -c 'DNS ' "$T/dns.log"; }
c53() { grep -c ' > [0-9.]*\.53:\| > [0-9.]*\.53 ' "$T/dump53.txt"; }

rm -f "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
tcpdump -Z root -ni veth0 -l -q 'port 53 or port 853' 2>/dev/null >"$T/dump53.txt" & TD=$!; sleep 0.5

echo "== 0. positive control: the sniffer sees plain DNS when nothing intercepts it"
dig +short +time=2 +tries=1 @198.51.100.5 app.test >/dev/null; sleep 0.3
check "sniffer works (saw port-53 packets)" "$([ "$(c53)" -gt 0 ] && echo yes)" "yes"
: > "$T/dump53.txt"

plain0=$(plain_seen)   # the positive control above produced exactly this many plain queries; nothing later may add to it
echo "== setup: lab CA, DoH server doh.lab.test via direct route (no proxies configured yet)"
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null
"$GZG" dns route direct >/dev/null
"$GZG" proxy add lab socks5 10.0.0.2:10808 --id lab >/dev/null
"$GZG" rule add proxy:lab suffix=app.test >/dev/null
"$GZG" rule add block suffix=blocked.test >/dev/null
"$GZG" profile use direct >/dev/null
"$GZG" enable >/dev/null
out=$("$GZG" status); has "enable is VERIFIED" "$out" "VERIFIED"
has "status lists dns-redirect as present in the ruleset" "$out" "dns-redirect yes"
has "ipv6 block present" "$out" "ipv6-block yes"
: > "$T/dump53.txt"

echo "== 1. DoH works: apps resolving through an unreachable ISP resolver still get answers"
check "curl http://app.test/ via proxy (resolv.conf points at 192.168.99.99)" "$(curl -s -m 8 http://app.test/)" "src=192.0.2.1 dst=198.51.100.6:80"
out=$("$GZG" dns log --limit 5); has "query log shows DoH source" "$out" "doh"
check "dig @9.9.9.9 UDP gets an answer from the internal resolver" "$(dig +short +time=3 +tries=1 @9.9.9.9 app.test)" "198.51.100.6"
check "dig @9.9.9.9 TCP gets an answer too" "$(dig +short +tcp +time=3 +tries=1 @9.9.9.9 app.test)" "198.51.100.6"
out=$("$GZG" dns log --limit 10); has "second lookup is a cache hit" "$out" "cache"
check "NXDOMAIN is passed through" "$(dig +time=3 +tries=1 @9.9.9.9 nope.test | grep -c 'status: NXDOMAIN')" "1"
check "ZERO plain DNS packets on the wire (udp+tcp, all of the above)" "$(c53)" "0"
has "the TLS DoH server received the A query for app.test" "$(cat "$T/dohtls.log")" "DOH-TLS query app.test type=1"
check "the plain DNS server saw no new queries during the DoH sections" "$(( $(plain_seen) - plain0 ))" "0"
check "exactly one A query reached the DoH server for app.test (the other lookups were cache hits)" "$(grep -c 'DOH-TLS query app.test type=1' "$T/dohtls.log")" "1"

echo "== 2. domain rules: learned from DNS, sent to the proxy as a NAME"
curl -s -m 5 -o /dev/null http://blocked.test/; ec=$?
check "blocked.test is blocked by the suffix rule (curl exit 56 or 52)" "$([ $ec -eq 56 ] || [ $ec -eq 52 ] && echo blocked)" "blocked"
has "proxy received the DOMAIN, not an IP" "$(cat "$T/socks.log")" "CONNECT app.test:80"
id=$("$GZG" --json conns --limit 20 | python3 -c "import sys,json;print([c['id'] for c in json.load(sys.stdin) if c['dst_domain']=='app.test'][0])")
has "why shows the domain rule" "$("$GZG" why "$id")" "rule"

echo "== 3. sniffing: a hard-coded IP (no DNS at all) is still matched by name"
curl -s -m 5 --resolve other.test:80:198.51.100.5 http://other.test/ >/dev/null
"$GZG" rule add proxy:lab keyword=other >/dev/null
check "hard-coded IP + Host header: matched by sniffing -> proxy" "$(curl -s -m 5 --resolve other.test:80:198.51.100.5 http://other.test/)" "src=192.0.2.1 dst=198.51.100.5:80"
check "same IP with a different Host is NOT proxied (direct)" "$(curl -s -m 5 -H 'Host: unrelated.test' http://198.51.100.5/)" "src=10.0.0.1 dst=198.51.100.5:80"

echo "== 4. DoH failure => SERVFAIL, never plain DNS"
kill $DOHTLS_PID; sleep 0.3
"$GZG" dns query fresh1.test >/dev/null 2>&1
out=$(dig +time=4 +tries=1 @9.9.9.9 fresh2.test | grep 'status:'); has "SERVFAIL when DoH is down" "$out" "SERVFAIL"
sleep 0.3
check "still ZERO plain DNS packets with DoH down" "$(c53)" "0"
has "stats count the failures" "$("$GZG" dns status)" "failures"
out=$("$GZG" dns status); has "last error is shown" "$out" "last error"

echo "== 5. untrusted server certificate is rejected (no verification bypass)"
"$GZG" dns provider custom --url https://doh.lab.test:4443/dns-query --bootstrap 198.51.100.5 >/dev/null
out=$(dig +time=4 +tries=1 @9.9.9.9 fresh3.test | grep 'status:'); has "a cert signed by an unknown CA gives SERVFAIL" "$out" "SERVFAIL"
has "error mentions the certificate" "$("$GZG" dns status)" "certificate"
check "the evil server never answered a query" "$(grep -c 'DOH-TLS query' "$T/dohevil.log")" "0"

echo "== 6. explicit fallback: off by default; on = answered in clear text and labelled"
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
printf "nameserver 198.51.100.5\n" > "$T/resolv.conf"   # the bind-mounted file the daemon reads for the plain target
check "fallback off: SERVFAIL even though a plain resolver exists" "$(dig +time=4 +tries=1 +short app.test | wc -l)" "0"
"$GZG" dns fallback on >/dev/null
check "fallback on: answered" "$(dig +time=5 +tries=1 +short app.test)" "198.51.100.6"
check "section 6: the plain server saw exactly the one opt-in fallback query" "$(( $(plain_seen) - plain0 ))" "1"
out=$("$GZG" dns status); has "fallback is counted and flagged" "$out" "plain fallbacks 1"
hasnt "encrypted share dropped below 100%" "$out" "encrypted: 100%"
out=$("$GZG" dns log --limit 3); has "log marks the answer as plain_fallback" "$out" "plain_fa"
"$GZG" dns fallback off >/dev/null
printf "nameserver 192.168.99.99\n" > "$T/resolv.conf"

echo "== 7. DoT / 853 is blocked, port 53 guard counts nothing"
r=$(python3 -c "
import socket;s=socket.socket();s.settimeout(3)
try: s.connect(('198.51.100.5',853));print('connected')
except ConnectionRefusedError: print('refused')
except Exception as e: print(type(e).__name__)"); check "TCP 853 is actively refused" "$r" "refused"
out=$("$GZG" dns status); has "DoT block present in the running ruleset" "$out" "DoT block present"

echo "== 8. leak tests"
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
$B python3 "$LAB_DIR/spike/lab/doh_tls_server.py" 198.51.100.5 443 "$CERTS/srv.pem" "$CERTS/srv.key" >>"$T/dohtls.log" 2>&1 & DOHTLS_PID=$!; sleep 0.6
out=$("$GZG" leak-test 2>&1); echo "$out" | sed 's/^/        /'
has "dns leak test: PASS (the canary was caught by our resolver)" "$out" "PASS     dns"
has "ipv6 leak test: PASS" "$out" "PASS     ipv6"
hasnt "no FAIL anywhere" "$out" "FAIL"

echo "== 9. the DNS leak test really detects a leak (negative control)"
nft delete rule inet gozargah dnsnat handle "$(nft -a list chain inet gozargah dnsnat | grep 'udp dport 53' | sed 's/.*handle //')" 2>/dev/null
out=$("$GZG" leak-test 2>&1); has "removing the redirect rule makes the dns test FAIL" "$out" "FAIL     dns"
sleep 6.5
out=$("$GZG" status); has "daemon healed the ruleset" "$out" "VERIFIED"
out=$("$GZG" leak-test 2>&1); has "after healing the dns test passes again" "$out" "PASS     dns"

echo "== 10. IPv6 is really blocked (and the control proves v6 works without the rule)"
ip -6 addr add fd00::1/64 dev veth0 nodad; $B ip -6 addr add fd00::2/64 dev veth1 nodad; $B ip -6 addr add 2001:db8::5/128 dev lo nodad; ip -6 route add 2001:db8::/64 via fd00::2
$B python3 "$LAB_DIR/spike/lab/target6.py" >/dev/null 2>&1 & T6=$!; sleep 0.5
r=$(curl -6 -s -m 3 -o /dev/null -w "%{exitcode}" "http://[2001:db8::5]/"); check "curl -6 fails while blocked" "$([ "$r" != 0 ] && echo failed)" "failed"
"$GZG" set ipv6 pass >/dev/null
check "control: with ipv6=pass the same curl works (so the block was the cause)" "$(curl -6 -s -m 3 "http://[2001:db8::5]/" | head -c 2)" "v6"
"$GZG" set ipv6 block >/dev/null
r=$(curl -6 -s -m 3 -o /dev/null -w "%{exitcode}" "http://[2001:db8::5]/"); check "blocked again after switching back" "$([ "$r" != 0 ] && echo failed)" "failed"
kill $T6 2>/dev/null

echo "== 11. kill switch: non-TCP/UDP traffic is dropped, rules survive SIGTERM, disable removes them"
ping -c1 -W1 198.51.100.5 >/dev/null 2>&1; check "control: ICMP works with the kill switch off" "$?" "0"
"$GZG" set kill-switch on >/dev/null
ping -c1 -W1 198.51.100.5 >/dev/null 2>&1; check "ICMP is dropped with the kill switch on" "$([ $? -ne 0 ] && echo dropped)" "dropped"
out=$("$GZG" status); has "status shows the kill switch as present in the ruleset" "$out" "kill-switch yes"
kill -TERM $DP; sleep 1.2
check "SIGTERM with kill switch ON keeps the table" "$(nft list tables | grep -c 'inet gozargah')" "1"
ec=$(curl -s -m 3 -o /dev/null -w "%{exitcode}" http://198.51.100.5/); check "traffic is cut off (not direct) while the daemon is gone" "$([ "$ec" != 0 ] && echo cut)" "cut"
"$BIN/gozargahd" 2>>"$T/daemon.log" & DP=$!; sleep 1.2
out=$("$GZG" status); has "daemon returns and re-verifies" "$out" "VERIFIED"
"$GZG" disable >/dev/null
check "disable removes every rule" "$(nft list tables | grep -c gozargah)" "0"
ping -c1 -W1 198.51.100.5 >/dev/null 2>&1; check "ICMP works again after disable" "$?" "0"

echo "== 11b. REGRESSION: replies of the internal resolver must not be captured (lan-bypass OFF)"
# found in phase 2: with lan-bypass off, the resolver's marked-less replies to a non-LAN client address were TPROXY'd away,
# so every second query "timed out" although nothing leaked. The leak test then reported a false FAIL.
"$GZG" enable >/dev/null; "$GZG" set kill-switch off >/dev/null; "$GZG" set ipv6 block >/dev/null; "$GZG" set lan-bypass off >/dev/null
has "capture is on again for this check" "$("$GZG" status)" "VERIFIED"
lost=0; for i in $(seq 1 25); do r=$(python3 - <<'PY'
import socket, struct
q = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x03app\x04test\x00" + b"\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
try: s.sendto(q, ("192.0.2.53", 53)); s.recv(512); print("ok")
except Exception: print("LOST")
PY
); [ "$r" = ok ] || lost=$((lost+1)); done
check "25 queries right after a rule re-apply with lan-bypass off: none lost" "$lost" "0"
out=$("$GZG" leak-test 2>&1); has "dns leak test passes with lan-bypass off" "$out" "PASS     dns"
"$GZG" set lan-bypass on >/dev/null; "$GZG" disable >/dev/null

echo "== 12. config validation"
"$GZG" set kill-switch on >/dev/null; "$GZG" set ipv6 pass 2>&1 | grep -q "requires ipv6" && echo "PASS  kill switch refuses ipv6=pass" || { echo "FAIL  kill switch refuses ipv6=pass"; fails=$((fails+1)); }
"$GZG" set kill-switch off >/dev/null
"$GZG" dns provider nonsense 2>&1 | grep -q "unknown DNS provider" && echo "PASS  unknown provider is rejected with advice" || { echo "FAIL  unknown provider"; fails=$((fails+1)); }

kill $TD $DP 2>/dev/null
echo "== result: $fails failure(s)"; exit $fails
