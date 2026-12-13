#!/bin/sh
# DNS scope and the DNS <-> capture dependency, end to end in the lab.
#   1. capture off  => no DNS listener, no redirect: DNS protection is NOT active, whatever the switch says
#   2. capture on   => active, verified from the firewall
#   3. scope "all"  => every lookup is encrypted (zero plain packets, positive control first)
#   4. scope "proxied" => names a proxy rule covers are encrypted; others go PLAIN to the system resolver,
#                         and are logged as `direct` and not counted as encrypted
#   5. a program on the bypass list resolves plainly in BOTH scopes (it must never depend on its own proxy)
#   6. a dead DoH server does not become a storm: 300 identical lookups reach the DoH server once
# Run: scripts/netns-lab.sh crates/gozargahd/tests/e2e-dnsscope.sh
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }
hasnt() { case "$2" in *"$3"*) echo "FAIL  $1  (found [$3] in [$2])"; fails=$((fails+1));; *) echo "PASS  $1";; esac; }
plain_seen() { grep -c 'DNS ' "$T/dns.log"; }
c53() { grep -c ' > [0-9.]*\.53:\| > [0-9.]*\.53 ' "$T/dump53.txt"; }
listening() { ss -lunH 2>/dev/null | grep -c ':7891 '; }

rm -f "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
tcpdump -Z root -ni veth0 -l -q 'port 53' 2>/dev/null >"$T/dump53.txt" & TD=$!; sleep 0.5

# the DoH server of the lab (real TLS) + a proxy and a rule that sends app.test through it
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null
"$GZG" dns route direct >/dev/null
"$GZG" proxy add lab socks5 10.0.0.2:10808 --id lab >/dev/null
"$GZG" rule add proxy:lab suffix=app.test >/dev/null
"$GZG" profile use direct >/dev/null
# the system resolver the daemon reads for deliberately-plain lookups: the lab's plain DNS server
printf "nameserver 198.51.100.5\n" > "$T/resolv.conf"

echo "== 0. positive control: the sniffer sees plain DNS when nothing intercepts it"
dig +short +time=2 +tries=1 @198.51.100.5 app.test >/dev/null; sleep 0.3
check "sniffer works (saw port-53 packets)" "$([ "$(c53)" -gt 0 ] && echo yes)" "yes"
: > "$T/dump53.txt"; plain0=$(plain_seen)

echo "== 1. capture OFF: DNS protection is not active, whatever the switch says"
out=$("$GZG" dns status)
has "the setting is on" "$out" "set to answer, NOT active"
check "no DNS listener while capture is off" "$(listening)" "0"
check "status says active=false" "$("$GZG" --json dns status | python3 -c "import sys,json;print(json.load(sys.stdin)['dns']['active'])")" "False"

echo "== 2. capture ON: active, verified from the firewall"
"$GZG" enable >/dev/null
out=$("$GZG" dns status)
has "protection is ACTIVE" "$out" "ACTIVE, encrypted (verified in the firewall)"
check "the DNS listener is up" "$([ "$(listening)" -ge 1 ] && echo yes)" "yes"
check "status says active=true" "$("$GZG" --json dns status | python3 -c "import sys,json;print(json.load(sys.stdin)['dns']['active'])")" "True"

echo "== 3. scope ALL: every lookup is encrypted"
: > "$T/dump53.txt"
check "app.test (proxied) resolves" "$(dig +short +time=4 +tries=1 @9.9.9.9 app.test)" "198.51.100.6"
check "other.test (not proxied) resolves" "$(dig +short +time=4 +tries=1 @9.9.9.9 other.test)" "198.51.100.5"
check "ZERO plain DNS packets with scope=all" "$(c53)" "0"
check "the plain server saw nothing new" "$(( $(plain_seen) - plain0 ))" "0"

echo "== 4. scope PROXIED: a proxied name is encrypted, the rest go plain (on purpose, visibly)"
"$GZG" dns scope proxied >/dev/null
out=$("$GZG" dns status); has "status names the scope" "$out" "only names that go through a proxy"
"$GZG" dns query a.app.test >/dev/null 2>&1   # `gzg dns query` always encrypts: must not touch the plain server
: > "$T/dump53.txt"; p1=$(plain_seen)
check "a name under the proxied rule resolves" "$(dig +short +time=4 +tries=1 @9.9.9.9 app.test)" "198.51.100.6"
check "ZERO plain packets for the proxied name" "$(c53)" "0"
check "an unrelated name resolves (plainly, through the system resolver)" "$(dig +short +time=4 +tries=1 @9.9.9.9 other.test)" "198.51.100.5"
sleep 0.4
check "the plain server answered it (positive control: the plain path really was used)" "$(( $(plain_seen) - p1 ))" "1"
out=$("$GZG" dns log --limit 5); has "the log says direct, not doh" "$out" "direct"
out=$("$GZG" --json dns status | python3 -c "import sys,json;s=json.load(sys.stdin)['dns']['stats'];print(s['direct'], s['encrypted_pct']<100)")
check "counted as direct and the encrypted share dropped" "$out" "1 True"

echo "== 5. the bypass list: a proxy core's own lookups are plain in BOTH scopes"
cp "$(command -v dig)" "$T/sing-box-dig" 2>/dev/null
"$GZG" bypass "*/sing-box-dig" >/dev/null
for sc in proxied all; do
  "$GZG" dns scope $sc >/dev/null
  : > "$T/dump53.txt"; p2=$(plain_seen)
  # TCP: the asking program is identified from the socket and answered by the very resolver it asked (a resolver
  # that answers in the lab), in clear text. An unidentified asker would be sent through DoH and still get an answer,
  # so the log line is what proves the bypass.
  r=$("$T/sing-box-dig" +short +tcp +time=4 +tries=1 @198.51.100.5 app.test)
  check "bypassed program resolves (scope=$sc)" "$r" "198.51.100.6"
  check "  ...and was answered direct by name of the asker (scope=$sc)" "$("$GZG" dns log --limit 1 | grep -c '^app.test .* direct .*sing-box-dig')" "1"
done
"$GZG" bypass >/dev/null   # empty list again

echo "== 6. no storm: a dead DoH server is asked once for 300 identical lookups"
"$GZG" dns scope all >/dev/null
"$GZG" dns provider custom --url https://doh.lab.test:4999/dns-query --bootstrap 198.51.100.5 >/dev/null
python3 - <<'PY'
import socket, struct, threading, time
def q(i, name):
    h = struct.pack("!HHHHHH", i, 0x0100, 1, 0, 0, 0)
    body = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    return h + body
res = []
def one(i):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(8)
    try:
        s.sendto(q(i, "storm.example.test"), ("9.9.9.9", 53))
        d = s.recv(512); res.append(d[3] & 15)   # rcode
    except Exception as e:
        res.append(-1)
ts = [threading.Thread(target=one, args=(i,)) for i in range(300)]
t0 = time.time()
[t.start() for t in ts]; [t.join() for t in ts]
open("/tmp/storm.out", "w").write(f"{len(res)} {res.count(2)} {round(time.time()-t0,1)}\n")
PY
read n servfail secs < /tmp/storm.out
check "all 300 lookups got an answer (SERVFAIL)" "$n $servfail" "300 300"
has "it did not take 300 timeouts: finished in a few seconds (got ${secs}s)" "$([ "$(python3 -c "print(1 if $secs < 15 else 0)")" = 1 ] && echo fast)" "fast"
# the daemon reports a failure it really tried at WARN; the other 299 are answered from its failure memory
warn=$(sed 's/\x1b\[[0-9;]*m//g' "$T/daemon.log" | grep -c "WARN dns storm.example.test")
check "at most 2 real attempts for 300 lookups (one per racing start, not 300)" "$([ "$warn" -ge 1 ] && [ "$warn" -le 2 ] && echo yes)" "yes"
check "the number of real attempts is far below the number of lookups (got $warn of 300)" "$([ "$warn" -lt 10 ] && echo yes)" "yes"

echo "== 7. capture OFF again: nothing is left of DNS protection"
"$GZG" disable >/dev/null; sleep 0.3
check "no DNS listener" "$(listening)" "0"
out=$("$GZG" dns status); has "status: set to answer, not active" "$out" "NOT active"

kill $DP $TD 2>/dev/null
echo "== result: $fails failure(s)"
exit $fails
