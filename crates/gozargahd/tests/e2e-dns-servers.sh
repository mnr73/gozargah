#!/bin/sh
# Records, per-domain servers, plain upstreams and the dnsmasq file, end to end through the real firewall redirect.
# Run: scripts/netns-lab.sh crates/gozargahd/tests/e2e-dns-servers.sh
#
# Two plain DNS servers in the "internet" namespace tell WHO was asked (each answers every name with its own address):
#   198.51.100.5 : the lab's usual server (app.test -> .6, ...)        198.51.100.8 : answers EVERYTHING with 203.0.113.80
# and one more on 198.51.100.9 answering with 203.0.113.90, for a per-domain rule.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }
hasnt() { case "$2" in *"$3"*) echo "FAIL  $1  (found [$3] in [$2])"; fails=$((fails+1));; *) echo "PASS  $1";; esac; }
c53() { grep -c ' > [0-9.]*\.53:\| > [0-9.]*\.53 ' "$T/dump53.txt"; }
ask() { dig +short +time=3 +tries=1 "$@" | head -n 1; }

$B ip addr add 198.51.100.8/32 dev lo; $B ip addr add 198.51.100.9/32 dev lo
cat > "$T/fixed_dns.py" <<'PY'
import socket, sys, struct, threading
ip, ans = sys.argv[1], sys.argv[2]
def reply(q):
    i = 12
    while q[i]: i += q[i] + 1
    qs = q[12:i + 5]; qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
    print("ASKED", qs, flush=True)
    if qtype == 1:
        return q[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + qs + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(ans)
    return q[:2] + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + qs
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 53))
while True:
    d, a = s.recvfrom(4096); s.sendto(reply(d), a)
PY
$B python3 "$T/fixed_dns.py" 198.51.100.8 203.0.113.80 >"$T/fixed8.log" 2>&1 & P8=$!
$B python3 "$T/fixed_dns.py" 198.51.100.9 203.0.113.90 >"$T/fixed9.log" 2>&1 & P9=$!
sleep 0.5
asked() { grep -c ASKED "$1"; }

rm -f "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
tcpdump -Z root -ni veth0 -l -q 'port 53 or port 853' 2>/dev/null >"$T/dump53.txt" & TD=$!; sleep 0.5

echo "== 0. setup: DoH through the lab's TLS server, DNS mode encrypted, capture ON"
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null
"$GZG" dns route direct >/dev/null
"$GZG" profile use direct >/dev/null
"$GZG" enable >/dev/null
has "capture is VERIFIED" "$("$GZG" status)" "VERIFIED"
check "positive control: with DoH on, app.test resolves (via the TLS DoH server)" "$(ask app.test)" "198.51.100.6"
check "positive control: the usual path sent ZERO plain DNS to the wire" "$(c53)" "0"

echo "== 1. a record: answered locally, for the name and its sub-domain, nothing leaves the machine"
"$GZG" dns record api.kavenegar.com 46.102.138.125 >/dev/null
: > "$T/dump53.txt"
check "the record answers the name" "$(ask api.kavenegar.com)" "46.102.138.125"
check "and its sub-domain" "$(ask v2.api.kavenegar.com)" "46.102.138.125"
check "and a name that only ends with the same letters is NOT covered" "$(ask notapi.kavenegar.com)" ""
check "the DoH server was never asked for the record's names" "$(grep -cE 'query (v2\.)?api\.kavenegar\.com ' "$T/dohtls.log")" "0"
check "but it WAS asked for the look-alike name (only whole labels are covered)" "$(grep -c 'query notapi.kavenegar.com ' "$T/dohtls.log")" "1"
check "no plain DNS on the wire for it" "$(c53)" "0"
has "the log says it was the user's record" "$("$GZG" dns log --limit 5)" "record"
"$GZG" dns record ads.test >/dev/null
check "a record without an address blocks the name (NXDOMAIN)" "$(dig +time=3 +tries=1 ads.test | grep -c 'status: NXDOMAIN')" "1"
out=$("$GZG" dns record); has "the list shows the block" "$out" "(blocked)"
"$GZG" dns record ads.test --remove >/dev/null
hasnt "a removed record is gone" "$("$GZG" dns record)" "ads.test"
check "the removed record no longer blocks (the name now goes the usual way: not in the lab zone)" "$(dig +time=3 +tries=1 ads.test | grep -c 'status: NXDOMAIN')" "1"

echo "== 2. a server rule: one domain goes to its own plain server, even while the rest is encrypted"
"$GZG" dns server-rule corp.test 198.51.100.9 >/dev/null
: > "$T/dump53.txt"
check "corp.test asks the rule's server" "$(ask git.corp.test)" "203.0.113.90"
check "that server was asked exactly once" "$(asked "$T/fixed9.log")" "1"
sleep 0.4
check "it really was plain DNS on the wire (positive control for the sniffer)" "$([ "$(c53)" -gt 0 ] && echo yes)" "yes"
check "the rest is still encrypted: app.test via DoH" "$(ask app.test)" "198.51.100.6"
out=$("$GZG" dns log --limit 6); has "the log labels the rule's answer as plain text (direct)" "$out" "direct"
st=$("$GZG" dns status); hasnt "the share encrypted is not 100% after a plain lookup" "$st" "encrypted: 100%"

echo "== 3. encryption OFF: our resolver answers from the listed servers, in plain text, and says so"
"$GZG" dns upstream 198.51.100.8 >/dev/null
"$GZG" dns mode plain >/dev/null
out=$("$GZG" dns status); has "status says PLAIN TEXT MODE" "$out" "PLAIN TEXT MODE"
has "and the first line says ACTIVE, PLAIN TEXT (no tick of safety)" "$out" "ACTIVE, PLAIN TEXT"
hasnt "and never claims it is encrypted" "$out" "ACTIVE, encrypted"
has "status names the server that answers" "$out" "198.51.100.8"
before=$(asked "$T/fixed8.log")
check "any name is now answered by the listed server" "$(ask whatever.example)" "203.0.113.80"
check "the listed server was asked" "$(( $(asked "$T/fixed8.log") - before ))" "1"
check "a second lookup is kept by our own cache (no second question)" "$(ask whatever.example)" "203.0.113.80"
check "so the server still saw one question" "$(( $(asked "$T/fixed8.log") - before ))" "1"
# the look-up box and `gzg dns query` must show what a PROGRAM would get, not always the encrypted answer
q0=$(asked "$T/fixed8.log")
check "gzg dns query uses the same path as a program (plain mode: the listed server answers)" "$("$GZG" dns query lookup-box.example | grep -o '203.0.113.80')" "203.0.113.80"
check "and that listed server really was asked for it" "$(( $(asked "$T/fixed8.log") - q0 ))" "1"
check "the record still wins over the server" "$(ask api.kavenegar.com)" "46.102.138.125"
check "the server rule still wins over the server" "$(ask x.corp.test)" "203.0.113.90"
out=$("$GZG" dns status); has "the encrypted share fell (plain answers are never counted as encrypted)" "$out" "encrypted: "
hasnt "and it is not 100%" "$out" "encrypted: 100%"
has "the leak test does not hide it: dns is reported" "$("$GZG" leak-test 2>&1)" "dns"
check "the DoH server saw none of these lookups" "$(grep -c 'whatever.example' "$T/dohtls.log")" "0"

echo "== 4. the first server is dead: the next one answers without waiting for a long timeout"
"$GZG" dns upstream --set 198.51.100.77,198.51.100.8 >/dev/null     # .77 does not exist: nothing answers
t0=$(date +%s%N); got=$(ask fresh1.example); t1=$(date +%s%N)
check "answered by the working server" "$got" "203.0.113.80"
check "in under 2 s (a dead first server does not hold the lookup)" "$([ $(( (t1 - t0) / 1000000 )) -lt 2000 ] && echo yes)" "yes"

echo "== 5. NOTHING to ask: a visible failure, never a silent DoH lookup"
"$GZG" dns upstream --set >/dev/null 2>&1 || "$GZG" dns upstream --set "" >/dev/null 2>&1
printf "nameserver 127.0.0.53\n" > "$T/resolv.conf"
# the lab shares the host's /run: hide systemd-resolved's own server list too (this mount namespace is private)
: > "$T/empty.conf"; mount --bind "$T/empty.conf" /run/systemd/resolve/resolv.conf 2>/dev/null && hid=1
out=$(dig +time=4 +tries=1 @198.51.100.5 nothing.example | grep 'status:'); check "the lab could hide the host's resolver list (else this section proves nothing)" "$hid" "1"
has "SERVFAIL (the program's own resolver is a loopback stub, no server listed)" "$out" "SERVFAIL"
has "the last error tells what to do" "$("$GZG" dns status)" "add a DNS server"
check "DoH was not used behind the user's back" "$(grep -c 'nothing.example' "$T/dohtls.log")" "0"
printf "nameserver 192.168.99.99\n" > "$T/resolv.conf"
[ -n "$hid" ] && umount /run/systemd/resolve/resolv.conf

echo "== 6. the dnsmasq file: only address= and server= are used, the rest is listed with its line number"
cat > "$T/dnsmasq.conf" <<'CONF'
cache-size=100000
dnssec
address=/api.sms.ir/185.211.56.44
address=/shivadev.ir/158.58.184.98
server=198.51.100.8
CONF
out=$("$GZG" dns import "$T/dnsmasq.conf" --dry-run); has "dry run says what would be added" "$out" "would add"
has "and names the lines it does not use, with the line number" "$out" "line 1: cache-size=100000"
has "including dnssec" "$out" "line 2: dnssec"
hasnt "a dry run stored nothing" "$("$GZG" dns record)" "api.sms.ir"
"$GZG" dns import "$T/dnsmasq.conf" >/dev/null
check "the imported record answers" "$(ask api.sms.ir)" "185.211.56.44"
check "and its sub-domain" "$(ask www.shivadev.ir)" "158.58.184.98"
has "the earlier record is kept (import adds)" "$("$GZG" dns record)" "api.kavenegar.com"
out=$("$GZG" dns export); has "export gives dnsmasq lines back" "$out" "address=/api.sms.ir/185.211.56.44"
has "with the server rule too" "$out" "server=/corp.test/198.51.100.9"
"$GZG" dns import "$T/dnsmasq.conf" --replace >/dev/null
hasnt "replace swaps the lists" "$("$GZG" dns record)" "api.kavenegar.com"
hasnt "and the server rule is gone" "$("$GZG" dns server-rule)" "corp.test"
"$GZG" dns record bad.test 999.1.1.1 >/dev/null 2>&1; check "a bad address is refused (non-zero exit)" "$([ $? -ne 0 ] && echo refused)" "refused"
hasnt "and nothing was stored" "$("$GZG" dns record)" "bad.test"

echo "== 7. DNS set to OFF: nothing applies, and the CLI says it (the case the UI warns about)"
"$GZG" dns mode encrypted >/dev/null
"$GZG" dns mode off >/dev/null; sleep 0.8
out=$("$GZG" dns status)
has "status says NOT IN EFFECT" "$out" "NOT IN EFFECT"
has "and why" "$out" "DNS is set to off"
check "a program asking a real server gets the REAL answer, not our record (the redirect is gone)" "$(ask @198.51.100.5 app.test)" "198.51.100.6"
check "positive control: a program asking the server about our record's name gets the server's own answer, not the record" "$(ask @198.51.100.8 api.sms.ir)" "203.0.113.80"
"$GZG" dns mode encrypted >/dev/null; sleep 0.8
hasnt "back on: no warning" "$("$GZG" dns status)" "NOT IN EFFECT"
has "turning it off kept the choice: back on is encrypted again (not plain)" "$("$GZG" dns status)" "ACTIVE, encrypted"
check "back on: the record applies to a program that asks a different server" "$(ask @198.51.100.8 api.sms.ir)" "185.211.56.44"

echo "== 7b. the chain: encrypted first, then YOUR servers, then the SYSTEM resolver, each its own switch"
# the system resolver of the lab is the file the daemon reads for it
printf "nameserver 198.51.100.9\n" > "$T/resolv.conf"        # .9 answers 203.0.113.90: the "system"
"$GZG" dns mode encrypted >/dev/null
"$GZG" dns upstream --set 198.51.100.8 >/dev/null            # .8 answers 203.0.113.80: "your server"
"$GZG" dns server-rule corp.test --remove >/dev/null 2>&1
"$GZG" dns fallback off >/dev/null; "$GZG" dns fallback-system off >/dev/null
out=$("$GZG" dns status); has "status shows the chain with both steps off" "$out" "1. your servers: off   2. the system resolver: off"
has "and says the lookup would fail, nothing in plain text" "$out" "nothing is sent in plain text"
check "positive control: DoH up, a name resolves encrypted" "$(ask app.test)" "198.51.100.6"
kill $DOHTLS_PID 2>/dev/null; sleep 0.5; DOHTLS_PID=
c0=$(c53); before8=$(asked "$T/fixed8.log"); before9=$(asked "$T/fixed9.log")
out=$(dig +time=5 +tries=1 chain-a.example | grep 'status:'); has "DoH down, both steps off: SERVFAIL (the safe default)" "$out" "SERVFAIL"
check "and not one plain packet was sent" "$(( $(c53) - c0 ))" "0"
check "your server was not asked" "$(( $(asked "$T/fixed8.log") - before8 ))" "0"
check "the system resolver was not asked" "$(( $(asked "$T/fixed9.log") - before9 ))" "0"

"$GZG" dns fallback-system on >/dev/null                      # step 3 only
sleep 0.3
check "DoH down, ONLY the system step on: the system answers" "$(ask chain-b.example)" "203.0.113.90"
check "your server was still not asked (it is its own switch)" "$(( $(asked "$T/fixed8.log") - before8 ))" "0"

"$GZG" dns fallback on >/dev/null                             # step 2 as well
sleep 0.3
check "DoH down, both steps on: YOUR server answers first" "$(ask chain-c.example)" "203.0.113.80"
check "and the system was not bothered for it" "$(( $(asked "$T/fixed9.log") - before9 ))" "1"   # only chain-b before
out=$("$GZG" dns log --limit 4); has "the log labels it as plain_fallback" "$out" "plain_fa"
st=$("$GZG" dns status); hasnt "the encrypted share is no longer 100%" "$st" "encrypted: 100%"
has "status counts the plain fallbacks" "$st" "plain fallbacks 2"

"$GZG" dns upstream --set 198.51.100.77 >/dev/null             # your server is dead: nothing at .77
t0=$(date +%s%N); got=$(ask +time=10 chain-d.example); t1=$(date +%s%N)
check "your server is dead: the SYSTEM resolver answers last" "$got" "203.0.113.90"
check "it took one dead-server timeout, not a hang (under 8 s)" "$([ $(( (t1 - t0) / 1000000 )) -lt 8000 ] && echo yes)" "yes"
sleep 4   # let the daemon forget the failure memory of the lookups above

"$GZG" dns fallback-system off >/dev/null
out=$(dig +time=8 +tries=1 chain-e.example | grep 'status:')
has "your server dead and the system step OFF: SERVFAIL, the system is not used behind your back" "$out" "SERVFAIL"
has "the status says why" "$("$GZG" dns status)" "last error"

echo "-- DoH comes back: the chain is not used any more"
$B python3 "$LAB_DIR/spike/lab/doh_tls_server.py" 198.51.100.5 443 "$CERTS/srv.pem" "$CERTS/srv.key" >>"$T/dohtls.log" 2>&1 & DOHTLS_PID=$!; sleep 0.8
"$GZG" dns fallback-system on >/dev/null
b8=$(asked "$T/fixed8.log"); b9=$(asked "$T/fixed9.log")
sleep 1
"$GZG" dns mode encrypted >/dev/null   # a changed setting also clears the failure memory and the breaker
check "DoH is back: encrypted again" "$(ask +time=6 app.test)" "198.51.100.6"
check "no plain server was asked while DoH works" "$(( $(asked "$T/fixed8.log") - b8 + $(asked "$T/fixed9.log") - b9 ))" "0"
"$GZG" dns fallback off >/dev/null; "$GZG" dns fallback-system off >/dev/null
printf "nameserver 192.168.99.99\n" > "$T/resolv.conf"

echo "== 8. an old config (no new fields) still loads and keeps DoH on"
"$GZG" disable >/dev/null; kill $DP; sleep 0.5
python3 - <<PY
import json
p="$GOZARGAH_CONFIG"; c=json.load(open(p))
for k in ("encrypt","upstreams","records","server_rules"): c["settings"]["dns"].pop(k,None)
json.dump(c,open(p,"w"))
PY
"$BIN/gozargahd" 2>>"$T/daemon.log" & DP=$!; sleep 0.8
out=$("$GZG" dns status); hasnt "no PLAIN TEXT MODE after an upgrade" "$out" "PLAIN TEXT MODE"
hasnt "an upgraded config is not plain text" "$out" "PLAIN"
"$GZG" enable >/dev/null; sleep 0.8
has "an upgraded config, once capture is on, is encrypted (not plain)" "$("$GZG" dns status)" "ACTIVE, encrypted"
has "records: 0 after an upgrade" "$out" "records: 0"

kill $DP $TD $P8 $P9 2>/dev/null
echo; echo "== result: $fails failure(s)"
[ "$fails" -eq 0 ]
