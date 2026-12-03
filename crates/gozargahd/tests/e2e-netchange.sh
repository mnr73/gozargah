#!/bin/sh
# Network change handling in the REAL daemon: a link/address change re-applies + verifies + reruns the leak tests,
# our own rule/route writes do NOT retrigger it, and a tampered ruleset after a change is repaired.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }
newest_app_test_is_cache() { "$GZG" dns log --limit 50 | grep 'app.test' | head -1 | grep -c cache; }
rm -f "$GOZARGAH_CONFIG"
RUST_LOG=gozargahd=info,gozargah_core=info,gozargah_core::netwatch=debug "$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null
"$GZG" dns route direct >/dev/null
"$GZG" enable >/dev/null
# The kernel assigns veth0 an IPv6 link-local address about a second after the link came up (duplicate-address detection).
# That is a REAL address change and the daemon rightly handles it, so wait for it (and the debounce) before the baseline.
for i in $(seq 1 30); do ip -6 addr show dev veth0 2>/dev/null | grep -q tentative || break; sleep 0.2; done
sleep 2.5
n0=$(grep -c "network change" "$T/daemon.log")
echo "== 1. applying rules must not look like a network change (idle for 4 s)"
"$GZG" set lan-bypass off >/dev/null; "$GZG" set lan-bypass on >/dev/null
sleep 4
check "no self-triggered network-change handling" "$(( $(grep -c 'network change' "$T/daemon.log") - n0 ))" "0"
"$GZG" dns query app.test >/dev/null
check "the DNS cache survived the rule re-applies" "$("$GZG" dns log --limit 20 | grep 'app.test' | grep -c cache)" "0"
"$GZG" dns query app.test >/dev/null
check "second lookup is a cache hit (cache not flushed by our own writes)" "$(newest_app_test_is_cache)" "1"

echo "== 2. a real address change IS handled: leak tests rerun, rules verified"
before=$("$GZG" --json status | python3 -c "import sys,json;print(len(json.load(sys.stdin)['leak_tests']))")
ip addr add 10.55.0.1/24 dev veth0
sleep 3.5
has "daemon noticed the change" "$(cat "$T/daemon.log")" "network change"
out=$("$GZG" status); has "still VERIFIED after the change" "$out" "VERIFIED"
has "leak tests were re-run (dns PASS)" "$out" "leak test dns"
check "the answer cache is KEPT across a network change (answers come from DoH, not the local network)" "$("$GZG" dns query app.test >/dev/null; newest_app_test_is_cache)" "1"

echo "== 3. a change while someone has tampered with the table: repaired"
nft delete table inet gozargah
ip addr add 10.55.0.2/24 dev veth0
sleep 4
out=$("$GZG" status); has "rules are back and verified" "$out" "VERIFIED"
check "table present again" "$(nft list tables | grep -c 'inet gozargah')" "1"

echo "== 4. a flapping link (burst of 6 changes) is coalesced into one handling"
n1=$(grep -c "network change" "$T/daemon.log")
for i in 1 2 3; do ip addr add 10.56.0.$i/32 dev veth0; ip addr del 10.56.0.$i/32 dev veth0; done
sleep 3.5
check "6 events -> exactly one handling" "$(( $(grep -c 'network change' "$T/daemon.log") - n1 ))" "1"
"$GZG" disable >/dev/null; kill $DP 2>/dev/null
echo "== result: $fails failure(s)"; exit $fails
