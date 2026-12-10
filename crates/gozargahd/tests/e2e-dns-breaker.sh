#!/bin/sh
# A dead DoH server must cost ONE wait, not one per lookup. With the plain fallback on, every lookup used to wait
# out the full DoH timeout before the fallback answered: 8 lookups of one name took 8..90 s, and a program waiting
# for its own server's name (a proxy core) never got the proxy up. After a few failures in a row DoH is skipped for
# a moment and the fallback answers at once.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
G="$BIN/gzg"; rm -f "$GOZARGAH_CONFIG"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }

printf "nameserver 198.51.100.5\n" > "$T/resolv.conf"
"$BIN/gozargahd" 2>"$T/d.log" </dev/null & DP=$!; sleep 0.8
"$G" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$G" dns ca "$CERTS/ca.pem" >/dev/null; "$G" dns route direct >/dev/null; "$G" dns scope all >/dev/null
"$G" dns fallback on >/dev/null
"$G" enable >/dev/null; sleep 0.5
# DoH becomes unreachable (the TLS port is dropped; the plain resolver on :53 still answers)
nft add table inet dohdead; nft add chain inet dohdead out '{ type filter hook output priority -50; }'
nft add rule inet dohdead out ip daddr 198.51.100.5 tcp dport 443 drop

# 8 DIFFERENT names at once: each is its own lookup, none can borrow another's answer
START=$(date +%s)
QP=""
for i in 1 2 3 4 5 6 7 8; do
    ( dig +time=60 +tries=1 @9.9.9.9 "n$i.test" >"$T/q$i.out" 2>&1 ) </dev/null &
    QP="$QP $!"
done
wait $QP
ELAPSED=$(( $(date +%s) - START ))
ANSWERED=$(cat "$T"/q?.out | grep -c 'status: NXDOMAIN\|status: NOERROR')
check "all 8 lookups were answered" "$ANSWERED" "8"
echo "      elapsed: ${ELAPSED}s (before the breaker: ~6 s per lookup in a row)"
[ "$ELAPSED" -le 14 ] && R=ok || R=slow
check "...in about two timeouts at most, not eight" "$R" "ok"

# the next lookups, made right away, must not wait at all
S2=$(date +%s%N); dig +short +time=30 +tries=1 @9.9.9.9 later.test >/dev/null </dev/null; MS=$(( ($(date +%s%N) - S2) / 1000000 ))
echo "      a later lookup: ${MS} ms"
[ "$MS" -lt 2500 ] && R=fast || R=slow
check "once DoH is known to be down a new lookup is answered at once" "$R" "fast"
[ "$(grep -c 'DoH is unreachable' "$T/d.log")" -ge 1 ] && R=yes || R=no
check "the daemon logged that it skipped DoH" "$R" "yes"

# DoH comes back: the breaker closes by itself and encryption resumes
nft delete table inet dohdead; sleep 31
dig +short +time=8 +tries=1 @9.9.9.9 other.test >/dev/null </dev/null; sleep 0.3
check "after the pause DoH is used again" "$("$G" dns log --limit 1 | awk 'NR==2{print $3}')" "doh"

kill $DP 2>/dev/null; nft delete table inet dohdead 2>/dev/null; "$G" disable >/dev/null 2>&1
echo "== result: $fails failure(s)"; exit $fails
