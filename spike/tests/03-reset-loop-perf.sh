#!/bin/sh
SPK="$LAB_DIR/spike/gzg-spike/target/debug/gzg-spike"
T=${GZG_LOG_DIR:-/tmp}
printf 'exe=*/curl proxy\ndefault block\n' > "$T/rules.txt"
snap() { { nft list ruleset; ip rule; ip route show table 2380 2>/dev/null; } 2>&1; }
snap > "$T/before.txt"
apply() { nft -f - <<EOF
table inet gozargah {
  chain out {
    type route hook output priority mangle; policy accept;
    $1
    ip daddr 127.0.0.0/8 return
    meta l4proto tcp meta mark set 0x4741
  }
  chain pre {
    type filter hook prerouting priority mangle; policy accept;
    meta mark 0x4741 meta l4proto tcp tproxy ip to :7890
  }
}
EOF
ip rule add fwmark 0x4741 lookup 2380; ip route add local default dev lo table 2380; }

echo "== A. panic-reset restores state"
apply "meta mark 0x475a return"
snap > "$T/during.txt"; echo "rules while active: $(diff "$T/before.txt" "$T/during.txt" | wc -l) diff lines"
sh "$LAB_DIR/scripts/panic-reset.sh"; snap > "$T/after.txt"
diff "$T/before.txt" "$T/after.txt" && echo "IDENTICAL before/after reset"
sh "$LAB_DIR/scripts/panic-reset.sh" >/dev/null && echo "idempotent: second run ok"

echo "== B. WITHOUT bypass mark: relay's own sockets get captured (loop)"
apply ""
"$SPK" 7890 10.0.0.2:10808 "$T/rules.txt" 2>"$T/loop.log" & SP=$!; sleep 0.5
curl -s -m 4 -o /dev/null -w "curl exit=%{exitcode}\n" http://198.51.100.5/
echo "spike log (loop symptoms):"; head -5 "$T/loop.log"; kill $SP 2>/dev/null; sleep 0.2
sh "$LAB_DIR/scripts/panic-reset.sh" >/dev/null

echo "== C. throughput: 200MB direct-in-lab vs through relay (curl rule=proxy)"
$B sh -c 'head -c 200000000 /dev/zero > /tmp/big; cd /tmp && python3 -m http.server 8080 --bind 198.51.100.5 >/dev/null 2>&1 &'; sleep 0.8
curl -s -m 30 -o /dev/null -w "no capture : %{speed_download} B/s\n" http://198.51.100.5:8080/big
apply "meta mark 0x475a return"
"$SPK" 7890 10.0.0.2:10808 "$T/rules.txt" 2>"$T/perf.log" & SP=$!; sleep 0.5
curl -s -m 60 -o /dev/null -w "via relay   : %{speed_download} B/s\n" http://198.51.100.5:8080/big
echo "== D. lookup latency with 600 extra processes"
for i in $(seq 1 600); do sleep 30 & done 2>/dev/null
sleep 0.5
for i in 1 2 3 4 5; do curl -s -m 5 -o /dev/null http://198.51.100.5/; done
grep -o 'lookup=[0-9]*us' "$T/perf.log" | tail -6
kill $SP 2>/dev/null; pkill sleep; sh "$LAB_DIR/scripts/panic-reset.sh" >/dev/null
