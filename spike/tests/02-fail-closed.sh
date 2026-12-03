#!/bin/sh
# Proves fail-closed: (a) upstream SOCKS down, (b) spike killed -9. Zero packets may reach the target directly from curl.
SPK="$LAB_DIR/spike/gzg-spike/target/debug/gzg-spike"
T=${GZG_LOG_DIR:-/tmp}
printf 'exe=*/curl proxy\ndefault block\n' > "$T/rules.txt"
nft -f - <<EOF
table inet gozargah {
  chain out {
    type route hook output priority mangle; policy accept;
    meta mark 0x475a return
    ip daddr 127.0.0.0/8 return
    meta l4proto tcp meta mark set 0x4741
  }
  chain pre {
    type filter hook prerouting priority mangle; policy accept;
    meta mark 0x4741 meta l4proto tcp tproxy ip to :7890
  }
}
EOF
ip rule add fwmark 0x4741 lookup 2380
ip route add local default dev lo table 2380
"$SPK" 7890 10.0.0.2:10808 "$T/rules.txt" 2>"$T/spike.log" &
SP=$!; sleep 0.5
tcpdump -Z root -ni veth0 -l -q tcp 2>/dev/null >"$T/dump.txt" & TD=$!; sleep 0.5
echo "== sanity: upstream up -> expect src=192.0.2.1"; curl -s -m 5 http://198.51.100.5/
echo "== (a) kill upstream SOCKS server in B, then curl"
$B pkill -f socks5_server.py; sleep 0.3
curl -s -m 5 -o /dev/null -w "curl exit=%{exitcode} http=%{http_code}\n" http://198.51.100.5/
echo "== (b) kill -9 the spike, then curl (upstream still down)"
kill -9 $SP; sleep 0.3
curl -s -m 5 -o /dev/null -w "curl exit=%{exitcode} http=%{http_code}\n" http://198.51.100.5/
sleep 0.3; kill $TD
echo "== packets curl sent to target directly (dst 198.51.100.5.80, any src): $(grep -c '> 198.51.100.5.80' $T/dump.txt)"
echo "== spike log"; cat "$T/spike.log"
