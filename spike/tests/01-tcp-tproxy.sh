#!/bin/sh
# Runs inside the lab (A namespace). Proves: capture, per-app routing, direct, block, fail-closed.
SPK="$LAB_DIR/spike/gzg-spike/target/debug/gzg-spike"
T=${GZG_LOG_DIR:-/tmp}
cp "$(command -v curl)" "$T/othercurl"
cat > "$T/rules.txt" <<EOF
exe=*/curl proxy
exe=*/othercurl direct
default block
EOF
# capture rules: mark all outbound TCP except loopback and our own marked sockets; TPROXY on the way back via lo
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

echo "== 1. curl (rule: proxy) -> expect src=192.0.2.1 (exit IP via SOCKS)"
curl -s -m 5 http://198.51.100.5/
echo "== 2. othercurl (rule: direct) -> expect src=10.0.0.1"
"$T/othercurl" -s -m 5 http://198.51.100.5/
echo "== 3. wget-like other app (default: block) -> expect failure"
python3 -c "
import socket;s=socket.socket();s.settimeout(3)
try:
    s.connect(('198.51.100.5',80));s.sendall(b'x');print('RECV',s.recv(100))
except Exception as e: print('blocked/failed:',e)"
sleep 0.5; kill $TD; sleep 0.3
echo "== tcpdump on veth0: packets to 198.51.100.5 (direct leaks) vs 10.0.0.2:10808 (via proxy)"
echo "total captured lines: $(wc -l < $T/dump.txt)"
echo "to target:   $(grep -c '> 198.51.100.5.80' $T/dump.txt)"
echo "to upstream: $(grep -c '> 10.0.0.2.10808' $T/dump.txt)"
echo "== spike log"; cat "$T/spike.log"
kill $SP 2>/dev/null
