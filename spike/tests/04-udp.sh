#!/bin/sh
# UDP via TPROXY + SOCKS5 UDP ASSOCIATE. Run twice: default (upstream supports UDP) and
# GZG_SOCKS_OPTS=noudp (upstream refuses UDP ASSOCIATE => must DROP, never direct).
SPK="$LAB_DIR/spike/gzg-spike/target/debug/gzg-spike"
T=${GZG_LOG_DIR:-/tmp}
cp "$(command -v socat)" "$T/socat-proxy"; cp "$(command -v socat)" "$T/socat-direct"; cp "$(command -v socat)" "$T/socat-other"
printf 'exe=*/socat-proxy proxy\nexe=*/socat-direct direct\ndefault block\n' > "$T/rules.txt"
nft -f - <<EOF
table inet gozargah {
  chain out {
    type route hook output priority mangle; policy accept;
    meta mark 0x475a return
    ip daddr 127.0.0.0/8 return
    meta l4proto { tcp, udp } meta mark set 0x4741
  }
  chain pre {
    type filter hook prerouting priority mangle; policy accept;
    meta mark 0x4741 meta l4proto { tcp, udp } tproxy ip to :7890
  }
}
EOF
ip rule add fwmark 0x4741 lookup 2380
ip route add local default dev lo table 2380
"$SPK" 7890 10.0.0.2:10808 "$T/rules.txt" 2>"$T/spike.log" & SP=$!; sleep 0.5
tcpdump -Z root -ni veth0 -l -q udp 2>/dev/null >"$T/dump.txt" & TD=$!; sleep 0.5
q() { printf 'hello-%s' "$1" | timeout 4 "$T/$1" -T2 - UDP4:198.51.100.5:9999 2>&1; echo " [exit=$?]"; }
n() { grep -c '> 198.51.100.5.9999' "$T/dump.txt"; }
echo "== upstream UDP support: ${GZG_SOCKS_OPTS:-yes}"
c0=$(n); echo "== 1. socat-proxy (rule: proxy)"; q socat-proxy; sleep 0.3; c1=$(n)
echo "   direct packets on veth0 to target caused by it: $((c1-c0))"
echo "== 2. socat-direct (rule: direct) -> expect src=10.0.0.1"; q socat-direct; sleep 0.3; c2=$(n)
echo "   direct packets on veth0: $((c2-c1))"
echo "== 3. socat-other (default: block) -> expect no reply"; q socat-other; sleep 0.3; c3=$(n)
echo "   direct packets on veth0: $((c3-c2))"
kill $TD 2>/dev/null; echo "== spike log"; cat "$T/spike.log"; echo "== socks log"; cat "$T/socks.log"
kill $SP 2>/dev/null
