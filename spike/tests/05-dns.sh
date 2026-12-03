#!/bin/sh
# DNS: redirect :53 -> internal resolver -> "DoH" via SOCKS; domain rules; connect-by-domain; no plain :53 leaves.
SPK="$LAB_DIR/spike/gzg-spike/target/debug/gzg-spike"
T=${GZG_LOG_DIR:-/tmp}
cat > "$T/rules.txt" <<EOF
domain=blocked.test block
domain=app.test proxy
default block
EOF
count53() { grep -c '\.53:\|\.53 ' "$T/dump.txt"; }
tcpdump -Z root -ni veth0 -l -q 'port 53' 2>/dev/null >"$T/dump.txt" & TD=$!; sleep 0.5

echo "== 0. SANITY (no capture yet): dig straight at the DNS server -> tcpdump must see packets"
dig +short +time=2 +tries=1 @198.51.100.5 app.test; sleep 0.3
echo "   :53 packets seen on veth0: $(count53)  (must be > 0, proves the sniffer works)"
: > "$T/dump.txt"

nft -f - <<EOF
table inet gozargah {
  chain out {
    type route hook output priority mangle; policy accept;
    meta mark 0x475a return
    ip daddr 127.0.0.0/8 return
    th dport 53 return
    meta l4proto { tcp, udp } meta mark set 0x4741
  }
  chain dnsredir {
    type nat hook output priority dstnat; policy accept;
    meta mark 0x475a return
    udp dport 53 redirect to :5300
    tcp dport 53 redirect to :5300
  }
  chain pre {
    type filter hook prerouting priority mangle; policy accept;
    meta mark 0x4741 meta l4proto { tcp, udp } tproxy ip to :7890
  }
}
EOF
ip rule add fwmark 0x4741 lookup 2380
ip route add local default dev lo table 2380
"$SPK" 7890 10.0.0.2:10808 "$T/rules.txt" 198.51.100.5:8053 2>"$T/spike.log" & SP=$!; sleep 0.6
: > "$T/dump.txt"

echo "== 1. curl http://app.test/  (resolv.conf = unreachable 192.168.99.99; works only if redirected)"
curl -s -m 5 http://app.test/
echo "== 2. dig app.test over UDP and TCP, aimed at an arbitrary 'ISP' resolver 9.9.9.9"
dig +short +time=2 +tries=1 @9.9.9.9 app.test; dig +short +tcp +time=2 +tries=1 @9.9.9.9 app.test
echo "== 3. curl http://blocked.test/ (domain rule: block) -> expect failure"
curl -s -m 5 -o /dev/null -w "curl exit=%{exitcode}\n" http://blocked.test/
echo "== 4. curl http://other.test/ (no matching domain rule -> default block)"
curl -s -m 5 -o /dev/null -w "curl exit=%{exitcode}\n" http://other.test/
echo "== 5. DoH endpoint down -> SERVFAIL, no fallback to plain DNS"
$B pkill -f doh_server.py; sleep 0.3
dig +time=3 +tries=1 @9.9.9.9 fresh.test | grep -E 'status|ANSWER:'
sleep 0.3; kill $TD 2>/dev/null
echo "== :53 packets that left veth0 during steps 1-5: $(count53)  (expect 0)"
echo "== spike log"; cat "$T/spike.log"
echo "== socks log (what the upstream saw: domain or IP?)"; cat "$T/socks.log"
echo "== dns server log (plain DNS server must have seen nothing from the capture phase)"; cat "$T/dns.log"
kill $SP 2>/dev/null
