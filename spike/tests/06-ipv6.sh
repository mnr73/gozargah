#!/bin/sh
# IPv6: (a) Block mode drops all v6 egress (except lo / link-local); (b) is TPROXY v6 feasible? (feasibility only)
T=${GZG_LOG_DIR:-/tmp}
# lab v6 plumbing
ip -6 addr add fd00::1/64 dev veth0 nodad; $B ip -6 addr add fd00::2/64 dev veth1 nodad
$B ip -6 addr add 2001:db8::5/128 dev lo nodad; ip -6 route add 2001:db8::/64 via fd00::2
$B python3 "$LAB_DIR/spike/lab/target6.py" >"$T/t6.log" 2>&1 &
sleep 0.6
echo "== 0. SANITY: v6 works with no rules"; curl -6 -s -m 3 "http://[2001:db8::5]/"
echo "== (a) BLOCK mode: drop all non-local v6 egress"
nft -f - <<EOF
table inet gozargah {
  chain out6 {
    type filter hook output priority filter; policy accept;
    meta nfproto ipv6 oifname != "lo" ip6 daddr != fe80::/10 counter drop
  }
}
EOF
curl -6 -s -m 3 -o /dev/null -w "curl -6 exit=%{exitcode}\n" "http://[2001:db8::5]/"
echo "dropped-packet counter:"; nft list chain inet gozargah out6 | grep counter
echo "v6 loopback still ok:"; python3 -c "import socket;s=socket.socket(socket.AF_INET6);s.bind(('::1',0));print('bind ::1 ok')"
sh "$LAB_DIR/scripts/panic-reset.sh" >/dev/null
echo "== (b) TPROXY v6 feasibility (rule + policy route accepted by kernel?)"
nft add table inet gozargah
nft "add chain inet gozargah pre6 { type filter hook prerouting priority mangle; policy accept; }" && \
nft add rule inet gozargah pre6 meta mark 0x4741 meta l4proto tcp tproxy ip6 to :7890 && echo "nft tproxy ip6 rule: OK"
ip -6 rule add fwmark 0x4741 lookup 2380 && ip -6 route add local default dev lo table 2380 && echo "ip -6 policy route: OK"
sh "$LAB_DIR/scripts/panic-reset.sh" >/dev/null
