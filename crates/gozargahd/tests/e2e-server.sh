#!/bin/sh
# "Will it cut a SERVER off?" Everything a remote admin depends on, measured with capture ON and in the bad states:
# inbound IPv4 + IPv6, a long-lived inbound session (an open SSH), ping, a daemon crash, a daemon that is gone.
# Run via scripts/netns-lab.sh. Exit code = failures. Each check has a control that is true with capture OFF.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; rm -f "$GOZARGAH_CONFIG"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
note()  { echo "INFO  $1"; }

# IPv6 on the lab link (a GLOBAL-looking range: fc00::/7 and fe80::/10 are exempt from the block, so they would prove nothing), so "an admin who reaches the server over IPv6" can be tested
ip -6 addr add 2001:db8:1::1/64 dev veth0 nodad 2>/dev/null; $B ip -6 addr add 2001:db8:1::2/64 dev veth1 nodad 2>/dev/null
ip addr add 203.0.113.1/24 dev veth0; $B ip addr add 203.0.113.2/24 dev veth1
sleep 0.5
V6=$($B ping -6 -c1 -W2 2001:db8:1::1 >/dev/null 2>&1 && echo yes || echo no)

cat > "$T/srv.py" <<'PY'
import socket, threading
def serve(fam, addr, port):
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((addr, port)); s.listen(8)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(100), b"")], daemon=True).start()
threading.Thread(target=serve, args=(socket.AF_INET, "0.0.0.0", 9000), daemon=True).start()
serve(socket.AF_INET6, "::", 9006)
PY
python3 "$T/srv.py" & SRV=$!
cat > "$T/cli.py" <<'PY'
import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
addr, port = ("2001:db8:1::1", 9006) if sys.argv[1] == "6" else ("203.0.113.1", 9000)
try:
    s = socket.socket(fam); s.settimeout(3); s.connect((addr, port)); s.sendall(b"hi"); print("ok" if s.recv(10) == b"hi" else "bad")
except Exception as e: print(type(e).__name__)
PY
# a session that stays open ("the admin's ssh"): the helper keeps talking over ONE connection for a long time
cat > "$T/session.py" <<'PY'
import socket, sys, time
s = socket.socket(); s.settimeout(3); s.connect(("203.0.113.1", 9000)); bad = 0; n = 0
end = time.time() + float(sys.argv[1])
while time.time() < end:
    try:
        s.sendall(b"x"); bad += s.recv(10) != b"x"
    except Exception: bad += 1
    n += 1; time.sleep(0.1)
print("exchanges=%d bad=%d" % (n, bad))
PY
tcp4() { $B python3 "$T/cli.py" 4; }
tcp6() { $B python3 "$T/cli.py" 6; }
ping4() { $B ping -c1 -W2 203.0.113.1 >/dev/null 2>&1 && echo ok || echo lost; }
ping6() { $B ping -6 -c1 -W2 2001:db8:1::1 >/dev/null 2>&1 && echo ok || echo lost; }

"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null; "$GZG" dns route direct >/dev/null
"$GZG" set lan-bypass off >/dev/null     # worst case: even the LAN is not exempt

echo "== controls, capture OFF"
check "control: inbound IPv4 TCP" "$(tcp4)" ok
check "control: inbound ping" "$(ping4)" ok
check "control: the lab has working IPv6" "$V6" yes
[ "$V6" = yes ] && { check "control: inbound IPv6 TCP" "$(tcp6)" ok; check "control: inbound IPv6 ping" "$(ping6)" ok; }

echo "== A. defaults of a fresh install: capture ON, ipv6 block, kill switch on"
"$GZG" set ipv6 block >/dev/null; "$GZG" set kill-switch on >/dev/null; "$GZG" enable >/dev/null
check "A1 inbound IPv4 TCP" "$(tcp4)" ok
check "A2 inbound ping IPv4 (public address) with the kill switch on" "$(ping4)" ok
if [ "$V6" = yes ]; then
    check "A3 inbound IPv6 TCP with ipv6=block (an admin who logs in over IPv6)" "$(tcp6)" ok
    check "A4 inbound IPv6 ping with ipv6=block" "$(ping6)" ok
fi

echo "== B. server profile candidates"
"$GZG" set kill-switch off >/dev/null; sleep 0.3
check "B1 kill switch OFF: inbound ping works" "$(ping4)" ok
check "B2 kill switch OFF: inbound IPv4 TCP works" "$(tcp4)" ok
if [ "$V6" = yes ]; then
    "$GZG" set ipv6 pass >/dev/null; sleep 0.3
    check "B3 ipv6=pass: inbound IPv6 TCP works" "$(tcp6)" ok
    check "B4 ipv6=pass: inbound IPv6 ping works" "$(ping6)" ok
fi

echo "== C. an open inbound session across enable / disable / network change (default settings)"
"$GZG" set ipv6 block >/dev/null; "$GZG" set kill-switch on >/dev/null; "$GZG" disable >/dev/null
$B python3 "$T/session.py" 6 > "$T/session.out" 2>&1 & SES=$!
sleep 1; "$GZG" enable >/dev/null; sleep 1.5
ip addr add 10.0.0.77/24 dev veth0; sleep 1; ip addr del 10.0.0.77/24 dev veth0     # a "network change"
sleep 1; "$GZG" disable >/dev/null; wait $SES
note "C session: $(cat "$T/session.out")"
check "C1 the open session lost nothing across enable, a network change and disable" "$(sed -n 's/.*bad=\([0-9]*\).*/\1/p' "$T/session.out")" 0

echo "== D. the daemon is gone while capture is on"
"$GZG" enable >/dev/null
kill -9 $DP; sleep 0.5
check "D1 daemon SIGKILLed (rules stay): inbound IPv4 TCP still works" "$(tcp4)" ok
r=$(ping4); note "D2 daemon SIGKILLed: inbound ping: $r"
ec=$(curl -s -m 3 -o /dev/null -w "%{exitcode}" http://198.51.100.5/); note "D3 daemon SIGKILLed: OUTBOUND curl exit code $ec (non-zero = cut off, by design fail-closed)"
"$BIN/gozargahd" 2>"$T/daemon2.log" & DP=$!; sleep 1.5      # what systemd's Restart=always does
check "D4 daemon restarted: capture is back, verified" "$("$GZG" status | grep -c 'VERIFIED')" 1
ec=$(curl -s -m 5 -o /dev/null -w "%{exitcode}" http://198.51.100.5/); check "D5 daemon restarted: outbound works again" "$ec" 0
check "D6 daemon restarted: inbound IPv4 TCP" "$(tcp4)" ok

echo "== E. stopping / restarting the service (apt upgrade, systemctl restart, reboot)"
kill -TERM $DP; for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 $DP 2>/dev/null || break; sleep 0.3; done
check "E1 kill switch ON + SIGTERM: rules are KEPT on purpose (outbound cut until the daemon returns)" "$(nft list tables | grep -c gozargah)" 1
check "E2 ... and inbound still works meanwhile (the admin can log in and start it)" "$(tcp4)" ok
"$BIN/gozargahd" 2>"$T/daemon3.log" & DP=$!; sleep 1.5
check "E3 start with enabled=true: capture is applied again" "$("$GZG" status | grep -c 'VERIFIED')" 1
check "E4 inbound IPv4 TCP right after the start" "$(tcp4)" ok
"$GZG" set kill-switch off >/dev/null; sleep 0.3
kill -TERM $DP; for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 $DP 2>/dev/null || break; sleep 0.3; done
check "E5 kill switch OFF + SIGTERM: rules are removed, the machine is not cut off" "$(nft list tables | grep -c gozargah)" 0
ec=$(curl -s -m 5 -o /dev/null -w "%{exitcode}" http://198.51.100.5/); check "E6 ... outbound works with the daemon stopped" "$ec" 0
"$BIN/gozargahd" 2>"$T/daemon4.log" & DP=$!; sleep 1.5

echo "== F. the proxy is dead while capture is on (the usual server incident)"
"$GZG" set kill-switch on >/dev/null
"$GZG" proxy add up socks5 10.0.0.2:10808 --id pup >/dev/null
"$GZG" rule add proxy:pup name=curl >/dev/null
sleep 0.5
via=$(curl -s -m 5 http://198.51.100.5/ | head -c 30); note "F0 rule -> proxy, proxy alive, the target sees: $via"
check "F0 control: with the proxy alive the target sees the PROXY's address" "$(echo "$via" | grep -c 'src=192.0.2.1')" 1
kill $SOCKS_PID 2>/dev/null; sleep 35      # two health probes (interval 30 s default) must notice
check "F1 proxy dead: inbound IPv4 TCP still works" "$(tcp4)" ok
check "F2 proxy dead: inbound ping still works" "$(ping4)" ok
direct_before=$(grep -c . "$LOGD/target.log" 2>/dev/null)
ec=$(curl -s -m 4 -o /dev/null -w "%{exitcode}" http://198.51.100.5/); note "F3 proxy dead: outbound curl exit code $ec"
check "F4 proxy dead: the connection FAILS (blocked), it is not sent directly" "$([ "$ec" != 0 ] && echo blocked)" blocked
direct_after=$(grep -c . "$LOGD/target.log" 2>/dev/null)
check "F5 ... and the target saw no new request at all" "$direct_after" "$direct_before"

echo "== G. the protection itself still works (negative controls: the fix must not have opened a leak)"
"$GZG" set kill-switch on >/dev/null; "$GZG" set ipv6 block >/dev/null; sleep 0.5
before=$(nft list chain inet gozargah guard | sed -n 's/.*packets \([0-9]*\) bytes [0-9]* drop comment "gzg-ks".*/\1/p')
$B ip addr add 198.51.100.5/32 dev lo 2>/dev/null
ping -c1 -W1 198.51.100.5 >/dev/null 2>&1; rc=$?
after=$(nft list chain inet gozargah guard | sed -n 's/.*packets \([0-9]*\) bytes [0-9]* drop comment "gzg-ks".*/\1/p')
check "G1 an OUTBOUND ping to the internet is still dropped by the kill switch" "$([ "$rc" != 0 ] && echo dropped)" dropped
check "G2 ... and the kill-switch counter saw it (positive proof the rule did it)" "$([ "${after:-0}" -gt "${before:-0}" ] && echo counted)" counted
ping -6 -c1 -W1 2001:db8:1::2 >/dev/null 2>&1; rc6=$?
check "G3 an OUTBOUND IPv6 ping is still rejected with ipv6=block" "$([ "$rc6" != 0 ] && echo rejected)" rejected
v6=$(nft list chain inet gozargah out6 | sed -n 's/.*packets \([0-9]*\) bytes [0-9]* reject.*/\1/p')
check "G4 ... and the ipv6 counter saw it" "$([ "${v6:-0}" -gt 0 ] && echo counted)" counted

"$GZG" disable >/dev/null; kill $DP $SRV 2>/dev/null
echo "== result: $fails failure(s)"; exit $fails
