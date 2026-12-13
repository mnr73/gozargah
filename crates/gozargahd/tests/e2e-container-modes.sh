#!/bin/sh
# Container capture, the two modes (EXPERIMENTAL): tproxy (TCP + UDP) and redirect (TCP only).
# Run via scripts/netns-lab.sh. Exit code = failures. Every claim has a control that is true with the feature OFF.
# The lab cannot load br_netfilter, so the kernel fact is simulated through GOZARGAH_BRIDGE_NF_FILE (a file the daemon
# reads instead of /proc/sys/net/bridge/bridge-nf-call-iptables). The REAL kernel behaviour is proven in the VM
# (see docs), not here: this suite proves what WE do with that fact.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock" GOZARGAH_BRIDGE_NF_FILE="$T/bridge-nf"
G="$BIN/gzg"; rm -f "$GOZARGAH_CONFIG"; fails=0; echo 0 > "$T/bridge-nf"
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }
hasnt() { case "$2" in *"$3"*) echo "FAIL  $1  (found [$3])"; fails=$((fails+1));; *) echo "PASS  $1";; esac; }

ip link add docker0 type bridge; ip addr add 172.17.0.1/16 dev docker0; ip link set docker0 up
sysctl -qw net.ipv4.ip_forward=1
nft add table ip fake_docker
nft "add chain ip fake_docker post { type nat hook postrouting priority srcnat; }"
nft "add rule ip fake_docker post ip saddr 172.17.0.0/16 oifname != \"docker0\" masquerade"
unshare -n sleep 100000 >/dev/null 2>&1 </dev/null & P=$!; sleep 0.3
ip link add va type veth peer name va-c; ip link set va master docker0; ip link set va up; ip link set va-c netns $P
nsenter -t $P -n sh -c "ip link set lo up; ip addr add 172.17.0.5/16 dev va-c; ip link set va-c up; ip route add default via 172.17.0.1"
CA="nsenter -t $P -n"
src()  { $CA curl -s -m 4 http://198.51.100.5/ | sed -n 's/^src=\([0-9.]*\).*/\1/p'; }
udp()  { $CA python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b'ping',('198.51.100.5',9999))
try: print(s.recvfrom(100)[0].decode().split()[0].split(':')[0])
except Exception as e: print(type(e).__name__)" 2>&1 | tail -n1; }
st()   { "$G" --json status | python3 -c "import sys,json; d=json.load(sys.stdin); $1"; }
hit()  { $CA python3 -c "
import socket
try:
    s=socket.create_connection(('198.51.100.5',$1),3); s.settimeout(2); s.recv(1)
except Exception: pass" >/dev/null 2>&1; sleep 0.4; "$G" conns --limit 60 | grep ":$1 " | head -n 1; }
$B python3 "$LAB_DIR/spike/lab/udp_target.py" 198.51.100.5 9999 5353 >/dev/null 2>&1 </dev/null &
SRV="$!"
python3 -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',9200)); s.listen(5)
while True:
    c,_=s.accept(); c.sendall(b'hello-from-host'); c.close()" >/dev/null 2>&1 </dev/null &
SRV="$SRV $!"; sleep 0.4

"$BIN/gozargahd" 2>"$T/d.log" </dev/null & DP=$!; sleep 0.8
"$G" proxy add lab socks5 10.0.0.2:10808 --id p1 >/dev/null
"$G" rule add proxy:p1 ip=198.51.100.5 >/dev/null
"$G" enable >/dev/null

echo "== 0. controls: container capture OFF"
check "a container goes out through NAT (the host address)" "$(src)" 10.0.0.1
check "the default mode is tproxy" "$(st "print(d['container_mode'])")" tproxy

echo "== 1. TPROXY mode, bridge filtering OFF (the lab default): as before"
"$G" set containers on >/dev/null; sleep 0.8
check "no problem is reported" "$(st "print(d['container_problem'])")" None
check "TCP of the container is proxied" "$(src)" 192.0.2.1
check "UDP of the container is proxied" "$(udp)" "src=192.0.2.1"
check "the firewall holds the TPROXY rule" "$(nft list table inet gozargah | grep -c 'chain ctpre')" 1
check "status says it is the TPROXY rule, not redirect" "$(st "print(d['features']['container_redirect'])")" False

echo "== 2. TPROXY mode, bridge filtering ON: the rule that cannot work must NOT be installed, and we say so"
echo 1 > "$T/bridge-nf"; "$G" set containers off >/dev/null; "$G" set containers on >/dev/null; sleep 0.8
check "NO container rule in the firewall" "$(nft list table inet gozargah | grep -cE 'chain (ctpre|ctnat)')" 0
check "status does not claim container capture" "$(st "print(d['features']['container_capture'])")" False
p=$(st "print(d['container_problem'])")
has "the problem names the cause" "$p" "bridge-nf-call-iptables"
has "the problem tells what to do" "$p" "redirect mode"
has "the problem says UDP is not covered by redirect" "$p" "UDP"
has "the CLI status prints it" "$("$G" status)" "containers: NOT CAPTURED"
check "the container is NOT silently proxied (it goes out through NAT, as with the feature off)" "$(src)" 10.0.0.1
check "the host is still captured (only containers are affected)" "$(curl -s -m 4 http://198.51.100.5/ | sed -n 's/^src=\([0-9.]*\).*/\1/p')" 192.0.2.1
check "overall security is still VERIFIED (the container rule was never promised)" "$("$G" status | sed -n 2p | grep -c VERIFIED)" 1

echo "== 3. REDIRECT mode, bridge filtering ON (the case that failed on the server)"
"$G" set container-mode redirect >/dev/null; sleep 0.8
check "the TPROXY rule is gone and the redirect rule is in" "$(nft list table inet gozargah | grep -cE 'chain ctnat')" 1
check "no TPROXY rule" "$(nft list table inet gozargah | grep -c 'chain ctpre')" 0
check "no problem is reported" "$(st "print(d['container_problem'])")" None
check "the firewall rule is read back as container capture" "$(st "print(d['features']['container_capture'])")" True
check "and as the redirect kind" "$(st "print(d['features']['container_redirect'])")" True
has "the CLI says TCP only" "$("$G" status)" "TCP only"
check "TCP of the container is proxied" "$(src)" 192.0.2.1
"$G" rule add block name=docker-container port=8888 --priority=-10 >/dev/null
r=$(hit 8888)
has "a name=docker-container rule BLOCKS a redirected connection" "$r" "block"
has "and the row is named docker-container, with the REAL destination port" "$r" "docker-container"
check "the row shows the destination the container asked for, not our own address" "$("$G" conns --limit 60 | grep ':8888 ' | head -n 1 | grep -c '198.51.100.5')" 1

echo "== 4. what redirect does NOT do: UDP is not captured, and we said so"
check "UDP of the container leaves through NAT, NOT through the proxy (stated limit)" "$(udp)" "src=10.0.0.1"

echo "== 5. what must stay untouched in redirect mode"
check "the host is still proxied" "$(curl -s -m 4 http://198.51.100.5/ | sed -n 's/^src=\([0-9.]*\).*/\1/p')" 192.0.2.1
check "container -> the host at the gateway still works" "$($CA python3 -c "import socket; s=socket.create_connection(('172.17.0.1',9200),3); print(s.recv(30).decode())" 2>&1 | tail -n1)" hello-from-host

echo "== 6. the daemon dies (SIGKILL): the container must be cut off for TCP, NOT sent directly"
kill -9 $DP; sleep 0.6
check "the container's TCP does not leave directly" "$(src)" ""
echo "== 7. the daemon comes back"
"$BIN/gozargahd" 2>>"$T/d.log" </dev/null & DP=$!; sleep 1.8
check "the container is proxied again" "$(src)" 192.0.2.1

echo "== 8. the machine changes under us: bridge filtering is switched OFF again -> back to a working TPROXY choice"
"$G" set container-mode tproxy >/dev/null; sleep 0.5
echo 0 > "$T/bridge-nf"; "$G" disable >/dev/null; "$G" enable >/dev/null; sleep 0.8
check "TPROXY rule is installed again" "$(nft list table inet gozargah | grep -c 'chain ctpre')" 1
check "no problem" "$(st "print(d['container_problem'])")" None
check "container TCP proxied" "$(src)" 192.0.2.1

echo "== 9. the facts change WHILE running (Docker started later and loaded br_netfilter): the periodic check re-applies"
echo 1 > "$T/bridge-nf"; sleep 7
check "the TPROXY rule that cannot work was removed by itself" "$(nft list table inet gozargah | grep -c 'chain ctpre')" 0
has "and the problem is reported" "$(st "print(d['container_problem'])")" "bridge-nf-call-iptables"

echo "== 10. turn it all off and reset: nothing of ours is left, foreign tables untouched"
fake=$(nft list table ip fake_docker | md5sum)
"$G" set containers off >/dev/null
check "container problem is gone with the feature off" "$(st "print(d['container_problem'])")" None
bash "$LAB_DIR/scripts/panic-reset.sh" >/dev/null 2>&1
check "our table is gone" "$(nft list tables | grep -c gozargah)" 0
check "foreign table unchanged" "$(nft list table ip fake_docker | md5sum)" "$fake"
check "container reaches the internet normally again" "$(src)" 10.0.0.1

kill $DP $P $SRV 2>/dev/null
echo "== result: $fails failure(s)"; exit $fails
