#!/bin/sh
# Container capture (EXPERIMENTAL): "containers" are network namespaces on bridges with Docker-like MASQUERADE + DNAT.
# Run via scripts/netns-lab.sh. Exit code = failures. Every claim has a control that is true with the feature OFF.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
G="$BIN/gzg"; rm -f "$GOZARGAH_CONFIG"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }

# ---- a Docker-like host: two bridges, MASQUERADE for both, a published port by DNAT
ip link add docker0 type bridge; ip addr add 172.17.0.1/16 dev docker0; ip link set docker0 up
ip link add br-a1b2c3 type bridge; ip addr add 172.19.0.1/16 dev br-a1b2c3; ip link set br-a1b2c3 up
# Waydroid keeps its own bridge (waydroid0, 192.168.240.1/24) and its own MASQUERADE: not a Docker name
ip link add waydroid0 type bridge; ip addr add 172.20.0.1/16 dev waydroid0; ip link set waydroid0 up
sysctl -qw net.ipv4.ip_forward=1
nft add table ip fake_docker
nft "add chain ip fake_docker post { type nat hook postrouting priority srcnat; }"
nft "add rule ip fake_docker post ip saddr 172.17.0.0/16 oifname != \"docker0\" masquerade"
nft "add rule ip fake_docker post ip saddr 172.19.0.0/16 oifname != \"br-a1b2c3\" masquerade"
nft "add rule ip fake_docker post ip saddr 172.20.0.0/16 oifname != \"waydroid0\" masquerade"
nft "add chain ip fake_docker dn { type nat hook prerouting priority dstnat; }"
nft "add rule ip fake_docker dn iifname != \"docker0\" tcp dport 9300 dnat to 172.17.0.5:9300"
mk() { # name ip bridge
    unshare -n sleep 100000 >/dev/null 2>&1 </dev/null & P=$!; sleep 0.3
    ip link add v$1 type veth peer name v$1-c; ip link set v$1 master $3; ip link set v$1 up; ip link set v$1-c netns $P
    nsenter -t $P -n sh -c "ip link set lo up; ip addr add $2/16 dev v$1-c; ip link set v$1-c up; ip route add default via ${2%.*}.1"
    eval "P_$1=$P"
}
mk a 172.17.0.5 docker0; mk b 172.17.0.6 docker0; mk c 172.19.0.5 br-a1b2c3
mk w 172.20.0.5 waydroid0
CA="nsenter -t $P_a -n"; CB="nsenter -t $P_b -n"; CC="nsenter -t $P_c -n"; CW="nsenter -t $P_w -n"
srv() { # <runner> <port> <text>
    $1 python3 -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',$2)); s.listen(5)
while True:
    c,_=s.accept(); c.sendall(b'$3'); c.close()" >/dev/null 2>&1 </dev/null &
    SRV_PIDS="$SRV_PIDS $!"
}
srv "$CB" 9100 hello-from-b; srv "" 9200 hello-from-host; srv "$CA" 9300 hello-published; sleep 0.6
rd() { $1 python3 -c "import socket; s=socket.create_connection(('$2',$3),3); print(s.recv(30).decode())" 2>&1 | tail -n1; }
src() { $1 curl -s -m 4 http://198.51.100.5/ | sed -n 's/^src=\([0-9.]*\).*/\1/p'; }
udp() { $1 python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b'ping',('198.51.100.5',9999))
try: print(s.recvfrom(100)[0].decode().split()[0].split(':')[0])
except Exception as e: print(type(e).__name__)" 2>&1 | tail -n1; }
$B python3 "$LAB_DIR/spike/lab/udp_target.py" 198.51.100.5 9999 5353 >/dev/null 2>&1 </dev/null &
SRV_PIDS="$SRV_PIDS $!"

"$BIN/gozargahd" 2>"$T/d.log" & DP=$!; sleep 0.8
"$G" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$G" dns ca "$CERTS/ca.pem" >/dev/null; "$G" dns route direct >/dev/null
"$G" proxy add lab socks5 10.0.0.2:10808 --id p1 >/dev/null
"$G" rule add proxy:p1 ip=198.51.100.5 >/dev/null
fake_before=$(nft list table ip fake_docker | md5sum)

echo "== 0. controls: capture ON but containers OFF (the default)"
"$G" enable >/dev/null
check "host is proxied" "$(curl -s -m 4 http://198.51.100.5/ | sed -n 's/^src=\([0-9.]*\).*/\1/p')" 192.0.2.1
check "a container is NOT proxied by default (goes out through NAT as the host's address)" "$(src "$CA")" 10.0.0.1
check "control: a Waydroid container is not proxied by default either (NAT address)" "$(src "$CW")" 10.0.0.1
check "no container chain exists" "$(nft list table inet gozargah | grep -cE 'chain (ctpre|ctdns|ctguard)')" 0
has "status does not claim container capture" "$($G --json status | python3 -c "import sys,json; print(json.load(sys.stdin)['features']['container_capture'])")" False

echo "== 1. turn it on"
"$G" set containers on >/dev/null; sleep 0.8
has "status says VERIFIED" "$($G status | sed -n 2p)" "VERIFIED"
check "feature read back from the firewall" "$($G --json status | python3 -c "import sys,json; f=json.load(sys.stdin)['features']; print(f['container_capture'])")" "True"
check "container a (docker0) is proxied" "$(src "$CA")" 192.0.2.1
check "container b (docker0) is proxied" "$(src "$CB")" 192.0.2.1
check "container c on a SECOND bridge (br-*) is proxied" "$(src "$CC")" 192.0.2.1
check "a Waydroid container (its own bridge, waydroid0) is proxied" "$(src "$CW")" 192.0.2.1
check "the host is still proxied" "$(curl -s -m 4 http://198.51.100.5/ | sed -n 's/^src=\([0-9.]*\).*/\1/p')" 192.0.2.1

echo "== 1b. containers are named, not 'unknown'"
# the relay accepts first and decides afterwards, so "connected" proves nothing: read the decision from the connection list
hit() { $CA python3 -c "
import socket
try:
    s=socket.create_connection(('198.51.100.5',$1),3); s.settimeout(2); s.recv(1)
except Exception: pass" >/dev/null 2>&1; sleep 0.4; "$G" conns --limit 60 | grep ":$1 " | head -n 1; }
"$G" rule add block name=docker-container port=8888 --priority=-10 >/dev/null
r=$(hit 8888); has "a name=docker-container rule BLOCKS the container's connection" "$r" "block"
has "and the row is named docker-container, not unknown" "$r" "docker-container"
"$G" rule add block unknown-process port=8889 --priority=-10 >/dev/null
r=$(hit 8889); case "$r" in *block*) echo "FAIL  an unknown-process rule still catches a container: $r"; fails=$((fails+1));; *) echo "PASS  an unknown-process rule no longer catches a container";; esac

echo "== 2. what must NOT be touched"
check "container -> container (same bridge)" "$(rd "$CA" 172.17.0.6 9100)" hello-from-b
check "container -> the host at the gateway address" "$(rd "$CA" 172.17.0.1 9200)" hello-from-host
check "a published port (docker -p, DNAT): a client reaches the container and the reply comes back" "$($B python3 -c "import socket; s=socket.create_connection(('10.0.0.1',9300),3); print(s.recv(30).decode())" 2>&1 | tail -n1)" hello-published
check "published port still works 10 times in a row (no race)" "$(for i in 1 2 3 4 5 6 7 8 9 10; do $B python3 -c "import socket; s=socket.create_connection(('10.0.0.1',9300),3); print(s.recv(30).decode())" 2>&1 | tail -n1; done | sort | uniq -c | tr -s ' ')" " 10 hello-published"

echo "== 3. UDP and DNS from a container (DNS is NOT encrypted for containers, it only follows the rules)"
check "UDP from a container is proxied (the target replies, from the proxy's address)" "$(udp "$CA")" "src=192.0.2.1"
check "DNS of a container to an external resolver goes through the proxy like other traffic (answered)" "$($CA dig +time=4 +tries=1 +short @198.51.100.5 other.test 2>&1 | head -n1)" 198.51.100.5

echo "== 4. the daemon dies (SIGKILL): the rules stay, containers must be CUT OFF, not leak"
kill -9 $DP; sleep 0.6
check "control: the host is cut off (existing behaviour needs the kill switch; here it has no listener)" "$(curl -s -m 3 http://198.51.100.5/ | sed -n 's/^src=\([0-9.]*\).*/\1/p')" ""
check "container a is cut off, NOT sent directly" "$(src "$CA")" ""
check "container c (other bridge) is cut off too" "$(src "$CC")" ""
check "container -> container still works (not our business)" "$(rd "$CA" 172.17.0.6 9100)" hello-from-b
check "container -> the host still works (an admin can still reach services)" "$(rd "$CA" 172.17.0.1 9200)" hello-from-host
check "a published port still works while the daemon is dead (you can still reach your service)" "$($B python3 -c "import socket; s=socket.create_connection(('10.0.0.1',9300),3); print(s.recv(30).decode())" 2>&1 | tail -n1)" hello-published
n=$(nft list chain inet gozargah ctpre | sed -n 's/.*counter packets \([0-9]*\) .*/\1/p'); [ "${n:-0}" -gt 0 ] && echo "PASS  the capture rule saw the container packets ($n)" || { echo "FAIL  ctpre counter is 0"; fails=$((fails+1)); }

echo "== 5. the daemon comes back (what systemd does)"
"$BIN/gozargahd" 2>>"$T/d.log" & DP=$!; sleep 1.8
check "container a is proxied again" "$(src "$CA")" 192.0.2.1
check "status VERIFIED again" "$($G status | sed -n 2p | grep -c VERIFIED)" 1

echo "== 6. turn it OFF again: containers go back to normal, the chains are gone"
"$G" set containers off >/dev/null; sleep 0.8
check "no container chain left" "$(nft list table inet gozargah | grep -cE 'chain (ctpre|ctdns|ctguard)')" 0
check "container a is no longer touched (NAT as before)" "$(src "$CA")" 10.0.0.1

echo "== 7. a damaged ruleset is noticed (verify): delete our container chain by hand"
"$G" set containers on >/dev/null; sleep 0.8
nft delete chain inet gozargah ctpre 2>/dev/null
sleep 1; "$G" status >/dev/null 2>&1
out=$("$G" --json status | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['security']['state'], d['features']['container_capture'])")
echo "  state after tampering: $out"
case "$out" in "ok True"*) echo "PASS  it healed itself (the capture chain is back)";; "degraded False"*) echo "PASS  it reports degraded and does NOT claim container capture is on";; *) echo "FAIL  tampering went unnoticed: $out"; fails=$((fails+1));; esac

echo "== 8. the emergency reset removes the chains too, and touches nothing foreign"
"$G" set containers on >/dev/null; sleep 0.5
bash "$LAB_DIR/scripts/panic-reset.sh" >/dev/null 2>&1
check "our table is gone" "$(nft list tables | grep -c gozargah)" 0
check "foreign (docker-like) tables are byte-identical" "$(nft list table ip fake_docker | md5sum)" "$fake_before"
check "container a reaches the internet normally again (direct NAT)" "$(src "$CA")" 10.0.0.1

kill $DP $SRV_PIDS $P_a $P_b $P_c 2>/dev/null
echo "== result: $fails failure(s)"; exit $fails
