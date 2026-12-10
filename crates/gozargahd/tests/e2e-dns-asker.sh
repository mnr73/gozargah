#!/bin/sh
# Who asked? The DNS listener must recognise the program behind a redirected query, for every way a program can ask.
# The proxy core is on the bypass list BY NAME, so a query it makes that is not recognised is treated like any other
# program's and goes through DoH (which needs the very proxy that is waiting for this answer).
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
G="$BIN/gzg"; rm -f "$GOZARGAH_CONFIG"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }

# a program NAMED sing-box (a copy of the interpreter keeps working with PYTHONHOME set)
mkdir -p "$T/bin"; REAL=$(readlink -f "$(command -v python3)"); cp "$REAL" "$T/bin/sing-box"
export PYTHONHOME="$("$REAL" -c 'import sys; print(sys.base_prefix)')"
SB="$T/bin/sing-box"
printf "nameserver 198.51.100.5\n" > "$T/resolv.conf"
"$BIN/gozargahd" 2>"$T/d.log" </dev/null & DP=$!; sleep 0.8
"$G" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$G" dns ca "$CERTS/ca.pem" >/dev/null; "$G" dns route direct >/dev/null
"$G" proxy add lab socks5 10.0.0.2:10808 --id p1 >/dev/null
"$G" rule add proxy:p1 ip=198.51.100.5 >/dev/null
"$G" bypass "$SB" >/dev/null
"$G" dns scope all >/dev/null
"$G" enable >/dev/null; sleep 0.5

# one lookup from the sing-box-named program, then the "source" column the daemon logged for that name
ask() { # <name> <python code that sends the query using q()>
    "$SB" - >/dev/null 2>&1 <<PY
import socket,struct
def q(name):
    h=struct.pack('>HHHHHH',0x1234,0x0100,1,0,0,0)
    return h+b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+b'\x00'+struct.pack('>HH',1,1)
$2
PY
    sleep 0.4
    "$G" dns log --limit 10 | grep "^$1" | head -n 1
}
src_of() { echo "$1" | awk '{print $3}'; }
app_of() { echo "$1" | awk '{print $NF}'; }

echo "== the bypass-listed program is recognised however it asks (so its lookups stay in clear text, not DoH)"
L=$(ask connected.test "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(8); s.connect(('9.9.9.9',53)); s.send(q('connected.test')); s.recv(512)")
check "connected UDP (what Go's resolver does): answered directly" "$(src_of "$L")" "direct"
check "connected UDP: the asker is named" "$(app_of "$L")" "sing-box"
L=$(ask unconn.test "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(8); s.sendto(q('unconn.test'),('9.9.9.9',53)); s.recvfrom(512)")
check "unconnected UDP (sendto): answered directly" "$(src_of "$L")" "direct"
L=$(ask tcp.test "s=socket.create_connection(('198.51.100.5',53),8); m=q('tcp.test'); s.sendall(struct.pack('>H',len(m))+m); s.recv(512)")
check "TCP: answered directly" "$(src_of "$L")" "direct"

echo "== negative control: the same query from a program that is NOT on the bypass list still goes through DoH"
"$G" bypass >/dev/null
L=$(ask connected.test "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(8); s.connect(('9.9.9.9',53)); s.send(q('connected.test')); s.recv(512)")
check "not bypass-listed: encrypted (doh or cache), never direct" "$(src_of "$L" | grep -cE '^(doh|cache)$')" "1"

kill $DP 2>/dev/null; "$G" disable >/dev/null 2>&1
echo "== result: $fails failure(s)"; exit $fails
