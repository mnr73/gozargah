#!/bin/sh
# INBOUND connections to services on this machine (ssh, a web server, a docker-published port) must keep working
# while capture is on: our output chain sees the REPLY packets and must not capture them. Exit code = failures.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; rm -f "$GOZARGAH_CONFIG"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
cat > "$T/inbound_srv.py" <<'PY'
import socket, threading
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 9000)); s.listen(8)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(100), b"")], daemon=True).start()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 9001))
    while True:
        d, a = s.recvfrom(100); s.sendto(d, a)
threading.Thread(target=tcp, daemon=True).start(); udp()
PY
python3 "$T/inbound_srv.py" & SRV=$!
cat > "$T/inbound_cli.py" <<'PY'
import socket, sys
kind = sys.argv[1]
try:
    if kind == "tcp":
        s = socket.socket(); s.settimeout(3); s.connect(("10.0.0.1", 9000)); s.sendall(b"hi"); print("ok" if s.recv(10) == b"hi" else "bad")
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b"hi", ("10.0.0.1", 9001)); print("ok" if s.recvfrom(10)[0] == b"hi" else "bad")
except Exception as e: print(type(e).__name__)
PY
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null; "$GZG" dns route direct >/dev/null
"$GZG" set lan-bypass off >/dev/null     # worst case: even the LAN is not exempt
check "control: inbound TCP works with capture off" "$($B python3 "$T/inbound_cli.py" tcp)" "ok"
check "control: inbound UDP works with capture off" "$($B python3 "$T/inbound_cli.py" udp)" "ok"
"$GZG" enable >/dev/null
check "inbound TCP works while capture is ON" "$($B python3 "$T/inbound_cli.py" tcp)" "ok"
check "inbound UDP works while capture is ON" "$($B python3 "$T/inbound_cli.py" udp)" "ok"
echo "   (the same, ten times, so a one-in-ten race would show)"
bad=0; for i in 1 2 3 4 5 6 7 8 9 10; do [ "$($B python3 "$T/inbound_cli.py" tcp)" = ok ] || bad=$((bad+1)); [ "$($B python3 "$T/inbound_cli.py" udp)" = ok ] || bad=$((bad+1)); done
check "20 inbound exchanges, none failed" "$bad" "0"
out=$("$GZG" conns --limit 30); case "$out" in *9000*|*9001*) echo "FAIL  replies of inbound connections must not appear as captured connections"; fails=$((fails+1));; *) echo "PASS  replies of inbound connections were not captured (none in the connection table)";; esac
"$GZG" disable >/dev/null; kill $DP $SRV 2>/dev/null
echo "== result: $fails failure(s)"; exit $fails
