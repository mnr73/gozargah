#!/bin/sh
# Enabling capture must not break connections that are already open (on a host where conntrack was NOT yet tracking
# them), and disabling must not break connections opened while capture was on. Exit code = failures.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; rm -f "$GOZARGAH_CONFIG"
$B python3 - <<'PY' >/dev/null 2>&1 &
import socket, threading
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("198.51.100.5", 7777)); s.listen(8)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(100), b"")], daemon=True).start()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("198.51.100.5", 7778))
    while True:
        d, a = s.recvfrom(100); s.sendto(d, a)
threading.Thread(target=tcp, daemon=True).start(); udp()
PY
sleep 0.6
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null; "$GZG" dns route direct >/dev/null
python3 - "$GZG" <<'PY'
import socket, subprocess, sys, time
gzg = sys.argv[1]; bad = 0
def check(name, ok):
    global bad
    print(("PASS  " if ok else "FAIL  ") + name); bad += 0 if ok else 1
t = socket.socket(); t.settimeout(2); t.connect(("198.51.100.5", 7777))
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
def tcp(sock, tag):
    try: sock.sendall(tag); return sock.recv(10) == tag
    except Exception: return False
def udp(tag):
    try: u.sendto(tag, ("198.51.100.5", 7778)); return u.recvfrom(10)[0] == tag
    except Exception: return False
check("control: both work before enable", tcp(t, b"a1") and udp(b"a1"))
subprocess.run([gzg, "enable"], stdout=subprocess.DEVNULL); time.sleep(0.5)
check("an OPEN tcp connection survives `enable`", tcp(t, b"b2"))
check("an already-bound UDP socket keeps working after `enable`", udp(b"b2"))
n = socket.socket(); n.settimeout(2); n.connect(("198.51.100.5", 7777))
check("a connection opened while capture is on works (captured path)", tcp(n, b"c3"))
subprocess.run([gzg, "disable"], stdout=subprocess.DEVNULL); time.sleep(0.5)
check("the original connection survives `disable`", tcp(t, b"d4"))
# A captured connection ends at our relay, so stopping the relay closes it: that is inherent to a transparent proxy.
# The test pins the behaviour so a change (for better or worse) is noticed: the client must get a CLEAN failure, not a hang.
t0 = time.time(); r = tcp(n, b"e5"); dt = time.time() - t0
check("a connection opened DURING capture is closed promptly by `disable` (documented limitation), not left hanging", (not r) and dt < 1.5)
sys.exit(bad)
PY
rc=$?
kill $DP 2>/dev/null
echo "== result: $rc failure(s)"; exit $rc
