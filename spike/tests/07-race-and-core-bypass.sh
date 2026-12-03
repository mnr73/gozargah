#!/bin/sh
SPK="$LAB_DIR/spike/gzg-spike/target/debug/gzg-spike"
T=${GZG_LOG_DIR:-/tmp}
cp "$(command -v curl)" "$T/singbox-core"
printf 'exe=*/singbox-core direct\nexe=*/curl proxy\ndefault block\n' > "$T/rules.txt"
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
ip rule add fwmark 0x4741 lookup 2380; ip route add local default dev lo table 2380
"$SPK" 7890 10.0.0.2:10808 "$T/rules.txt" 2>"$T/spike.log" & SP=$!; sleep 0.5
echo "== A. core-bypass by exe rule: a process named singbox-core (rule: direct) reaches the 'VPS' directly"
"$T/singbox-core" -s -m 5 http://198.51.100.5/
echo "== B. race: 300 short connections (parallel x20), rule=proxy"
seq 300 | xargs -P 20 -I{} curl -s -m 10 -o /dev/null http://198.51.100.5/
sleep 0.5
ok=$(grep -c 'exe=/usr/bin/curl .*=> PROXY (' "$T/spike.log"); unk=$(grep -c 'exe=<unknown>' "$T/spike.log")
echo "classified-as-curl: $ok   unknown: $unk   total log lines: $(grep -c 'GZG pid' "$T/spike.log")"
echo "== C. race with connections that close instantly (connect, send 1 byte, close at once) x200"
python3 - <<'PY'
import socket, threading
def one():
    try:
        s = socket.socket(); s.settimeout(3); s.connect(("198.51.100.5", 80)); s.send(b"x"); s.close()
    except Exception: pass
ts = [threading.Thread(target=one) for _ in range(200)]
[t.start() for t in ts]; [t.join() for t in ts]
PY
sleep 1
tot=$(grep -c 'GZG pid' "$T/spike.log"); unk=$(grep -c 'exe=<unknown>' "$T/spike.log")
echo "total decisions: $tot   unknown (process not found): $unk"
grep 'exe=<unknown>' "$T/spike.log" | head -2
kill $SP 2>/dev/null
