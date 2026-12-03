#!/bin/sh
# Bypass list: a process on the list is never routed through the proxy (loop prevention for the proxy core),
# even when a catch-all rule says proxy. Everyone else still follows the rules.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
cp "$(command -v curl)" "$T/fake-singbox"; cp "$(command -v curl)" "$T/appcurl"
rm -f "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
"$GZG" proxy add lab socks5 10.0.0.2:10808 --id lab >/dev/null
"$GZG" rule add proxy:lab >/dev/null          # catch-all: everything via proxy
"$GZG" enable >/dev/null
check "before bypass: fake core is proxied" "$("$T/fake-singbox" -s -m 5 http://198.51.100.5/)" "src=192.0.2.1 dst=198.51.100.5:80"
"$GZG" bypass "*/fake-singbox" >/dev/null
check "after bypass: fake core goes direct" "$("$T/fake-singbox" -s -m 5 http://198.51.100.5/)" "src=10.0.0.1 dst=198.51.100.5:80"
check "other app still proxied" "$("$T/appcurl" -s -m 5 http://198.51.100.5/)" "src=192.0.2.1 dst=198.51.100.5:80"
"$GZG" why "$("$GZG" --json conns --limit 50 | python3 -c "import sys,json;print([c['id'] for c in json.load(sys.stdin) if (c['exe'] or '').endswith('fake-singbox') and c['action']['type']=='direct'][0])")" | grep -q "bypass list" && echo "PASS  why explains the bypass" || { echo "FAIL  why explains the bypass"; fails=$((fails+1)); }
"$GZG" disable >/dev/null; kill $DP 2>/dev/null
echo "== result: $fails failure(s)"; exit $fails
