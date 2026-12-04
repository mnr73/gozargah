#!/bin/sh
# The scenario from real use: a profile whose default action is BLOCK, a "browser" that opens many connections, and
# rules made from the blocked connections. Which rules really unblock the next connection?
# Run: scripts/netns-lab.sh crates/gozargahd/tests/e2e-blockprofile.sh
BIN="$LAB_DIR/target/debug"
T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock" GOZARGAH_API_SOCKET="$T/api.sock"
GZG="$BIN/gzg"; fails=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fails=$((fails+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1  (got [$2] want [$3])"; fi; }
rm -f "$GOZARGAH_CONFIG" "$GOZARGAH_SOCKET" "$GOZARGAH_API_SOCKET"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!
sleep 0.8
mkdir -p "$T/bin"; cp "$(command -v curl)" "$T/bin/browser"
"$GZG" proxy add lab socks5 10.0.0.2:10808 --id lab >/dev/null
"$GZG" profile add Strict --default block >/dev/null
SID=$("$GZG" --json config | python3 -c "import sys,json;print([p['id'] for p in json.load(sys.stdin)['profiles'] if p['name']=='Strict'][0])")
"$GZG" profile use "$SID" >/dev/null
case "$("$GZG" status)" in *"profile: Strict"*) echo "PASS  the Strict profile (default block) is active";; *) echo "FAIL  Strict is not active"; fails=$((fails+1));; esac
"$GZG" enable >/dev/null

# fetch <name>: the name is resolved through the system resolver (our DoH-less internal one is not set up here, so the lab
# DNS answers), like a browser does; prints proxy / direct / blocked from what the lab target answers.
#   src=192.0.2.1 is the proxy exit, src=10.0.0.1 the direct path
fetch() { r=$("$T/bin/browser" -s -m 4 --resolve "$1:80:198.51.100.5" "http://$1/" 2>/dev/null)
  case "$r" in *src=192.0.2.1*) echo proxy;; *src=10.0.0.1*) echo direct;; *) echo blocked;; esac; }
last_conn() { "$GZG" --json conns --limit 1 | python3 -c "import sys,json;print(json.load(sys.stdin)[0]['id'])"; }

echo "== 0. default block"
check "first connection is blocked" "$(fetch a1.leak.test)" "blocked"
c1=$(last_conn)
out=$("$GZG" why "$c1" 2>&1); case "$out" in *"default"*) ok "why says: the profile default applied";; *) bad "why: $out";; esac

echo "== 1. a rule on the application and the DOMAIN of that connection (what the UI builds by default)"
curl -s -m 5 --unix-socket "$T/api.sock" -X POST -H 'content-type: application/json' \
  -d '{"action":{"type":"proxy","proxy_id":"lab"},"match_on":["app","domain"]}' http://x/api/v1/rules/from-connection/$c1 >/dev/null
"$GZG" rule list | tail -n 1
check "same connection again -> proxy" "$(fetch a1.leak.test)" "proxy"
check "ANOTHER name on the same address (a2.leak.test) -> still blocked (the rule names a1 only)" "$(fetch a2.leak.test)" "blocked"

echo "== 2. a rule on the application and the ADDRESS"
c2=$(last_conn)
curl -s -m 5 --unix-socket "$T/api.sock" -X POST -H 'content-type: application/json' \
  -d '{"action":{"type":"proxy","proxy_id":"lab"},"match_on":["app","ip"]}' http://x/api/v1/rules/from-connection/$c2 >/dev/null
"$GZG" rule list | tail -n 1
check "a3.leak.test (same address, new name) -> proxy" "$(fetch a3.leak.test)" "proxy"

echo "== 3. (first remove the two earlier rules, so only the sub-domain rule decides)"
for id in $("$GZG" --json rule list | python3 -c "import sys,json;print(' '.join(r['id'] for r in json.load(sys.stdin)['rules']))" 2>/dev/null); do "$GZG" rule rm "$id" >/dev/null; done
check "no rules left" "$("$GZG" --json rule list | python3 -c "import sys,json;print(len(json.load(sys.stdin)['rules']))")" "0"
echo "== 3. ONE click on 'domain and its sub-domains' covers every random name (the browserleaks case)"
c3=$(last_conn)
check "the blocked connection has a recorded NAME (so a domain rule is possible)" "$("$GZG" --json conns --limit 1 | python3 -c "import sys,json;print(bool(json.load(sys.stdin)[0].get('dst_domain')))")" "True"
curl -s -m 5 --unix-socket "$T/api.sock" -X POST -H 'content-type: application/json' \
  -d '{"action":{"type":"proxy","proxy_id":"lab"},"match_on":["app","suffix"]}' http://x/api/v1/rules/from-connection/$c3 >/dev/null
"$GZG" rule list | tail -n 1
for i in 1 2 3 4 5; do check "rand$i.dns$i.leak.test (a name never seen before) -> proxy" "$(fetch rand$i.dns$i.leak.test)" "proxy"; done
check "an unrelated name stays blocked" "$(fetch other.unrelated.example)" "blocked"

echo "== 3b. a name that was never recorded cannot become a domain rule: the API says so instead of making an IP rule"
code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' --unix-socket "$T/api.sock" -X POST -H 'content-type: application/json' \
  -d '{"action":{"type":"block"},"match_on":["domain"]}' http://x/api/v1/rules/from-connection/999999)
check "unknown connection -> 404, not a silent rule" "$code" "404"

echo "== 4. what the monitor shows for a blocked connection"
fetch zzz.unknown.test >/dev/null
"$GZG" --json conns --limit 1 | python3 -c "
import sys,json
c=json.load(sys.stdin)[0]
print('      last blocked: domain=%r ip=%s action=%s rule=%s error=%r' % (c.get('dst_domain'), c['dst_ip'], c['action']['type'], c.get('rule_id'), c.get('error')))"
kill -TERM $DP; sleep 0.5
echo "== result: $fails failure(s)"
exit $fails
