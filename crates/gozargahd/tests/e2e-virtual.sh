#!/bin/sh
# Virtual profiles and bulk import, end to end with real connections in the lab.
#   1. paste a list -> one rule per line, a bad line rejects the whole paste
#   2. a virtual profile "Abroad" -> proxy A; rules (from the paste) point at it
#   3. ONE command repoints it to proxy B and the SAME rules now exit through B (different exit address)
#   4. repoint to direct and block; a dead proxy behind it blocks, never goes direct
#   5. the guards: it cannot be deleted while rules use it; a loop is refused
# Run: scripts/netns-lab.sh crates/gozargahd/tests/e2e-virtual.sh
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
GZG="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }
hasnt() { case "$2" in *"$3"*) echo "FAIL  $1  (found [$3] in [$2])"; fails=$((fails+1));; *) echo "PASS  $1";; esac; }
fetch() { curl -s -m 5 "$@" 2>/dev/null; }
# the lab has no DNS for these names (its resolv.conf is deliberately unreachable): connect to the right address and
# let the daemon learn the NAME from the Host header, exactly like a program with its own resolver
site() { fetch --resolve "$1:80:$2" "http://$1/"; }

rm -f "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
# a SECOND upstream whose exit address differs (192.0.2.9), next to the lab's first one (192.0.2.1)
$B ip addr add 192.0.2.9/32 dev lo
$B python3 "$LAB_DIR/spike/lab/socks5_server.py" 10.0.0.2 10809 192.0.2.9 >"$T/socks2.log" 2>&1 & S2=$!
sleep 0.5
"$GZG" proxy add one socks5 10.0.0.2:10808 --id p1 >/dev/null
"$GZG" proxy add two socks5 10.0.0.2:10809 --id p2 >/dev/null
"$GZG" enable >/dev/null

echo "== 0. the lab has two proxies with different exit addresses (positive control)"
check "via proxy one the target sees 192.0.2.1" "$(fetch -x socks5h://10.0.0.2:10808 http://198.51.100.5/)" "src=192.0.2.1 dst=198.51.100.5:80"
check "via proxy two the target sees 192.0.2.9" "$(fetch -x socks5h://10.0.0.2:10809 http://198.51.100.5/)" "src=192.0.2.9 dst=198.51.100.5:80"
check "direct the target sees 10.0.0.1" "$(fetch http://198.51.100.5/)" "src=10.0.0.1 dst=198.51.100.5:80"

echo "== 1. a pasted list becomes rules; one bad line rejects everything"
cat > "$T/list.txt" <<'EOF'
# sites that must use the abroad proxy
other.test
*.app.test
EOF
bad=$("$GZG" rule import profile:abroad --file "$T/list.txt" --dry-run 2>&1)
has "a link to a profile that does not exist yet is refused" "$bad" "unknown profile"
check "nothing was added by the failed attempt" "$("$GZG" --json rule list | python3 -c "import sys,json;print(len(json.load(sys.stdin)['rules']))")" "0"

echo "== 2. a virtual profile, then the same paste points at it"
out=$("$GZG" profile virtual Abroad --to proxy:p1); has "virtual profile created" "$out" "added virtual profile"
vid=$("$GZG" --json profile list | python3 -c "import sys,json;print([p['id'] for p in json.load(sys.stdin)['profiles'] if p['kind']=='virtual'][0])")
out=$("$GZG" rule import "profile:$vid" --file "$T/list.txt" --group abroad-sites); has "the list was imported" "$out" "added 2 rule(s)"
out=$("$GZG" profile list); has "the list shows what uses the virtual profile" "$out" "2 rule(s) use it"
check "other.test goes out through proxy ONE" "$(site other.test 198.51.100.5)" "src=192.0.2.1 dst=198.51.100.5:80"
check "app.test (a *.app.test rule) goes out through proxy ONE" "$(site app.test 198.51.100.6)" "src=192.0.2.1 dst=198.51.100.6:80"
check "an unrelated address stays direct (default action)" "$(fetch http://198.51.100.7/)" "src=10.0.0.1 dst=198.51.100.7:80"

echo "== 3. ONE command repoints it: the SAME two rules now use proxy TWO"
before=$("$GZG" --json rule list | python3 -c "import sys,json;print(json.dumps(sorted((r['id'],json.dumps(r['action'])) for r in json.load(sys.stdin)['rules'])))")
"$GZG" profile point "$vid" proxy:p2 >/dev/null
after=$("$GZG" --json rule list | python3 -c "import sys,json;print(json.dumps(sorted((r['id'],json.dumps(r['action'])) for r in json.load(sys.stdin)['rules'])))")
check "the rules themselves were not touched" "$before" "$after"
check "other.test now exits through proxy TWO" "$(site other.test 198.51.100.5)" "src=192.0.2.9 dst=198.51.100.5:80"
check "app.test now exits through proxy TWO" "$(site app.test 198.51.100.6)" "src=192.0.2.9 dst=198.51.100.6:80"
check "the unrelated address is still direct" "$(fetch http://198.51.100.7/)" "src=10.0.0.1 dst=198.51.100.7:80"
id=$("$GZG" --json conns --limit 10 | python3 -c "import sys,json;print([c['id'] for c in json.load(sys.stdin) if c['dst_domain']=='other.test'][0])")
out=$("$GZG" why "$id" 2>&1); has "why names the user's own rule and the profile hop" "$out" "continuing with the rules of profile"

echo "== 4. direct, block, and a dead proxy"
"$GZG" profile point "$vid" direct >/dev/null
check "pointed at direct: other.test goes direct" "$(site other.test 198.51.100.5)" "src=10.0.0.1 dst=198.51.100.5:80"
"$GZG" profile point "$vid" block >/dev/null
check "pointed at block: other.test is refused (empty reply)" "$(site other.test 198.51.100.5)" ""
"$GZG" profile point "$vid" proxy:p2 >/dev/null
kill $S2; sleep 0.4
for i in 1 2 3; do "$GZG" proxy test p2 >/dev/null 2>&1; done; sleep 1
check "the proxy behind it died: BLOCKED, not direct" "$(site other.test 198.51.100.5)" ""
# it must not have fallen back to direct: a direct connection would have ANSWERED (src=10.0.0.1), so an empty reply
# is the proof, and the positive control right below shows that a direct answer is visible when it happens
dead=$(site other.test 198.51.100.5)
check "while the proxy is dead the request got NO answer (a direct fallback would have answered)" "$dead" ""
"$GZG" profile point "$vid" direct >/dev/null
check "positive control: pointed at direct, the same request DOES answer, from 10.0.0.1" "$(site other.test 198.51.100.5)" "src=10.0.0.1 dst=198.51.100.5:80"
"$GZG" profile point "$vid" proxy:p2 >/dev/null
"$GZG" profile point "$vid" proxy:p1 >/dev/null
check "one command later it works again through the healthy proxy" "$(site other.test 198.51.100.5)" "src=192.0.2.1 dst=198.51.100.5:80"

echo "== 5. guards"
out=$("$GZG" profile rm "$vid" 2>&1); has "cannot delete a virtual profile that rules use" "$out" "2 rule(s)"
normal=$("$GZG" --json profile list | python3 -c "import sys,json;print([p['id'] for p in json.load(sys.stdin)['profiles'] if p['kind']=='normal'][0])")
out=$("$GZG" profile point "$normal" direct 2>&1); has "only a virtual profile can be repointed" "$out" "not a virtual profile"
out=$("$GZG" profile point "$vid" "profile:$vid" 2>&1); has "a virtual profile cannot point at a profile" "$out" "proxy, direct or block"
out=$("$GZG" rule import direct --dry-run 2>&1 <<'EOF'
good.test
bad name.test
10.0.0.0/99
EOF
); has "a bad paste names the bad lines" "$out" "line 2"
has "and says nothing was added" "$out" "nothing was added"
n1=$("$GZG" --json rule list | python3 -c "import sys,json;print(len(json.load(sys.stdin)['rules']))")
printf 'ok.test\n10.0.0.0/99\n' | "$GZG" rule import direct >/dev/null 2>&1
check "the failed paste added no rule at all" "$("$GZG" --json rule list | python3 -c "import sys,json;print(len(json.load(sys.stdin)['rules']))")" "$n1"

echo "== 6. 1500 pasted lines"
python3 -c "
for i in range(1500): print(f'*.site{i}.ir')" > "$T/big.txt"
t0=$(date +%s.%N)
out=$("$GZG" rule import direct --file "$T/big.txt" --group big); t1=$(date +%s.%N)
has "1500 rules added" "$out" "added 1500 rule(s)"
check "in under 3 seconds" "$(python3 -c "print('yes' if $t1-$t0<3 else 'no')")" "yes"
check "traffic is still decided correctly with 1500 rules in front" "$(site other.test 198.51.100.5)" "src=192.0.2.1 dst=198.51.100.5:80"

kill $DP 2>/dev/null
echo "== result: $fails failure(s)"
exit $fails
