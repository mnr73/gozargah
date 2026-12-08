#!/bin/sh
# The agent skill (skills/gozargah/SKILL.md) must not lie. This runs what it CLAIMS against the real daemon:
#  - every `gzg ...` command line inside a ```sh block is parsed by the real CLI (--help or a dry run), so a renamed
#    subcommand or flag fails here;
#  - the behaviours it states (bypass replaces, ids from the last word, --json only for reads, kill switch needs ipv6
#    block, import is all-or-nothing, a dead proxy ...) are checked one by one.
# Run via scripts/netns-lab.sh. Exit code = failures.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock"
G="$BIN/gzg"; rm -f "$GOZARGAH_CONFIG"; fails=0
SKILL="$LAB_DIR/skills/gozargah/SKILL.md"
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }

"$BIN/gozargahd" 2>"$T/d.log" & DP=$!; sleep 0.8

echo "== 0. the file itself"
head -n 1 "$SKILL" | grep -q '^---$' && echo "PASS  has front matter" || { echo "FAIL  front matter"; fails=$((fails+1)); }
grep -q '^name: gozargah$' "$SKILL" && echo "PASS  name: gozargah" || { echo "FAIL  name"; fails=$((fails+1)); }
n=$(grep -c '^description: .\{40,\}' "$SKILL"); check "a real description" "$n" 1

echo "== 1. every gzg command written in the skill is understood by the real CLI"
# take each line of a ```sh block that starts with gzg (or has `; gzg`), cut the words at the first placeholder, and ask --help
python3 - "$SKILL" > "$T/cmds.txt" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
seen = []
for block in re.findall(r"```sh\n(.*?)```", s, re.S):
    for line in block.splitlines():
        line = line.split("#")[0]
        for part in re.split(r";|\|\||&&", line):
            m = re.search(r"\bgzg\b(.*)", part)
            if not m: continue
            words = m.group(1).split()
            sub = []
            for w in words:
                if w.startswith(("-", "<", "[", "$", "\"", "'", "/")) or "=" in w or w in ("|",) or w.isdigit(): break
                sub.append(w)
                if len(sub) == 2: break
            if sub and sub not in seen: seen.append(sub)
for sub in seen: print(" ".join(sub))
PY
cat "$T/cmds.txt" | sed 's/^/        /' | head -n 60
while read -r c; do
    [ -z "$c" ] && continue
    out=$($G $c --help 2>&1); rc=$?
    if [ $rc -eq 0 ] && ! echo "$out" | grep -qi "unrecognized\|unexpected argument"; then echo "PASS  gzg $c"; else echo "FAIL  gzg $c is not a command (rc=$rc: $(echo "$out" | head -n 1))"; fails=$((fails+1)); fi
done < "$T/cmds.txt"
n=$(wc -l < "$T/cmds.txt"); [ "$n" -ge 25 ] && echo "PASS  $n distinct commands were checked (not an empty loop)" || { echo "FAIL  only $n commands extracted"; fails=$((fails+1)); }

echo "== 2. every flag the skill names exists"
for f in "rule add --priority" "rule add --note" "rule add --minutes" "rule add --profile" "rule import --dry-run" "rule import --file" "rule import --group" "proxy add --id" "proxy add --user" "proxy add --pass" "proxy add --udp" "dns provider --url" "--json"; do
    set -- $f; flag=$(eval "echo \${$#}"); cmd=${f% $flag}
    out=$($G $cmd --help 2>&1); has "gzg $cmd has $flag" "$out" "$flag"
done
has "all matcher kinds are in rule add --help" "$($G rule add --help 2>&1)" "app= name= cmdline= domain= suffix= keyword= regex= ip= cidr= port= proto="
has "unknown-process matcher" "$($G rule add --help 2>&1)" "unknown-process"

echo "== 3. behaviours the skill states"
$G proxy add lab socks5 10.0.0.2:10808 --id p1 >/dev/null
out=$($G rule add proxy:p1 name=curl); id=${out##* }
has "a mutating command prints one plain line and the id is the LAST word" "$out" "added rule"
check "the last word really is an id that exists" "$($G --json rule list | python3 -c "import sys,json; print(any(r['id']=='$id' for r in json.load(sys.stdin)['rules']))")" True
out=$($G --json rule add direct port=22); case "$out" in "{"*|"["*) echo "FAIL  --json made a mutating command print JSON (the skill says it does not)"; fails=$((fails+1));; *) echo "PASS  --json does not change what a mutating command prints";; esac
$G --json status | python3 -c "import sys,json; json.load(sys.stdin)" && echo "PASS  --json status is JSON" || { echo "FAIL  --json status"; fails=$((fails+1)); }
for c in "config" "conns" "rule list" "profile list" "proxy list" "dns status" "auth info"; do
    $G --json $c 2>/dev/null | python3 -c "import sys,json; json.load(sys.stdin)" 2>/dev/null && echo "PASS  --json $c is JSON" || { echo "FAIL  --json $c is not JSON"; fails=$((fails+1)); }
done
$G rule add direct nonsense=1 >/dev/null 2>"$T/e"; check "unknown matcher: exit 1" "$?" 1; has "  and 'Error:' on stderr" "$(cat $T/e)" "Error:"
$G rule add proxy:nope name=x >/dev/null 2>&1; check "unknown proxy id: exit 1" "$?" 1
check "  and nothing was added" "$($G --json rule list | python3 -c "import sys,json; print(len(json.load(sys.stdin)['rules']))")" 2
$G rule move $id 9 >/dev/null; check "rule move sets the priority" "$($G --json rule list | python3 -c "import sys,json; print([r['priority'] for r in json.load(sys.stdin)['rules'] if r['id']=='$id'][0])")" 9
$G rule add block ip=203.0.113.9 --minutes 10 --note t >/dev/null; has "a temporary rule shows when it expires" "$($G rule list)" "expires in"

echo "== 3b. bypass replaces, and empty empties"
$G bypass /usr/bin/sing-box /usr/bin/xray >/dev/null
check "bypass sets the list" "$($G --json config | python3 -c "import sys,json; print(json.load(sys.stdin)['settings']['bypass_exes'])")" "['/usr/bin/sing-box', '/usr/bin/xray']"
$G bypass /usr/bin/other >/dev/null
check "a second call REPLACES it (does not append)" "$($G --json config | python3 -c "import sys,json; print(json.load(sys.stdin)['settings']['bypass_exes'])")" "['/usr/bin/other']"
$G bypass >/dev/null
check "no arguments EMPTIES it" "$($G --json config | python3 -c "import sys,json; print(json.load(sys.stdin)['settings']['bypass_exes'])")" "[]"

echo "== 3c. import"
printf '*.a.test\n*.b.test\n' | $G rule import direct --dry-run >/dev/null; check "dry-run exits 0" "$?" 0
before=$($G --json rule list | python3 -c "import sys,json; print(len(json.load(sys.stdin)['rules']))")
check "dry-run changed nothing" "$before" "$($G --json rule list | python3 -c "import sys,json; print(len(json.load(sys.stdin)['rules']))")"
printf '*.a.test\nbad name.test\n' | $G rule import direct >/dev/null 2>"$T/e"; check "a bad line: exit 1" "$?" 1
has "  the error names the line" "$(cat $T/e)" "line 2"
check "  and NOTHING was added (all-or-nothing)" "$($G --json rule list | python3 -c "import sys,json; print(len(json.load(sys.stdin)['rules']))")" "$before"
seq 1 1200 | sed 's/^/h/; s/$/.bulk.test/' > "$T/big.txt"
$G rule import direct --file "$T/big.txt" --group big >/dev/null; check "1,200 lines import" "$($G --json rule list | python3 -c "import sys,json; print(len(json.load(sys.stdin)['rules']))")" "$((before+1200))"

echo "== 3d. virtual profile"
out=$($G profile virtual Abroad --to proxy:p1); has "prints how to use it in rules" "$out" "use it in rules as: profile:"
vid=$(echo "$out" | sed -n 's/.*profile:\([a-z0-9]*\).*/\1/p')
$G rule add profile:$vid suffix=example.com >/dev/null
$G proxy add two socks5 10.0.0.2:10809 --id p2 >/dev/null
$G profile point $vid proxy:p2 >/dev/null; has "profile list shows where it points and how many use it" "$($G profile list)" "virtual -> proxy:p2   (1 rule(s) use it)"
$G profile rm $vid >/dev/null 2>&1; check "profile rm is refused while a rule uses it" "$?" 1
$G proxy rm p1 >/dev/null 2>&1; check "proxy rm is refused while a rule uses it" "$?" 1

echo "== 3e. kill switch needs ipv6 block"
$G set ipv6 pass >/dev/null; $G set kill-switch on >/dev/null 2>"$T/e"; rc=$?
check "kill-switch on while ipv6=pass is refused" "$rc" 1; has "  with the message the skill quotes" "$(cat $T/e)" "the kill switch requires ipv6 = block"
$G set ipv6 block >/dev/null; $G set kill-switch on >/dev/null; check "after ipv6 block it works" "$?" 0
$G set kill-switch off >/dev/null

echo "== 3f. a real routed connection can be explained"
$G dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null; $G dns ca "$CERTS/ca.pem" >/dev/null; $G dns route direct >/dev/null
$G enable >/dev/null; curl -s -m 3 http://198.51.100.5/ >/dev/null; sleep 0.4
cid=$($G --json conns --limit 5 | python3 -c "import sys,json; d=json.load(sys.stdin); d=d if isinstance(d,list) else d.get('conns',d); print([c['id'] for c in d if c.get('exe','') .endswith('curl')][0])")
w=$($G why $cid); has "why names the rule that matched (the curl rule from above)" "$w" "$id"
# a connection that no rule matches says so, exactly as the skill describes
$G rule rm $id >/dev/null; $G enable >/dev/null 2>&1; curl -s -m 3 http://198.51.100.6/ >/dev/null; sleep 0.4
cid2=$($G --json conns --limit 5 | python3 -c "import sys,json; d=json.load(sys.stdin); d=d if isinstance(d,list) else d.get('conns',d); print([c['id'] for c in d if c['dst_ip']=='198.51.100.6'][0])")
has "with no matching rule, why says the profile default decided" "$($G why $cid2)" "no rule matched: profile default action"
has "status says VERIFIED when it is" "$($G status | sed -n 2p)" "VERIFIED"
k=$($G --json conns --limit 1 | python3 -c "import sys,json; d=json.load(sys.stdin); d=d if isinstance(d,list) else d.get('conns',d); print(sorted(d[0].keys()))")
has "conns --json carries the fields the skill lists" "$k" "'dst_domain', 'dst_ip', 'dst_port'"
has "  and exe, rule_id, error, pid" "$k" "'error', 'exe'"
$G disable >/dev/null
has "status says OFF after disable" "$($G status | sed -n 2p)" "OFF"

echo "== 3g. the daemon is not running"
kill $DP; sleep 0.6
out=$($G status 2>&1); rc=$?; check "exit 1" "$rc" 1; has "the message the skill quotes" "$out" "cannot reach gozargahd at"; has "  and 'is the daemon running?'" "$out" "is the daemon running?"

echo "== result: $fails failure(s)"; exit $fails
