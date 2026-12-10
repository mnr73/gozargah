#!/bin/sh
# Export a profile on "machine A", import it on "machine B" (another config, other random ids): the rules must follow
# the proxies by NAME, a proxy B does not have is created without A's password, and a bad file changes nothing.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
G="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has() { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }
hasnt() { case "$2" in *"$3"*) echo "FAIL  $1  (found [$3])"; fails=$((fails+1));; *) echo "PASS  $1";; esac; }

start() { # <name>: a daemon with its own config and sockets
    export GOZARGAH_CONFIG="$T/$1.json" GOZARGAH_SOCKET="$T/$1.sock"
    rm -f "$GOZARGAH_CONFIG"
    "$BIN/gozargahd" 2>"$T/$1.log" </dev/null & echo $! > "$T/$1.pid"; sleep 0.8
}
use() { export GOZARGAH_CONFIG="$T/$1.json" GOZARGAH_SOCKET="$T/$1.sock"; }

echo "== machine A: two proxies (one with a password), a virtual profile and a profile with 4 rules"
start A; use A
"$G" proxy add v2rayN socks5 127.0.0.1:10808 --user me --pass "TOP-SECRET-PW" >/dev/null
"$G" proxy add Work http 10.0.0.9:3128 >/dev/null
PV=$("$G" proxy list | awk '$2=="v2rayN"{print $1}')
PW=$("$G" proxy list | awk '$2=="Work"{print $1}')
FV=$("$G" profile virtual Abroad --to proxy:$PV | awk '{print $4}')
FW=$("$G" profile add Office --default proxy:$PW | awk '{print $3}')
"$G" rule add proxy:$PV suffix=a.test --profile "$FW" >/dev/null
"$G" rule add direct suffix=b.test --profile "$FW" >/dev/null
"$G" rule add profile:$FV suffix=c.test --profile "$FW" >/dev/null
"$G" rule add block proto=udp --profile "$FW" --note "no udp" >/dev/null

"$G" profile export "$FW" --file "$T/office.json" 2>"$T/exp.err"
FILE=$(cat "$T/office.json")
check "the export wrote a file with the 4 rules" "$(python3 -c "import json;print(len(json.load(open('$T/office.json'))['profile']['rules']))")" "4"
hasnt "the password is not in the file" "$FILE" "TOP-SECRET-PW"
hasnt "no proxy id in the file" "$FILE" "$PV"
hasnt "no profile id in the file" "$FILE" "$FW"
has "the proxy is named" "$FILE" '"proxy": "v2rayN"'
has "the virtual profile travels along" "$FILE" '"name": "Abroad"'
has "the rule note travels" "$FILE" "no udp"

echo "== machine B: a different id for the same proxy, and an unrelated one"
start B; use B
"$G" proxy add v2rayN socks5 127.0.0.1:10808 --id zzz-local >/dev/null
"$G" proxy add Other http 1.2.3.4:80 --id zzz-other >/dev/null
out=$("$G" profile import "$T/office.json" --dry-run 2>&1)
has "dry run reports the match by name and address" "$out" "uses your proxy v2rayN (zzz-local)"
has "dry run says the missing proxy will be created" "$out" "will be added as Work"
hasnt "no password warning when the proxy with a password already exists here" "$out" "Passwords are never exported"
has "dry run says nothing was changed" "$out" "nothing was changed"
check "the dry run changed nothing" "$("$G" profile list | wc -l)" "1"
check "...and no proxy was added" "$("$G" proxy list | wc -l)" "2"

out=$("$G" profile import "$T/office.json" 2>&1)
has "the real import says what it did" "$out" "imported 4 rule(s) into Office"
pid_of() { "$G" profile list | awk -v n="$1" '{ if ($1=="*") { id=$2; nm=$3 } else { id=$1; nm=$2 } if (nm==n) print id }'; }
FB=$(pid_of Office)
check "the profile Office exists on B" "$([ -n "$FB" ] && echo yes)" "yes"
rules=$("$G" rule list --profile "$FB" 2>&1)
has "the rule that used v2rayN now uses B's id for it" "$rules" "proxy:zzz-local"
has "the rule through the virtual profile follows" "$rules" "profile:"
check "the proxy B did not have was created" "$("$G" proxy list | awk '$2=="Work"' | wc -l)" "1"
check "...without a password" "$("$G" --json config | python3 -c "import sys,json;c=json.load(sys.stdin);print([p.get('auth') for p in c['proxies'] if p['name']=='Work'][0])")" "None"
check "the virtual profile was created and points at B's v2rayN" "$("$G" profile list | grep -c "Abroad.*virtual -> proxy:zzz-local")" "1"
ORD() { "$G" rule list --profile "$1" | grep -oE "(suffix|proto)=[a-z0-9.]+" | tr '\n' ' '; }
check "rule order is the order of A" "$(ORD "$FB")" "$(use A; ORD "$FW")"
use B

echo "== a second import: another profile, the proxies and the virtual profile are reused"
"$G" profile import "$T/office.json" >/dev/null 2>&1
check "named Office (2)" "$("$G" profile list | grep -c 'Office (2)')" "1"
check "still only 2 proxies named v2rayN/Work + Other" "$("$G" proxy list | wc -l)" "3"
check "still one Abroad" "$("$G" profile list | grep -c Abroad)" "1"

echo "== choosing the proxy yourself"
out=$("$G" profile import "$T/office.json" --map "Work=zzz-other" --dry-run 2>&1)
has "mapped to a proxy with another address: used, and flagged" "$out" "different address"

echo "== a bad file changes nothing"
before=$("$G" --json config | md5sum)
echo '{"format":"gozargah-profile","version":1,"profile":{"name":"X","default_action":{"type":"proxy","proxy":"ghost"},"rules":[]}}' > "$T/bad.json"
out=$("$G" profile import "$T/bad.json" 2>&1); rc=$?
check "refused (non-zero exit)" "$([ $rc -ne 0 ] && echo yes)" "yes"
has "...and says why" "$out" "ghost"
check "the config is byte-for-byte the same" "$("$G" --json config | md5sum)" "$before"
echo 'not json' > "$T/bad2.json"
out=$("$G" profile import "$T/bad2.json" 2>&1)
has "not a profile file at all" "$out" "is not a Gozargah profile file"

echo "== rules can be added to an existing profile"
n0=$("$G" rule list --profile direct | grep -c .)
"$G" profile import "$T/office.json" --into direct >/dev/null 2>&1
check "4 more rules in the profile 'direct'" "$(( $("$G" rule list --profile direct | grep -c .) - n0 ))" "4"

echo "== machine C: nothing there yet. The proxy that signs in is created, and the user is told to add the password"
start C; use C
out=$("$G" profile import "$T/office.json" 2>&1)
has "told that the password must be added by hand" "$out" "Passwords are never exported"
check "v2rayN was created on C" "$("$G" proxy list | grep -c v2rayN)" "1"
check "...with no password" "$("$G" --json config | python3 -c "import sys,json;c=json.load(sys.stdin);print([p.get('auth') for p in c['proxies'] if p['name']=='v2rayN'][0])")" "None"
check "...and the file never had it" "$(grep -c TOP-SECRET-PW "$T/office.json")" "0"

for f in A B C; do kill "$(cat "$T/$f.pid")" 2>/dev/null; done
echo "== result: $fails failure(s)"; exit $fails
