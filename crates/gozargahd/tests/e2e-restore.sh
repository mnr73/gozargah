#!/bin/sh
# The emergency script must undo a REAL broken state: daemon killed with -9 while capture + kill switch are active
# (everything is cut off), plus foreign tables that must survive. Run via scripts/netns-lab.sh.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock" GZG_RESTORE_SKIP_SYSTEMD=1
GZG="$BIN/gzg"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
has()   { case "$2" in *"$3"*) echo "PASS  $1";; *) echo "FAIL  $1  (no [$3] in [$2])"; fails=$((fails+1));; esac; }

# foreign state that the restore script must NOT touch (like docker / libvirt tables)
nft add table ip foreign_nat; nft "add chain ip foreign_nat pre { type nat hook prerouting priority dstnat; }"; nft add rule ip foreign_nat pre tcp dport 9 counter
nft add table inet other_fw
ip rule add fwmark 0x1234 lookup 777 2>/dev/null; ip rule add from 10.9.9.0/24 lookup 778 2>/dev/null
foreign_before=$(nft list tables | grep -v gozargah | sort | tr '\n' ' ')
rules_before=$(ip rule | grep -vE "0x4741|2380" | sort | tr '\n' ' ')

rm -f "$GOZARGAH_CONFIG"
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!; sleep 0.7
"$GZG" dns provider custom --url https://doh.lab.test/dns-query --bootstrap 198.51.100.5 >/dev/null
"$GZG" dns ca "$CERTS/ca.pem" >/dev/null; "$GZG" dns route direct >/dev/null
"$GZG" set kill-switch on >/dev/null
"$GZG" enable >/dev/null
check "control: traffic is captured and the daemon works" "$(curl -s -m 5 http://198.51.100.5/ | head -c 3)" "src"
echo "== break it the way a crash would: SIGKILL the daemon, rules stay"
kill -9 $DP; sleep 0.4
ec=$(curl -s -m 3 -o /dev/null -w "%{exitcode}" http://198.51.100.5/); check "the machine is cut off now (this is the emergency)" "$([ "$ec" != 0 ] && echo cut)" "cut"
ping -c1 -W1 198.51.100.5 >/dev/null 2>&1; check "even ping is dead (kill switch)" "$([ $? -ne 0 ] && echo dead)" "dead"
check "our table exists" "$(nft list tables | grep -c 'inet gozargah')" "1"

echo "== run the restore script (as root; the lab user is root in its namespace)"
out=$(bash "$RESTORE" 2>&1); rc=$?; echo "$out" | sed 's/^/        /'
check "script exit code 0" "$rc" "0"
check "no gozargah table" "$(nft list tables | grep -c gozargah)" "0"
check "no fwmark 0x4741 rule" "$(ip rule | grep -c 0x4741)" "0"
check "route table 2380 empty" "$(ip route show table 2380 2>/dev/null | wc -l)" "0"
ec=$(curl -s -m 5 -o /dev/null -w "%{exitcode}" http://198.51.100.5/); check "curl works again" "$ec" "0"
ping -c1 -W2 198.51.100.5 >/dev/null 2>&1; check "ping works again" "$?" "0"
check "foreign nft tables untouched" "$(nft list tables | grep -v gozargah | sort | tr '\n' ' ')" "$foreign_before"
check "foreign ip rules untouched" "$(ip rule | grep -vE '0x4741|2380' | sort | tr '\n' ' ')" "$rules_before"
has "foreign table still has its rule" "$(nft list table ip foreign_nat)" "tcp dport 9"

echo "== idempotent: run it again on a clean system"
out=$(bash "$RESTORE" --quiet 2>&1); rc=$?; check "second run: exit 0 and silent" "$rc:$out" "0:"
echo "== the other half-broken states"
nft add table inet gozargah; ip rule add fwmark 0x4741 lookup 2380; ip route add local default dev lo table 2380
"$BIN/gozargahd" 2>/dev/null & P2=$!; sleep 0.5
bash "$RESTORE" --quiet >/dev/null 2>&1
check "empty table + rule + route + a running daemon: all gone" "$(nft list tables | grep -c gozargah):$(ip rule | grep -c 0x4741):$(ip route show table 2380 | wc -l):$(pgrep -xc gozargahd)" "0:0:0:0"
echo "== result: $fails failure(s)"; exit $fails
