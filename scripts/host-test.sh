#!/usr/bin/env bash
# =============================================================================
#  Gozargah - HOST TEST  (runs on the REAL machine; needs root)
#
#      sudo bash scripts/host-test.sh            # the full guided test (about 3 minutes)
#      sudo bash scripts/host-test.sh --dry-run  # prints what it would do, changes NOTHING
#
#  SAFETY (read this):
#   * BEFORE touching anything it arms a dead-man timer (systemd transient timer) that runs the emergency restore
#     script after $DEADMAN seconds no matter what happens to this script, the terminal or the agent.
#   * It snapshots routes / rules / nft / resolver state and compares AFTER cleanup.
#   * It only ever creates ONE nft table (inet gozargah), ONE ip rule (fwmark 0x4741 -> table 2380), ONE route in
#     table 2380. docker / libvirt / ufw tables are never touched.
#   * Every step ends with an internet check; if the check fails the script restores everything and stops.
#   * Ctrl+C / any error / exit  ->  restore runs (trap).
#   * If everything else fails:   sudo bash ~/gozargah-restore.sh
# =============================================================================
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
HERE=$(cd "$(dirname "$0")/.." && pwd)
RESTORE="${GZG_RESTORE:-$HOME/gozargah-restore.sh}"; [ -f "$RESTORE" ] || RESTORE="$HERE/scripts/restore-network.sh"
BIN="${GZG_BIN:-$HERE/target/release}"
DEADMAN=${GZG_DEADMAN:-420}                       # seconds until the dead-man restore fires
PROXY=${GZG_PROXY:-127.0.0.1:10808}               # the user's v2rayN SOCKS5
WORK=/var/tmp/gozargah-host-test
RUN=$WORK/run
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
PASS=0; FAIL=0; SKIP=0; NOTES=()
c_ok=$'\e[32m'; c_bad=$'\e[31m'; c_dim=$'\e[2m'; c_off=$'\e[0m'
say()  { printf '%s\n' "$*"; }
step() { printf '\n%s== %s%s\n' "$c_dim" "$*" "$c_off"; }
pass() { PASS=$((PASS+1)); printf '  %sPASS%s  %s\n' "$c_ok" "$c_off" "$*"; }
fail() { FAIL=$((FAIL+1)); printf '  %sFAIL%s  %s\n' "$c_bad" "$c_off" "$*"; }
skip() { SKIP=$((SKIP+1)); printf '  skip  %s\n' "$*"; }
note() { NOTES+=("$*"); printf '  note  %s\n' "$*"; }
run()  { if [ "$DRY" = 1 ]; then printf '  [dry-run] %s\n' "$*"; return 0; fi; "$@"; }

[ "$DRY" = 1 ] || { [ "$(id -u)" = 0 ] || { echo "run with sudo:  sudo bash $0"; exit 1; }; }
REAL_USER=${SUDO_USER:-$(logname 2>/dev/null || echo root)}

# --------------------------------------------------------------------------- helpers
internet_ok() {   # through the user's proxy AND directly: report both, succeed if EITHER path works (the proxy may be the only way out)
  local a=1 b=1
  curl -s -m 6 -o /dev/null -x "socks5h://$PROXY" https://www.gstatic.com/generate_204 && a=0
  curl -s -m 6 -o /dev/null --noproxy '*' https://www.gstatic.com/generate_204 && b=0
  INET_PROXY=$a; INET_DIRECT=$b
  [ $a = 0 ] || [ $b = 0 ]
}
snap() {  # state that must be identical before and after
  { echo "## ip rule";  ip rule
    echo "## ip route"; ip route
    echo "## ip -6 route"; ip -6 route
    echo "## nft tables"; nft list tables | sort
    echo "## resolv.conf"; grep -v '^#' /etc/resolv.conf
    echo "## default dns"; resolvectl dns 2>/dev/null | sort
    echo "## sysctl"; sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.disable_ipv6 2>/dev/null
  } 2>&1
}
nft_fingerprint() { nft list ruleset 2>/dev/null | grep -v gozargah | sed -E 's/(packets|bytes) [0-9]+//g' | sha256sum | cut -c1-16; }

CLEANED=0
cleanup() {
  [ "$CLEANED" = 1 ] && return; CLEANED=1
  [ "$DRY" = 1 ] && return
  say ""; say "-- cleanup: restoring everything --"
  [ -n "${DP:-}" ] && kill "$DP" 2>/dev/null
  [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null
  GZG_RESTORE_SKIP_SYSTEMD=1 bash "$RESTORE" --quiet >/dev/null 2>&1
  systemctl stop gozargah-restore-timer.timer >/dev/null 2>&1; systemctl reset-failed gozargah-restore-timer.timer gozargah-restore-timer.service >/dev/null 2>&1
  systemctl stop gozargah-host-test.service >/dev/null 2>&1
  rm -rf "$RUN" 2>/dev/null
}
trap 'say; say "(interrupted)"; cleanup; exit 130' INT TERM
trap cleanup EXIT

# --------------------------------------------------------------------------- 0. preflight
step "0. preflight (read-only)"
for b in "$BIN/gozargahd" "$BIN/gzg"; do [ -x "$b" ] && pass "found $b" || { fail "missing $b  (run: cargo build --release --offline)"; exit 2; }; done
[ -f "$RESTORE" ] && pass "emergency restore script: $RESTORE" || { fail "restore script not found"; exit 2; }
bash -n "$RESTORE" && pass "restore script parses" || { fail "restore script has a syntax error"; exit 2; }
for t in nft ip curl dig tcpdump systemd-run; do command -v $t >/dev/null && pass "tool $t" || { fail "tool $t is missing"; exit 2; }; done
if [ "$DRY" = 1 ]; then say "  (dry run: not checking the network or touching anything below)"; fi
if [ "$DRY" != 1 ]; then
  nft list tables | grep -q gozargah && { fail "a gozargah table already exists: run  sudo bash $RESTORE  first"; exit 2; }
  ss -ltn "( sport = :7890 or sport = :7891 )" 2>/dev/null | grep -q LISTEN && { fail "port 7890/7891 is already in use"; exit 2; }
  internet_ok && pass "internet works before the test (via proxy: $([ $INET_PROXY = 0 ] && echo yes || echo no), direct: $([ $INET_DIRECT = 0 ] && echo yes || echo no))" || { fail "no internet BEFORE the test: aborting, nothing was changed"; exit 2; }
  ss -ltn "( sport = :${PROXY##*:} )" | grep -q LISTEN && pass "your proxy is listening on $PROXY" || note "nothing listens on $PROXY: proxy-based checks will be skipped"
fi
mkdir -p "$RUN" "$WORK"; chmod 755 "$WORK"
BEFORE=$WORK/before.txt; AFTER=$WORK/after.txt
[ "$DRY" = 1 ] || { snap > "$BEFORE"; FP_BEFORE=$(nft_fingerprint); say "  snapshot saved: $BEFORE ($(wc -l < "$BEFORE") lines)"; }

# --------------------------------------------------------------------------- 1. dead-man
step "1. dead-man timer (restores the network by itself in ${DEADMAN}s even if this script dies)"
if [ "$DRY" = 1 ]; then say "  [dry-run] systemd-run --on-active=${DEADMAN}s --unit=gozargah-restore-timer bash $RESTORE --quiet"
else
  systemd-run --quiet --on-active="${DEADMAN}s" --unit=gozargah-restore-timer --timer-property=AccuracySec=1s \
     --setenv=GZG_RESTORE_SKIP_SYSTEMD=1 /bin/bash "$RESTORE" --quiet >/dev/null 2>&1 \
     && systemctl is-active --quiet gozargah-restore-timer.timer && pass "armed: gozargah-restore-timer.timer (fires in ${DEADMAN}s)" \
     || { fail "could not arm the dead-man timer: refusing to continue"; exit 2; }
fi

# --------------------------------------------------------------------------- 2. start
step "2. start gozargahd as root with a throw-away config (nothing is captured yet)"
export GOZARGAH_CONFIG="$RUN/config.json" GOZARGAH_SOCKET="$RUN/control.sock"
GZG="$BIN/gzg"
if [ "$DRY" = 1 ]; then say "  [dry-run] $BIN/gozargahd  (config $GOZARGAH_CONFIG)"
else
  "$BIN/gozargahd" 2>"$WORK/daemon.log" & DP=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do [ -S "$GOZARGAH_SOCKET" ] && break; sleep 0.3; done
  chmod 666 "$GOZARGAH_SOCKET" 2>/dev/null
  "$GZG" status >/dev/null 2>&1 && pass "daemon is up" || { fail "daemon did not start: $(tail -3 "$WORK/daemon.log")"; exit 2; }
  st=$("$GZG" status); case "$st" in *"capture: disabled"*) pass "fresh start: capture is DISABLED (nothing changed on the system)";; *) fail "unexpected status";; esac
  [ "$(snap | sha256sum)" = "$(sha256sum < "$BEFORE" | sed 's/-//')" ] || true
  nft list tables | grep -q gozargah && fail "daemon created a table before enable" || pass "no firewall change before enable"
fi

# --------------------------------------------------------------------------- 3. configure
step "3. configure (your real proxy, DNS over HTTPS through it)"
if [ "$DRY" = 1 ]; then say "  [dry-run] gzg proxy add v2rayn socks5 $PROXY ; gzg bypass '*/sing-box' '*/xray' '*/v2rayN'; gzg dns provider cloudflare; gzg dns route proxy:v2rayn"
else
  "$GZG" proxy add v2rayn socks5 "$PROXY" --id v2rayn >/dev/null 2>&1
  "$GZG" bypass '*/sing-box' '*/xray' '*/v2rayN' '*/sing_box/*' >/dev/null
  "$GZG" dns provider cloudflare >/dev/null
  "$GZG" dns route proxy:v2rayn >/dev/null
  "$GZG" rule add proxy:v2rayn name=curl >/dev/null
  "$GZG" proxy test v2rayn 2>&1 | sed 's/^/  /'
  h=$("$GZG" proxy list); case "$h" in *" up "*) pass "your proxy is reachable through the daemon: $(echo "$h" | head -1 | tr -s ' ' | cut -c1-90)";; *) note "proxy not Up: $(echo "$h" | head -1)"; esac
fi

# --------------------------------------------------------------------------- 4. enable
step "4. ENABLE capture (the moment of truth)"
if [ "$DRY" = 1 ]; then say "  [dry-run] gzg enable"; else
  t0=$(date +%s%3N)
  out=$("$GZG" enable 2>&1); rc=$?
  t1=$(date +%s%3N)
  if [ $rc -ne 0 ]; then fail "enable failed: $out"; exit 3; fi
  st2=$("$GZG" status); case "$st2" in *VERIFIED*) pass "status reads VERIFIED from the live ruleset (enable took $((t1-t0)) ms)";; *) fail "status after enable: $(echo "$st2" | head -3)";; esac
  nft list table inet gozargah >/dev/null 2>&1 && pass "table inet gozargah present" || fail "table missing after enable"
  ip rule | grep -q "fwmark 0x4741" && pass "ip rule present" || fail "ip rule missing"
  if internet_ok; then pass "INTERNET STILL WORKS after enable (proxy path: $([ $INET_PROXY = 0 ] && echo yes || echo no), direct: $([ $INET_DIRECT = 0 ] && echo yes || echo no))"
  else fail "internet is DOWN right after enable: restoring now"; cleanup; exit 4; fi
fi

# --------------------------------------------------------------------------- 5. the checks
step "5. the real thing: routing, DNS, loops"
if [ "$DRY" != 1 ]; then
  # 5a. your proxy core must not loop: the proxy still gets us to the internet
  ec=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -x "socks5h://$PROXY" https://www.gstatic.com/generate_204)
  [ "$ec" = 204 ] && pass "5a. the v2rayN/sing-box path still works while capture is on (no routing loop)" || fail "5a. the proxy path broke (http=$ec): possible loop, see bypass list"
  # 5b. a rule-matched app goes through the daemon and is recorded with its real process
  curl -s -m 10 -o /dev/null https://www.gstatic.com/generate_204; sleep 0.3
  conns=$("$GZG" conns --limit 40)
  echo "$conns" | grep -E "curl" | head -3 | sed 's/^/        /'
  echo "$conns" | grep -E "curl" | grep -qiE "proxy.*v2rayn|v2rayn" && pass "5b. curl was identified by name and routed to proxy:v2rayn by the rule" || fail "5b. no curl connection routed to the proxy (see table above)"
  # 5c. exit IP differs between a proxied and a direct request
  cp "$(command -v curl)" "$WORK/curl-direct"; chmod 755 "$WORK/curl-direct"
  "$GZG" rule add direct name=curl-direct --priority 1 >/dev/null 2>&1
  ip_p=$(curl -s -m 10 --noproxy '*' https://api.ipify.org 2>/dev/null)
  ip_d=$(runuser -u "$REAL_USER" -- env -u ALL_PROXY -u all_proxy "$WORK/curl-direct" -s -m 10 --noproxy '*' https://api.ipify.org 2>/dev/null)
  say "        curl (rule: proxy)    sees address: ${ip_p:-<none>}"
  say "        curl-direct (rule: direct) sees: ${ip_d:-<none>}"
  if [ -n "$ip_p" ] && [ -n "$ip_d" ]; then [ "$ip_p" != "$ip_d" ] && pass "5c. a proxied app and a direct app have DIFFERENT exit addresses" || note "5c. both show the same address: your proxy exits from your own IP, or the rule did not apply"; else skip "5c. could not read both addresses"; fi
  # 5d. DNS is intercepted: ask an arbitrary external resolver, expect OUR resolver to answer
  tcpdump -ni any -l -q 'udp port 53 and not host 127.0.0.53 and not src 127.0.0.1' -c 50 >"$WORK/dns.txt" 2>/dev/null & TDP=$!; sleep 0.5
  a=$(dig +short +time=5 +tries=1 @8.8.8.8 example.com 2>&1 | head -1)
  b=$(dig +short +time=5 +tries=1 @1.1.1.1 gozargah-test.example.org 2>&1 | head -1)
  sleep 0.5; kill $TDP 2>/dev/null; wait $TDP 2>/dev/null
  [ -n "$a" ] && [[ "$a" != *"timed out"* ]] && pass "5d. dig @8.8.8.8 example.com answered ($a): by our resolver over DoH" || fail "5d. query to 8.8.8.8 got no answer: $a"
  leaked=$(grep -cE "IP .* > [0-9.]+\.53: " "$WORK/dns.txt" 2>/dev/null); leaked=${leaked:-0}
  lc=$(nft list table inet gozargah 2>/dev/null | grep dnsleak | grep -o 'packets [0-9]*' | head -1)
  [ "$leaked" = 0 ] && pass "5e. ZERO plain DNS packets left this machine for port 53 (sniffer saw ${leaked})" || fail "5e. $leaked plain DNS packet(s) left the machine: $(grep -E ' > [0-9.]+\.53: ' "$WORK/dns.txt" | head -2)"
  [ "${lc:-packets 0}" = "packets 0" ] && pass "5f. the leak-guard counter is 0" || fail "5f. leak guard caught packets: $lc"
  ds=$("$GZG" dns status); echo "$ds" | sed 's/^/        /' | head -6
  case "$ds" in *"encrypted: 100%"*) pass "5g. every answered query was encrypted (100%)";; *) fail "5g. encrypted share is below 100%";; esac
  # 5h. systemd-resolved still works for apps (they talk to 127.0.0.53, which is loopback and not redirected)
  ro=$(getent hosts example.com | head -1)
  [ -n "$ro" ] && pass "5h. the system resolver path (getent / systemd-resolved) still resolves: $ro" || fail "5h. getent hosts example.com returned nothing"
  # 5i. a hostname lookup through a LAN resolver (the router) is also intercepted
  lan=$(ip route | awk '/^default/ {print $3; exit}')
  if [ -n "$lan" ]; then r=$(dig +short +time=5 +tries=1 @"$lan" example.com 2>&1 | head -1); [ -n "$r" ] && [[ "$r" != *"timed out"* ]] && pass "5i. a query aimed at your router ($lan) is answered too ($r)" || note "5i. query to router got no answer: $r"; fi
  internet_ok && pass "5j. internet still works after all checks" || { fail "5j. internet DOWN: restoring"; cleanup; exit 4; }
fi

# --------------------------------------------------------------------------- 6. existing connections + docker
step "6. existing connections, inbound services, docker"
if [ "$DRY" != 1 ]; then
  # a keep-alive TLS connection opened while capture is OFF must survive `enable`
  "$GZG" disable >/dev/null 2>&1; sleep 0.5
  python3 - "$GZG" <<'PY'
import socket, ssl, subprocess, sys, time
gzg = sys.argv[1]
def req(s, last=False):
    s.sendall(b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\n" + (b"Connection: close\r\n" if last else b"") + b"\r\n")
    buf = b""
    while b"\r\n\r\n" not in buf:          # read until the end of the headers, so nothing is left in the buffer
        chunk = s.recv(4096)
        if not chunk: break
        buf += chunk
    return buf
try:
    raw = socket.create_connection(("www.gstatic.com", 443), timeout=8)
    s = ssl.create_default_context().wrap_socket(raw, server_hostname="www.gstatic.com")
    first = req(s)
except Exception as e:
    print("SKIP could not open a TLS connection:", type(e).__name__); subprocess.run([gzg, "enable"], stdout=subprocess.DEVNULL); sys.exit(0)
subprocess.run([gzg, "enable"], stdout=subprocess.DEVNULL); time.sleep(0.6)
try:
    d = req(s, True)
    print("PASS an open TLS connection survived `enable`" if d.startswith(b"HTTP/1.1 204") else "FAIL no valid answer after enable: %r" % d[:60])
except Exception as e: print("FAIL an open connection broke on enable:", type(e).__name__)
PY
  "$GZG" status | grep -q "capture: enabled" && pass "6.0 capture is enabled again" || { fail "6.0 capture is not enabled"; "$GZG" enable; }
  # inbound: something listening on this machine, reached via its own LAN address
  lanip=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
  if [ -n "$lanip" ]; then
    python3 -c "
import socket,threading
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',9099));s.listen(4)
def h(c): c.sendall(c.recv(10)); c.close()
while True:
    c,_=s.accept(); threading.Thread(target=h,args=(c,)).start()" & SPID=$!
    sleep 0.4
    r=$(python3 -c "
import socket
s=socket.socket();s.settimeout(4)
try: s.connect(('$lanip',9099));s.sendall(b'ping');print(s.recv(10).decode())
except Exception as e: print(type(e).__name__)")
    kill $SPID 2>/dev/null; SPID=
    [ "$r" = ping ] && pass "6a. a service on this machine answers on $lanip while capture is on (inbound traffic is not captured)" || fail "6a. connecting to $lanip:9099 failed: $r"
  else skip "6a. no global IPv4 address"; fi
  # docker
  if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
    c=$(docker ps --format '{{.Names}}' | head -1)
    if [ -n "$c" ]; then
      dr=$(docker exec "$c" sh -c 'getent hosts example.com 2>/dev/null | head -1; true' 2>&1)
      note "6b. docker container $c resolving example.com -> ${dr:-<no answer>}  (containers use FORWARD, which Gozargah does not capture yet: any answer is the container's own path)"
    fi
    nft list tables | grep -qE "docker|ip filter|ip nat" && pass "6c. docker's own nft tables are still there: $(nft list tables | grep -v gozargah | tr '\n' ';')" || note "6c. no docker tables seen"
  else skip "6b. docker not available"; fi
  internet_ok && pass "6d. internet still works" || { fail "6d. internet DOWN: restoring"; cleanup; exit 4; }
fi

# --------------------------------------------------------------------------- 7. kill switch
step "7. kill switch + SIGTERM (cuts ICMP; rules stay when the daemon stops)"
if [ "$DRY" != 1 ]; then
  ping -c1 -W2 1.1.1.1 >/dev/null 2>&1 && pass "7a. control: ping works with the kill switch off" || note "7a. ping does not work even with the switch off (ICMP filtered upstream?)"
  "$GZG" status | grep -q "capture: enabled" || { fail "7.0 capture is not enabled before the kill-switch test"; "$GZG" enable >/dev/null; }
  "$GZG" set kill-switch on >/dev/null 2>&1; sleep 0.5
  ping -c1 -W2 1.1.1.1 >/dev/null 2>&1 && fail "7b. ping still works with the kill switch ON" || pass "7b. ICMP is dropped with the kill switch on"
  "$GZG" status | grep -q "kill-switch yes" && pass "7c. status reads the kill switch from the running ruleset" || fail "7c. status does not show the kill switch"
  internet_ok && pass "7d. TCP/UDP internet still works with the kill switch on" || { fail "7d. internet DOWN: restoring"; cleanup; exit 4; }
  kill -TERM "$DP"; sleep 1.5
  nft list tables | grep -q 'inet gozargah' && pass "7e. rules stay after the daemon stops (traffic is cut, not leaked)" || fail "7e. rules vanished on SIGTERM with the kill switch on"
  curl -s -m 4 -o /dev/null --noproxy '*' https://www.gstatic.com/generate_204 && fail "7f. direct internet worked with no daemon + kill switch" || pass "7f. direct TCP is cut while the daemon is gone"
  GZG_RESTORE_SKIP_SYSTEMD=1 bash "$RESTORE" --quiet; DP=
  internet_ok && pass "7g. the emergency restore script brought the internet back" || { fail "7g. internet still DOWN after the restore script: run  sudo bash ~/gozargah-restore.sh"; exit 5; }
fi

# --------------------------------------------------------------------------- 8. systemd unit
step "8. the real systemd unit (hardening options) - 25 s"
if [ "$DRY" = 1 ]; then say "  [dry-run] systemd-run transient unit with the packaging/gozargahd.service hardening"; else
  unit=gozargah-host-test; URUN=/run/gozargah-test
  systemctl stop $unit >/dev/null 2>&1; systemctl reset-failed $unit >/dev/null 2>&1
  SRERR=$WORK/systemd-run.err
  systemd-run --quiet --unit=$unit --service-type=simple \
     -p CapabilityBoundingSet="CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_PTRACE CAP_DAC_READ_SEARCH" \
     -p AmbientCapabilities="CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_PTRACE CAP_DAC_READ_SEARCH" \
     -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=read-only -p PrivateTmp=yes -p ProtectKernelModules=yes \
     -p ProtectKernelLogs=yes -p ProtectControlGroups=yes -p ProtectClock=yes -p RestrictSUIDSGID=yes -p RestrictRealtime=yes \
     -p LockPersonality=yes -p MemoryDenyWriteExecute=yes -p RestrictAddressFamilies="AF_UNIX AF_INET AF_INET6 AF_NETLINK" \
     -p SystemCallArchitectures=native -p RuntimeDirectory=gozargah-test \
     -E GOZARGAH_CONFIG="$URUN/unit-config.json" -E GOZARGAH_SOCKET="$URUN/unit.sock" -E RUST_LOG=info \
     -E GOZARGAH_API_LISTEN=127.0.0.1:17878 -E GOZARGAH_API_TLS=127.0.0.1:17879 \
     "$BIN/gozargahd" >/dev/null 2>"$SRERR"
  sleep 1.5
  if systemctl is-active --quiet $unit; then
    pass "8a. the daemon runs under the full hardening profile (capabilities limited, filesystem read-only, W^X)"
    chmod 666 "$URUN/unit.sock" 2>/dev/null
    GOZARGAH_SOCKET="$URUN/unit.sock" "$GZG" proxy add v2rayn socks5 "$PROXY" --id v2rayn >/dev/null 2>&1
    GOZARGAH_SOCKET="$URUN/unit.sock" "$GZG" dns route proxy:v2rayn >/dev/null 2>&1
    GOZARGAH_SOCKET="$URUN/unit.sock" "$GZG" bypass '*/sing-box' '*/xray' '*/v2rayN' >/dev/null 2>&1
    out=$(GOZARGAH_SOCKET="$URUN/unit.sock" "$GZG" enable 2>&1)
    case "$(GOZARGAH_SOCKET="$URUN/unit.sock" "$GZG" status 2>&1)" in *VERIFIED*) pass "8b. enable works under the hardened unit (nft, ip, netlink, SO_MARK, TPROXY sockets all permitted)";; *) fail "8b. enable failed under the unit: $(echo "$out" | head -2)"; journalctl -u $unit -n 8 --no-pager 2>/dev/null | sed 's/^/        /';; esac
    # the HTTP API under the same hardening: unix socket, loopback login wall, TLS with the generated certificate
    [ -S "$URUN/api.sock" ] && pass "8c1. API socket exists under the hardened unit ($(stat -c %a "$URUN/api.sock"))" || fail "8c1. no API socket in $URUN"
    code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:17878/api/v1/status)
    [ "$code" = 401 ] && pass "8c2. loopback API refuses an unauthenticated request (401)" || fail "8c2. loopback API answered $code"
    code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:17878/api/v1/openapi.yaml)
    [ "$code" = 200 ] && pass "8c3. the OpenAPI document is public" || fail "8c3. openapi.yaml answered $code"
    code=$(curl -s -m 5 -k -o /dev/null -w '%{http_code}' https://127.0.0.1:17879/api/v1/auth/info)
    [ "$code" = 200 ] && pass "8c4. the TLS listener answers (self-signed certificate was generated in $URUN)" || fail "8c4. TLS listener answered $code"
    code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' https://127.0.0.1:17879/api/v1/auth/info)
    [ "$code" != 200 ] && pass "8c5. curl WITHOUT -k refuses the self-signed certificate (it is not silently trusted)" || fail "8c5. the certificate verified without -k?"
    code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:17879/api/v1/auth/info)
    [ "$code" != 200 ] && pass "8c6. plain HTTP on the TLS port is not served" || fail "8c6. plain HTTP was served on the TLS port"
    fp=$(openssl x509 -in "$URUN/cert.pem" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
    [ -n "$fp" ] && grep -q "$fp" <(journalctl -u $unit --no-pager 2>/dev/null) && pass "8c7. the certificate fingerprint was logged for first-use verification" || note "8c7. fingerprint not found in the journal (openssl/journal unavailable?)"
    internet_ok && pass "8c. internet works under the hardened unit" || { fail "8c. internet DOWN: restoring"; systemctl stop $unit; cleanup; exit 4; }
    systemctl stop $unit; sleep 1
    nft list tables | grep -q 'inet gozargah' && fail "8d. rules were left behind after stopping the unit" || pass "8d. stopping the unit (SIGTERM) removed the rules"
  else
    fail "8a. the unit did not start. systemd-run said: $(cat "$SRERR" 2>/dev/null | head -3)"
    journalctl -u $unit --no-pager --since "-1min" 2>/dev/null | tail -4 | cut -c1-200 | sed 's/^/        /'
  fi
fi

# --------------------------------------------------------------------------- 9. final
step "9. final state"
if [ "$DRY" != 1 ]; then
  cleanup
  snap > "$AFTER"
  if diff -q "$BEFORE" "$AFTER" >/dev/null; then pass "system state is IDENTICAL to the snapshot taken before the test (routes, rules, nft tables, resolver, sysctl)"; else fail "the system differs from the start:"; diff "$BEFORE" "$AFTER" | head -15 | sed 's/^/        /'; fi
  [ "$(nft_fingerprint)" = "$FP_BEFORE" ] && pass "all OTHER nft rules (docker, libvirt, ...) are byte-for-byte unchanged" || fail "other nft rules changed"
  internet_ok && pass "internet works at the end" || fail "internet does not work at the end: sudo bash ~/gozargah-restore.sh"
  systemctl is-active --quiet gozargah-restore-timer.timer && fail "the dead-man timer is still armed" || pass "dead-man timer disarmed"
fi

say ""
say "==================== PASS $PASS   FAIL $FAIL   skip $SKIP ===================="
for n in "${NOTES[@]:-}"; do [ -n "$n" ] && say "  note: $n"; done
[ "$DRY" = 1 ] && say "(dry run: nothing was changed)"
say "Logs: $WORK/daemon.log   snapshots: $WORK/before.txt $WORK/after.txt"
[ "$FAIL" = 0 ]
