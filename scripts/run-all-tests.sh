#!/bin/sh
# Everything that can run without touching the host: unit tests + lab end-to-end tests. Exit code = number of failed suites.
cd "$(dirname "$0")/.." || exit 1
T=${TMPDIR:-/tmp}/gzg-all; rm -rf "$T"; mkdir -p "$T"
cargo build --offline 2>&1 | tail -1 || exit 1
bad=0
run() { name=$1; shift; out=$("$@" 2>&1 </dev/null); rc=$?; echo "$out" | grep -E "^(FAIL|== result)|test result: (FAILED|ok\. [0-9]+ passed)" ; [ $rc -ne 0 ] && { echo "SUITE FAILED: $name"; bad=$((bad+1)); } ; }
echo "## unit tests";                run unit      scripts/test.sh
echo "## e2e: tcp/proxy/fail-closed"; mkdir -p "$T/a"; GZG_LOG_DIR="$T/a" run e2e scripts/netns-lab.sh crates/gozargahd/tests/e2e.sh
echo "## e2e: udp (supported)";       mkdir -p "$T/b"; GZG_LOG_DIR="$T/b" run udp scripts/netns-lab.sh crates/gozargahd/tests/e2e-udp.sh
echo "## e2e: udp (no upstream support)"; mkdir -p "$T/c"; GZG_SOCKS_OPTS=noudp GZG_LOG_DIR="$T/c" run udp-noudp scripts/netns-lab.sh crates/gozargahd/tests/e2e-udp.sh
echo "## e2e: bypass list";           mkdir -p "$T/d"; GZG_LOG_DIR="$T/d" run bypass scripts/netns-lab.sh crates/gozargahd/tests/e2e-bypass.sh
echo "## e2e: phase 2 DNS/DoH/leak/kill switch"; mkdir -p "$T/e"; GZG_LOG_DIR="$T/e" run dns scripts/netns-lab.sh crates/gozargahd/tests/e2e-dns.sh
echo "## e2e: DoH through the proxy";  mkdir -p "$T/f"; GZG_LOG_DIR="$T/f" run dnsproxy scripts/netns-lab.sh crates/gozargahd/tests/e2e-dns-proxy.sh
echo "## e2e: network changes";        mkdir -p "$T/g"; GZG_LOG_DIR="$T/g" run netchange scripts/netns-lab.sh crates/gozargahd/tests/e2e-netchange.sh
echo "## e2e: emergency restore script";  mkdir -p "$T/r1"; GZG_LOG_DIR="$T/r1" RESTORE="$PWD/scripts/restore-network.sh" run restore env GZG_LAB_PIDNS=1 scripts/netns-lab.sh crates/gozargahd/tests/e2e-restore.sh
echo "## e2e: existing flows survive enable/disable"; mkdir -p "$T/r2"; GZG_LOG_DIR="$T/r2" run existing scripts/netns-lab.sh crates/gozargahd/tests/e2e-existing-flows.sh
echo "## e2e: inbound services unaffected"; mkdir -p "$T/r3"; GZG_LOG_DIR="$T/r3" run inbound scripts/netns-lab.sh crates/gozargahd/tests/e2e-inbound.sh
echo "## e2e: HTTP/WebSocket API against the real daemon"; mkdir -p "$T/r4"; GZG_LOG_DIR="$T/r4" run api scripts/netns-lab.sh crates/gozargahd/tests/e2e-api.sh
echo "## e2e: 1500 simultaneous flows under a 1024 descriptor limit (the daemon must not die)"; mkdir -p "$T/r5"; GZG_LOG_DIR="$T/r5" run fdlimit scripts/netns-lab.sh crates/gozargahd/tests/e2e-fdlimit.sh
echo "## e2e: block profile, rules made from blocked connections (domain / sub-domain / address)"; mkdir -p "$T/r6"; GZG_LOG_DIR="$T/r6" run blockprofile scripts/netns-lab.sh crates/gozargahd/tests/e2e-blockprofile.sh
echo "## e2e: DNS scope, DNS follows capture, bypass list, no lookup storm"; mkdir -p "$T/r7"; GZG_LOG_DIR="$T/r7" run dnsscope scripts/netns-lab.sh crates/gozargahd/tests/e2e-dnsscope.sh
echo "## e2e: virtual profiles (one-click proxy switch) and bulk rule import"; mkdir -p "$T/r8"; GZG_LOG_DIR="$T/r8" run virtual scripts/netns-lab.sh crates/gozargahd/tests/e2e-virtual.sh
echo "## e2e: container capture (experimental)"; mkdir -p "$T/r9"; GZG_LOG_DIR="$T/r9" run containers scripts/netns-lab.sh crates/gozargahd/tests/e2e-containers.sh
echo "## e2e: container capture modes (tproxy, redirect, br_netfilter)"; mkdir -p "$T/r13"; GZG_LOG_DIR="$T/r13" run container-modes scripts/netns-lab.sh crates/gozargahd/tests/e2e-container-modes.sh
echo "## e2e: DNS records, server rules, plain servers, dnsmasq file, fallback chain"; mkdir -p "$T/r14"; GZG_LOG_DIR="$T/r14" run dns-servers scripts/netns-lab.sh crates/gozargahd/tests/e2e-dns-servers.sh
echo "## e2e: who asked a DNS query (connected UDP, TCP, bypass list)"; mkdir -p "$T/r10"; GZG_LOG_DIR="$T/r10" run dns-asker scripts/netns-lab.sh crates/gozargahd/tests/e2e-dns-asker.sh
echo "## e2e: a dead DoH server costs one wait, not one per lookup"; mkdir -p "$T/r11"; GZG_LOG_DIR="$T/r11" run dns-breaker scripts/netns-lab.sh crates/gozargahd/tests/e2e-dns-breaker.sh
echo "## e2e: export a profile and import it on another machine"; mkdir -p "$T/r12"; GZG_LOG_DIR="$T/r12" run profile-io scripts/netns-lab.sh crates/gozargahd/tests/e2e-profile-io.sh
echo "## e2e: a SERVER keeps answering its admin (inbound, ping, IPv6, crash, dead proxy)"; mkdir -p "$T/r9"; GZG_LOG_DIR="$T/r9" run server scripts/netns-lab.sh crates/gozargahd/tests/e2e-server.sh
echo "## e2e: the agent skill (skills/gozargah) matches the real CLI"; mkdir -p "$T/r10"; GZG_LOG_DIR="$T/r10" run skill scripts/netns-lab.sh crates/gozargahd/tests/e2e-skill.sh
echo "## phase-0 spike tests (regression, output is checked)"
spike() { n=$1; shift; mkdir -p "$T/$n"; GZG_LOG_DIR="$T/$n" timeout 60 scripts/netns-lab.sh spike/tests/$n.sh </dev/null >"$T/$n.out" 2>&1
  for want in "$@"; do grep -qF -- "$want" "$T/$n.out" || { echo "FAIL  $n: missing [$want]"; bad=$((bad+1)); return; }; done; echo "PASS  $n"; }
spike 01-tcp-tproxy "src=192.0.2.1 dst=198.51.100.5:80" "src=10.0.0.1 dst=198.51.100.5:80" "Connection reset"
spike 02-fail-closed "curl exit=56" "curl exit=28" "any src): 0"
spike 05-dns "src=192.0.2.1 dst=198.51.100.6:80" "status: SERVFAIL" "during steps 1-5: 0"
echo "## failed suites: $bad"
exit $bad
