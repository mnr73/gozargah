#!/bin/sh
# Rootless lab. Usage: scripts/netns-lab.sh <script> [args]
# Enters a private user+net+mount namespace "A" (we are root inside, host untouched),
# builds namespace "B" ("internet") connected by veth, then execs <script> in A.
#   A: veth0 10.0.0.1/24 ; route 198.51.100.0/24 via 10.0.0.2
#   B: veth1 10.0.0.2/24 ; lo has 198.51.100.5 (target) and 192.0.2.1 (upstream exit IP)
#   B runs: SOCKS5 upstream 10.0.0.2:10808 (exit src 192.0.2.1), target servers on 198.51.100.5:80 / :443
# Exports to <script>: LAB_B_PID, B (= "nsenter -t PID -n"), LAB_DIR.
set -e
if [ -z "$GZG_IN_LAB" ]; then
  export GZG_IN_LAB=1
  # GZG_LAB_PIDNS=1: also a private PID namespace, so `pgrep`/`pkill` inside the lab cannot see or touch the host's
  # processes (the emergency-restore test kills every `gozargahd` it finds, and the real service may be running)
  if [ -n "$GZG_LAB_PIDNS" ]; then
    exec unshare -Urnm -p -f --mount-proc --kill-child "$0" "$@"
  fi
  exec unshare -Urnm --kill-child "$0" "$@"
fi
# a proxy variable inherited from the caller would send lab curls to the REAL proxy and fake every result
unset ALL_PROXY HTTPS_PROXY HTTP_PROXY all_proxy https_proxy http_proxy NO_PROXY no_proxy
LAB_DIR=$(cd "$(dirname "$0")/.." && pwd); export LAB_DIR
ip link set lo up
LOGD=${GZG_LOG_DIR:-/tmp}; export LOGD
unshare -n sleep 100000 >/dev/null 2>&1 & export LAB_B_PID=$!
sleep 0.3
ip link add veth0 type veth peer name veth1
ip link set veth1 netns $LAB_B_PID
ip addr add 10.0.0.1/24 dev veth0; ip link set veth0 up
export B="nsenter -t $LAB_B_PID -n"
$B ip link set lo up
$B ip addr add 10.0.0.2/24 dev veth1; $B ip link set veth1 up
$B ip addr add 198.51.100.5/32 dev lo; $B ip addr add 192.0.2.1/32 dev lo; $B ip addr add 198.51.100.6/32 dev lo; $B ip addr add 198.51.100.7/32 dev lo
ip route add 198.51.100.0/24 via 10.0.0.2; ip route add default via 10.0.0.2
$B python3 "$LAB_DIR/spike/lab/socks5_server.py" 10.0.0.2 10808 192.0.2.1 $GZG_SOCKS_OPTS >"$LOGD/socks.log" 2>&1 &
export SOCKS_PID=$!
$B python3 "$LAB_DIR/spike/lab/dns_server.py" 198.51.100.5 >"$LOGD/dns.log" 2>&1 &
$B python3 "$LAB_DIR/spike/lab/doh_server.py" 198.51.100.5 8053 >"$LOGD/doh.log" 2>&1 &
export DOH_PID=$!
sh "$LAB_DIR/spike/lab/make-certs.sh" "$LOGD/certs" >/dev/null 2>&1
export CERTS="$LOGD/certs"
$B python3 "$LAB_DIR/spike/lab/doh_tls_server.py" 198.51.100.5 443 "$CERTS/srv.pem" "$CERTS/srv.key" >"$LOGD/dohtls.log" 2>&1 &
export DOHTLS_PID=$!
$B python3 "$LAB_DIR/spike/lab/doh_tls_server.py" 198.51.100.5 4443 "$CERTS/evil.pem" "$CERTS/evil.key" >"$LOGD/dohevil.log" 2>&1 &
$B python3 "$LAB_DIR/spike/lab/udp_target.py" 198.51.100.5 9999 5353 >"$LOGD/udptarget.log" 2>&1 &
$B python3 "$LAB_DIR/spike/lab/target_server.py" 0.0.0.0 80 >"$LOGD/target.log" 2>&1 &
# resolv.conf points at an unreachable "ISP resolver": anything that works must have been redirected
printf "nameserver 192.168.99.99\n" > "${GZG_LOG_DIR:-/tmp}/resolv.conf"; mount --bind "${GZG_LOG_DIR:-/tmp}/resolv.conf" /etc/resolv.conf 2>/dev/null || echo "WARN: could not bind-mount resolv.conf"
sleep 0.5
set +e
"$@"
rc=$?
kill $LAB_B_PID 2>/dev/null || true
exit $rc
