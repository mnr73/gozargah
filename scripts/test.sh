#!/bin/sh
# Run the Rust tests the way CI/dev should: inside a private user+net namespace.
# Several tests open SO_MARK / IP_TRANSPARENT sockets, which need CAP_NET_ADMIN; here we have it
# inside the namespace and the host is untouched. Usage: scripts/test.sh [cargo test args]
cd "$(dirname "$0")/.." || exit 1
exec unshare -Urn sh -c 'ip link set lo up && cargo test --offline "$@"' sh "$@"
