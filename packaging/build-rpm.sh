#!/bin/sh
# Build the Fedora packages (gozargah-*.rpm and gozargah-desktop-*.rpm) into dist/ from the already built release
# binaries. rpmbuild runs inside a Fedora container, so the host needs only docker (and the usual release build).
# Usage: packaging/build-rpm.sh [--skip-build]     env: FEDORA=42  DOCKER_NET=host  RPM_PROXY=socks5h://127.0.0.1:10808
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
VERSION=$(sed -n '/^\[workspace.package\]/,/^$/s/^version = "\(.*\)"/\1/p' Cargo.toml)
FEDORA=${FEDORA:-42}
if [ "${1:-}" != --skip-build ]; then
    (cd ui && node node_modules/vite/bin/vite.js build)
    cargo build --release -p gozargahd -p gozargah-cli
    (cd desktop && cargo build --release --features tauri/custom-protocol)
fi
STAGE=${TMPDIR:-/tmp}/gozargah-rpm-stage
sh packaging/stage.sh "$STAGE"
mkdir -p dist
# rpm refuses a version with a dash; ours is plain x.y.z
docker run --rm ${DOCKER_NET:+--network "$DOCKER_NET"} \
    -v "$ROOT/packaging/rpm:/spec:ro" -v "$STAGE:/stage:ro" -v "$ROOT/dist:/out" \
    -e "RPM_PROXY=${RPM_PROXY:-}" "fedora:$FEDORA" sh -c '
        set -eu
        [ -n "$RPM_PROXY" ] && echo "proxy=$RPM_PROXY" >> /etc/dnf/dnf.conf
        dnf -q -y install rpm-build >/dev/null
        rpmbuild -bb /spec/gozargah.spec --define "gz_version '"$VERSION"'" --define "gz_stage /stage" \
            --define "_topdir /tmp/rpmbuild" >/tmp/rpmbuild.log 2>&1 || { cat /tmp/rpmbuild.log; exit 1; }
        cp /tmp/rpmbuild/RPMS/*/*.rpm /out/
    '
ls -la dist/*.rpm
