#!/bin/sh
# Build the Arch packages (gozargah-*.pkg.tar.zst and gozargah-desktop-*.pkg.tar.zst) into dist/ from the already
# built release binaries, inside an Arch container (makepkg refuses to run as root, so a user is made).
# Usage: packaging/build-arch.sh [--skip-build]     env: DOCKER_NET=host  PACMAN_PROXY=socks5h://127.0.0.1:10808
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
VERSION=$(sed -n '/^\[workspace.package\]/,/^$/s/^version = "\(.*\)"/\1/p' Cargo.toml)
VERSION=${GZ_VERSION_OVERRIDE:-$VERSION}   # only for tests of the updater
if [ "${1:-}" != --skip-build ]; then
    (cd ui && node node_modules/vite/bin/vite.js build)
    cargo build --release -p gozargahd -p gozargah-cli
    (cd desktop && cargo build --release --features tauri/custom-protocol)
fi
STAGE=${TMPDIR:-/tmp}/gozargah-arch-stage
sh packaging/stage.sh "$STAGE"
mkdir -p "${GZ_OUT:-dist}"
docker run --rm ${DOCKER_NET:+--network "$DOCKER_NET"} \
    -v "$ROOT/packaging/arch:/pk:ro" -v "$STAGE:/stage:ro" -v "$ROOT/${GZ_OUT:-dist}:/out" \
    -e "PACMAN_PROXY=${PACMAN_PROXY:-}" -e "GZ_VERSION=$VERSION" archlinux:latest sh -c '
        set -eu
        if [ -n "$PACMAN_PROXY" ]; then
            echo "XferCommand = /usr/bin/curl --socks5-hostname ${PACMAN_PROXY#*://} -L -C - -f -o %o %u" >> /etc/pacman.conf
        fi
        pacman -Sy --noconfirm --needed base-devel >/dev/null 2>&1
        useradd -m builder
        W=/home/builder/w; mkdir -p $W/pkg; cp /pk/gozargah.install $W/
        cp -r /stage/gozargah /stage/gozargah-desktop $W/pkg/
        chown -R builder $W
        # A PKGBUILD that only PACKS the staged tree: same binaries as the deb and rpm, nothing is compiled here
        for p in gozargah gozargah-desktop; do
            if [ $p = gozargah ]; then
                DEPS="nftables iproute2 systemd polkit"; DESC="Per-application traffic routing through your local proxy (daemon, gzg CLI, web UI)"; INST="install=gozargah.install"
            else
                DEPS="gozargah=$GZ_VERSION webkit2gtk-4.1 gtk3 libayatana-appindicator polkit"; DESC="Gozargah desktop app (tray, notifications, window)"; INST=""
            fi
            mkdir -p $W/$p; cp /pk/gozargah.install $W/$p/ 2>/dev/null || true
            cat > $W/$p/PKGBUILD <<EOF
pkgname=$p
pkgver=$GZ_VERSION
pkgrel=1
pkgdesc="$DESC"
arch=(x86_64)
url="https://github.com/mnr73/gozargah"
license=(MIT)
depends=($DEPS)
options=(!strip !debug)
$INST
package() { cp -a $W/pkg/$p/. "\$pkgdir/"; }
EOF
            chown -R builder $W/$p
            (cd $W/$p && su builder -c "makepkg -f --nodeps --noconfirm" >/tmp/makepkg-$p.log 2>&1) || { cat /tmp/makepkg-$p.log; exit 1; }
            cp $W/$p/*.pkg.tar.zst /out/
        done
    '
ls -la "${GZ_OUT:-dist}"/*.pkg.tar.zst
