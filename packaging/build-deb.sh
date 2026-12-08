#!/bin/sh
# Build two Debian packages into dist/:
#   gozargah          daemon, gzg CLI, web UI files, systemd unit, polkit action, panic-reset (no GUI libraries)
#   gozargah-desktop  the Tauri shell (tray, notifications, window) + .desktop + icons; depends on gozargah
# Usage: packaging/build-deb.sh [--skip-build]     (needs: cargo, node, dpkg-deb, fakeroot)
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
VERSION=$(sed -n '/^\[workspace.package\]/,/^$/s/^version = "\(.*\)"/\1/p' Cargo.toml)
ARCH=$(dpkg --print-architecture)
OUT=$ROOT/dist
STAGE=${TMPDIR:-/tmp}/gozargah-deb
rm -rf "$STAGE" "$OUT"; mkdir -p "$OUT"

if [ "${1:-}" != --skip-build ]; then
    (cd ui && node node_modules/vite/bin/vite.js build)
    cargo build --release -p gozargahd -p gozargah-cli
    # custom-protocol = embed ui/dist; without it the window would try to load the dev server
    (cd desktop && cargo build --release --features tauri/custom-protocol)
fi

# ---------------------------------------------------------------- gozargah
D=$STAGE/gozargah
install -d "$D/DEBIAN" "$D/usr/bin" "$D/usr/lib/gozargah" "$D/usr/share/gozargah" "$D/usr/share/doc/gozargah" \
    "$D/lib/systemd/system" "$D/usr/share/polkit-1/actions"
install -m 0755 target/release/gozargahd target/release/gzg "$D/usr/bin/"
install -m 0755 scripts/panic-reset.sh "$D/usr/lib/gozargah/panic-reset.sh"
install -m 0755 packaging/gozargah-service "$D/usr/lib/gozargah/gozargah-service"
install -m 0644 packaging/gozargahd.service "$D/lib/systemd/system/gozargahd.service"
install -m 0644 packaging/ir.shivadev.gozargah.policy "$D/usr/share/polkit-1/actions/"
cp -r ui/dist "$D/usr/share/gozargah/ui"
install -m 0644 README.md "$D/usr/share/doc/gozargah/README.md" 2>/dev/null || echo "Gozargah" > "$D/usr/share/doc/gozargah/README.md"
printf 'Files: *\nCopyright: mnrtech\nLicense: MIT\n' > "$D/usr/share/doc/gozargah/copyright"
for s in postinst prerm postrm; do install -m 0755 packaging/deb/$s "$D/DEBIAN/$s"; done
cat > "$D/DEBIAN/control" <<EOF
Package: gozargah
Version: $VERSION
Architecture: $ARCH
Maintainer: mnrtech <mnrmilad@gmail.com>
Depends: nftables, iproute2, adduser, systemd, polkitd | policykit-1
Recommends: gozargah-desktop
Section: net
Priority: optional
Description: Per-application traffic routing through your local proxy
 Routes each program through SOCKS5/HTTP proxies you already run (v2rayN, sing-box),
 with rules by program, domain, address and port, DNS over HTTPS, and a kill switch.
 A dead proxy blocks the traffic; it is never sent directly.
 Installing changes nothing on the network: the service is started by the user.
EOF
printf '/lib/systemd/system/gozargahd.service\n' > /dev/null

# ---------------------------------------------------------------- gozargah-desktop
K=$STAGE/gozargah-desktop
install -d "$K/DEBIAN" "$K/usr/bin" "$K/usr/share/applications" "$K/usr/share/doc/gozargah-desktop"
install -m 0755 desktop/target/release/gozargah-desktop "$K/usr/bin/gozargah-desktop"
install -m 0644 packaging/gozargah-desktop.desktop "$K/usr/share/applications/gozargah-desktop.desktop"
for pair in 16:16x16 24:24x24 32:32x32 128:128x128 256:128x128@2x 512:icon; do
    px=${pair%%:*}; src=${pair#*:}
    install -d "$K/usr/share/icons/hicolor/${px}x${px}/apps"
    install -m 0644 "desktop/icons/$src.png" "$K/usr/share/icons/hicolor/${px}x${px}/apps/gozargah.png"
done
install -d "$K/usr/share/icons/hicolor/scalable/apps"
install -m 0644 design/icon/gozargah-app-icon.svg "$K/usr/share/icons/hicolor/scalable/apps/gozargah.svg"
cp "$D/usr/share/doc/gozargah/copyright" "$K/usr/share/doc/gozargah-desktop/copyright"

# shared-library dependencies from the real binary (the tray library is dlopen()ed, so it is added by hand)
mkdir -p "$STAGE/debian"; printf 'Source: gozargah\n\nPackage: gozargah-desktop\nArchitecture: any\n' > "$STAGE/debian/control"
LIBS=$(cd "$STAGE" && dpkg-shlibdeps -O -e"$K/usr/bin/gozargah-desktop" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')
cat > "$K/DEBIAN/control" <<EOF
Package: gozargah-desktop
Version: $VERSION
Architecture: $ARCH
Maintainer: mnrtech <mnrmilad@gmail.com>
Depends: gozargah (= $VERSION), pkexec | policykit-1, libayatana-appindicator3-1, $LIBS
Section: net
Priority: optional
Description: Gozargah desktop app (tray, notifications, window)
 The window and system-tray icon for the gozargah service. Shows what is routed where and
 warns when a proxy goes down or protection is degraded.
EOF

for p in gozargah gozargah-desktop; do
    fakeroot dpkg-deb --build -Zxz "$STAGE/$p" "$OUT/${p}_${VERSION}_${ARCH}.deb" >/dev/null
done
ls -la "$OUT"
