#!/bin/sh
# Lay out the files of both packages in one neutral tree (merged-/usr paths, as Fedora and Arch need them).
# The rpm and Arch builders pack THIS tree, so they carry exactly the same binaries as the deb.
# Usage: packaging/stage.sh <out-dir>      (run after the release build; build-rpm.sh / build-arch.sh call it)
set -eu
cd "$(dirname "$0")/.."
OUT=${1:?usage: stage.sh <out-dir>}
rm -rf "$OUT"
D=$OUT/gozargah; K=$OUT/gozargah-desktop
install -d "$D/usr/bin" "$D/usr/lib/gozargah" "$D/usr/share/gozargah" "$D/usr/share/doc/gozargah" \
    "$D/usr/lib/systemd/system" "$D/usr/share/polkit-1/actions" "$D/usr/share/licenses/gozargah"
install -m 0755 target/release/gozargahd target/release/gzg "$D/usr/bin/"
install -m 0755 scripts/panic-reset.sh "$D/usr/lib/gozargah/panic-reset.sh"
install -m 0755 packaging/gozargah-service "$D/usr/lib/gozargah/gozargah-service"
install -m 0644 packaging/gozargahd.service "$D/usr/lib/systemd/system/gozargahd.service"
install -m 0644 packaging/ir.shivadev.gozargah.policy "$D/usr/share/polkit-1/actions/"
cp -r ui/dist "$D/usr/share/gozargah/ui"
install -m 0644 README.md "$D/usr/share/doc/gozargah/README.md"
install -m 0644 LICENSE "$D/usr/share/doc/gozargah/copyright"
install -m 0644 LICENSE "$D/usr/share/licenses/gozargah/LICENSE"

install -d "$K/usr/bin" "$K/usr/share/applications"
install -m 0755 desktop/target/release/gozargah-desktop "$K/usr/bin/gozargah-desktop"
install -m 0644 packaging/gozargah-desktop.desktop "$K/usr/share/applications/gozargah-desktop.desktop"
for pair in 16:16x16 24:24x24 32:32x32 128:128x128 256:128x128@2x 512:icon; do
    px=${pair%%:*}; src=${pair#*:}
    install -d "$K/usr/share/icons/hicolor/${px}x${px}/apps"
    install -m 0644 "desktop/icons/$src.png" "$K/usr/share/icons/hicolor/${px}x${px}/apps/gozargah.png"
done
install -d "$K/usr/share/icons/hicolor/scalable/apps"
install -m 0644 design/icon/gozargah-app-icon.svg "$K/usr/share/icons/hicolor/scalable/apps/gozargah.svg"
echo "staged in $OUT"
