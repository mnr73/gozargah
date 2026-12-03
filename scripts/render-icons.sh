#!/bin/sh
# Render the PNG icons of the desktop shell from the three source SVGs in design/icon/.
#   gozargah-app-icon.svg        -> icons/icon.png, 128x128.png, 128x128@2x.png   (dark tile, two-tone mark)
#   gozargah-app-icon-light.svg  -> icons/32x32.png, 16x16.png, 24x24.png         (blue tile: stronger at small sizes)
#   gozargah-mark.svg            -> icons/tray-{ok,degraded,off,offline}.png      (bare mark, one colour per state)
# Needs node and @resvg/resvg-js (npm install @resvg/resvg-js in any scratch dir; set RESVG_DIR to it).
set -e
cd "$(dirname "$0")/.."
RESVG_DIR=${RESVG_DIR:-${TMPDIR:-/tmp}/svgtool}
OUT=desktop/icons
mkdir -p "$OUT"
cat > "$RESVG_DIR/render.mjs" <<'JS'
import { Resvg } from "@resvg/resvg-js";
import fs from "node:fs";
const [,, src, out, size, color] = process.argv;
let svg = fs.readFileSync(src, "utf8");
if (color && color !== "none") svg = svg.replaceAll('stroke="#000"', `stroke="${color}"`);
fs.writeFileSync(out, new Resvg(svg, { fitTo: { mode: "width", value: Number(size) } }).render().asPng());
JS
r() { (cd "$RESVG_DIR" && node render.mjs "$OLDPWD/$1" "$OLDPWD/$2" "$3" "$4"); }
A=design/icon/gozargah-app-icon.svg
L=design/icon/gozargah-app-icon-light.svg
M=design/icon/gozargah-mark.svg
r $A $OUT/icon.png 512;        r $A $OUT/128x128.png 128;   r $A $OUT/128x128@2x.png 256
r $L $OUT/32x32.png 32;        r $L $OUT/24x24.png 24;      r $L $OUT/16x16.png 16
r $M $OUT/tray-ok.png 64 "#4cc38a";       r $M $OUT/tray-degraded.png 64 "#f5a623"
r $M $OUT/tray-off.png 64 "#7a828a";      r $M $OUT/tray-offline.png 64 "#ff6b6b"
# the web UI uses the same mark as favicon
cp design/icon/gozargah-app-icon.svg ui/public/favicon.svg
echo "icons written to $OUT"
