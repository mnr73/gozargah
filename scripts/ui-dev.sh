#!/bin/sh
# One command for UI work: real daemon in the lab + host bridge + Vite dev server. Ctrl+C stops everything.
#   scripts/ui-dev.sh            then open http://127.0.0.1:5173  (password: demo-password-1)
cd "$(dirname "$0")/.." || exit 1
export GZG_LOG_DIR=${GZG_LOG_DIR:-${TMPDIR:-/tmp}/gzg-ui-lab}
cargo build --offline || exit 1
rm -rf "$GZG_LOG_DIR"; mkdir -p "$GZG_LOG_DIR"
scripts/netns-lab.sh scripts/ui-dev-lab.sh >"$GZG_LOG_DIR/lab.out" 2>&1 & LAB=$!
for i in $(seq 1 40); do grep -q "lab ready" "$GZG_LOG_DIR/lab.out" 2>/dev/null && break; sleep 0.5; done
grep -q "lab ready" "$GZG_LOG_DIR/lab.out" || { echo "the lab did not come up:"; cat "$GZG_LOG_DIR/lab.out"; kill $LAB; exit 1; }
scripts/ui-dev-bridge.sh & BR=$!
trap 'kill $LAB $BR 2>/dev/null; exit 0' INT TERM
echo "lab and bridge are up; starting the UI on http://127.0.0.1:5173 (password demo-password-1)"
cd ui && node node_modules/vite/bin/vite.js
kill $LAB $BR 2>/dev/null
