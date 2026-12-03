#!/usr/bin/env bash
# =============================================================================
#  Gozargah - EMERGENCY RESTORE  (بازگرداندن همه‌چیز به حالت قبل)
#
#  اگر بعد از تست Gozargah اینترنت قطع شد، فقط این را اجرا کنید:
#
#        sudo bash ~/gozargah-restore.sh
#
#  این فایل مستقل است: به اینترنت، به ایجنت و به باینری‌های پروژه نیاز ندارد.
#  چند بار اجرا کردنش ضرر ندارد.
#
#  چه چیزهایی را پاک می‌کند (همهٔ آن چیزی که Gozargah می‌سازد، و فقط همان):
#    1. سرویس‌ها/تایمرهای gozargah* (daemon، سرویس آزمایشی، تایمر خودکار بازگردانی)
#    2. پروسه‌های gozargahd / gzg-spike
#    3. جدول nftables  «inet gozargah»  (هیچ جدول دیگری، مثل docker و libvirt، دست نمی‌خورد)
#    4. قانون مسیریابی  «fwmark 0x4741 lookup 2380»  و جدول route شمارهٔ 2380
#    5. فایل سوکت و فایل‌های موقت تست
#  چیزی که تغییر نمی‌دهد: resolv.conf، systemd-resolved، v2rayN/sing-box، sysctl، فایروال‌های دیگر.
# =============================================================================
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
QUIET=0; [ "${1:-}" = "--quiet" ] && QUIET=1
TABLE=gozargah; MARK_HEX=0x4741; RT=2380
say() { [ "$QUIET" = 1 ] || printf '%s\n' "$*"; }
ok()  { say "  [ok] $*"; }

# ---- root ----
if [ "$(id -u)" != 0 ]; then
  say "Root لازم است؛ با sudo دوباره اجرا می‌شود..."
  if command -v sudo >/dev/null 2>&1; then exec sudo bash "$0" "$@"; fi
  if command -v pkexec >/dev/null 2>&1; then exec pkexec bash "$0" "$@"; fi
  echo "نه sudo پیدا شد نه pkexec. با حساب root اجرا کنید: su -c 'bash $0'"; exit 1
fi
say "== Gozargah restore =="

# ---- 1. services / timers (skipped when systemd is not the manager, e.g. in the test lab) ----
if [ "${GZG_RESTORE_SKIP_SYSTEMD:-0}" != 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  for u in $(systemctl list-units --all --no-legend --plain 'gozargah*' 2>/dev/null | awk '{print $1}'); do
    case "$u" in *restore*) continue;; esac           # never stop ourselves when started by the dead-man timer
    systemctl stop "$u" >/dev/null 2>&1 && ok "stopped $u"
    systemctl reset-failed "$u" >/dev/null 2>&1
  done
  systemctl stop gozargah-restore-timer.timer >/dev/null 2>&1      # the dead-man timer of host-test.sh (not its service: that may be us)
else
  say "  (systemd رد شد)"
fi

# ---- 2. processes ----
for name in gozargahd gzg-spike; do
  if pgrep -x "$name" >/dev/null 2>&1; then pkill -TERM -x "$name"; sleep 0.5; pkill -KILL -x "$name" 2>/dev/null; ok "killed $name"; fi
done

# ---- 3. nftables: ONLY our table ----
if command -v nft >/dev/null 2>&1; then
  if nft list table inet "$TABLE" >/dev/null 2>&1; then nft delete table inet "$TABLE" && ok "nft table inet $TABLE deleted"; else ok "nft table inet $TABLE was not present"; fi
  nft delete table ip "$TABLE" >/dev/null 2>&1       # (older experiments used an ip table)
else
  say "  [!] nft پیدا نشد"
fi

# ---- 4. policy routing ----
n=0
for fam in -4 -6; do
  while ip $fam rule del fwmark "$MARK_HEX" lookup "$RT" >/dev/null 2>&1; do n=$((n+1)); [ "$n" -gt 50 ] && break; done
  ip $fam route flush table "$RT" >/dev/null 2>&1
done
[ "$n" -gt 0 ] && ok "removed $n policy rule(s)" || ok "no policy rule was present"
ip route flush cache >/dev/null 2>&1

# ---- 5. leftovers ----
rm -f /run/gozargah/control.sock 2>/dev/null
rm -rf /var/tmp/gozargah-host-test/run 2>/dev/null

# ---- verification: read the system again, do not assume ----
say ""
say "== بررسی نهایی (از خود سیستم خوانده می‌شود) =="
fail=0
if nft list tables 2>/dev/null | grep -q "gozargah"; then say "  [FAIL] جدول gozargah هنوز هست"; fail=1; else ok "هیچ جدول nft با نام gozargah وجود ندارد"; fi
if ip rule 2>/dev/null | grep -qE "fwmark 0x4741|lookup 2380"; then say "  [FAIL] قانون policy هنوز هست"; fail=1; else ok "هیچ ip rule مربوط به gozargah نیست"; fi
if [ -n "$(ip route show table $RT 2>/dev/null)" ]; then say "  [FAIL] جدول route ${RT} خالی نیست"; fail=1; else ok "جدول route ${RT} خالی است"; fi
if pgrep -x gozargahd >/dev/null 2>&1; then say "  [FAIL] gozargahd هنوز اجرا می‌شود"; fail=1; else ok "gozargahd اجرا نمی‌شود"; fi
say ""
if [ "$QUIET" != 1 ]; then
  say "جدول‌های nft که الان وجود دارند (باید فقط مال بقیهٔ برنامه‌ها باشند):"; nft list tables 2>/dev/null | sed 's/^/    /'
  say "ip rule فعلی:"; ip rule 2>/dev/null | sed 's/^/    /'
fi
gw=$(ip route 2>/dev/null | awk '/^default/ {print $3; exit}')
if [ -n "${gw:-}" ]; then
  if ping -c1 -W2 "$gw" >/dev/null 2>&1; then ok "گیت‌وی $gw در دسترس است"; else say "  [!] گیت‌وی $gw پاسخ ping نمی‌دهد (ممکن است ping را ببندد؛ مشکل از Gozargah نیست مگر خطای بالا باشد)"; fi
fi
if [ "$fail" = 0 ]; then say ""; say "همه‌چیز به حالت قبل برگشت. اگر اینترنت هنوز مشکل دارد، مشکل از Gozargah نیست:"; say "  - v2rayN/sing-box را چک کنید،  - systemctl restart NetworkManager را امتحان کنید."; exit 0; fi
say ""; say "بعضی موارد پاک نشدند (بالا را ببینید)."; exit 2
