# فاز ۴ — UI مشترک (Vue) + دسکتاپ (Tauri) + وب

**هدف:** پیاده‌سازی طرح‌های Breeze Pro (با اصلاحات `docs/03-design-notes.md`) به‌صورت یک UI که هم در Tauri و هم در مرورگر (سرو شده توسط core) اجرا شود.
**پیش‌نیاز:** فاز ۳. قبل از شروع از صاحب پروژه بپرسید: آیا تم روشن هم در این فاز لازم است.

## اصول کد (سبک صاحب پروژه)
Vue 3 `<script setup lang="ts">`، Vite، Tailwind 4، Pinia، vue-router. double quotes، تورفتگی ۴ فاصله، importهای مرتب، همهٔ آیکون‌ها از یک ماژول (`ui/src/icons.ts`)، **بدون auto-import**، کامپوننت‌های عمومی با **slot** (مثلاً `Card`, `DataTable`, `Drawer`, `Wizard` با slotها به جای propهای دکمه‌ای).

## کارها
- [ ] ساختار: `ui/` (Vue app)، `desktop/` (Tauri 2، webview که `ui` را لود می‌کند). یک لایهٔ `transport` در UI: در Tauri از طریق command/Unix socket، در وب از طریق HTTP/WS. بقیهٔ UI از transport بی‌خبر است.
- [ ] design tokens از پالت `03-design-notes.md` در Tailwind theme؛ فونت Inter و JetBrains Mono محلی (OFL).
- [ ] layout: sidebar (Dashboard، Traffic، Rules، Proxies، DNS، Security، Profiles، Network، Settings)، top bar با پروفایل فعال، command palette (Ctrl+K).
- [ ] صفحات MVP (به ترتیب اولویت):
  1. Dashboard (بدون کارت «Needs your decision» تا فاز ۵)
  2. Traffic Monitor + drawer «Why this decision» + «Create rule from this connection»
  3. Routing Rules + ویزارد New rule (Match → Action → Proxy → Duration، Advanced)
  4. Proxies (SOCKS5/HTTP/HTTPS فقط، تست، latency، exit IP)
  5. Security & Leak Protection
  6. DNS
  7. Profiles (سوییچ سریع مثل ZeroOmega)
  8. Network
  9. Settings (capture mode با گزینه‌های غیرفعال «coming later»، web access، about/API)
- [ ] وب: صفحهٔ Sign in (password + TOTP)، banner حالت‌های اتصال (connected / reconnecting / offline / auth expired) طبق صفحهٔ «Desktop vs Web».
- [ ] دسکتاپ: tray (StatusNotifier؛ منوی سوییچ پروفایل و وضعیت محافظت با رنگ)، اعلان freedesktop برای ProxyDown/leak test fail، start at login (XDG autostart). اگر core در حال اجرا نیست: صفحهٔ راهنمای نصب/فعال‌سازی سرویس (pkexec برای `systemctl enable --now gozargahd`).
- [ ] هیچ نشانگر سبزی بدون `verified` از API (اصل امنیتی).
- [ ] i18n آماده (انگلیسی اول؛ فارسی/RTL بعداً — از ابتدا از logical CSS properties استفاده شود).

## معیار خروج
- همهٔ عملیات MVP از UI دسکتاپ و مرورگر قابل انجام؛ ظاهر نزدیک به طرح.
- build دسکتاپ روی KDE و GNOME (با AppIndicator) و یک WM سبک تست شده.

## Progress (part 2)

Done and verified in a browser against a real daemon (scripts/ui-dev.sh, demo lab, password demo-password-1):
Dashboard, Traffic Monitor (+ create rule from a connection, undo), Routing Rules (wizard, edit, toggle, delete, drag reorder),
Proxies, DNS, Security (rows read back from the firewall), Profiles, Network.

Bugs found by using it: open connections fell out of the 1000-row window (now kept); Network showed a live interface as
down (now ioctl IFF_UP|IFF_RUNNING in the right namespace); Card/TextInput attribute handling.

NOT done yet: Settings page, TOTP/password change in the UI, mobile layout, production build served by the daemon
(GOZARGAH_UI_DIR), Tauri shell, Network page visual review.
Gate: fmt, clippy -D warnings, run-all-tests (failed suites: 0), contract test (0 violations), vue-tsc, eslint, 29 vitest, vite build.

## Progress (part 3)

Done and verified: Settings (capture options, bypass list, port, password change that signs every session out, TOTP enrol / confirm /
disable with a real RFC 6238 code), mobile layout (390 px: no horizontal overflow on any of the 9 pages, menu button 44 px, Traffic rows
become cards), production build served by the daemon (GOZARGAH_UI_DIR via `GZG_UI_DIR=<dist> scripts/ui-dev.sh`: SPA fallback for deep links,
no CSP violations, WebSocket live).

Found by using it: the Settings password change must do a full page load (stores and the WebSocket belong to the old session);
`run-all-tests.sh` kills every gozargahd (restore test), including a running dev lab; 4 pages overflowed on phones.

NOT done: the Tauri shell (`desktop/`: transport over the Unix socket, tray, notifications, autostart, "service not running" page);
a Persian/RTL pass; Network page visual review by a human; the UI was only checked in Chromium.
Known gap: `/assets/<missing>` returns index.html with 200 (SPA fallback is too wide for asset paths).

Fix after part 3: on desktop the Traffic rows were stacked (230 px high) because the mobile `grid-cols-[1fr_auto]` was undone by
`md:grid-cols-none`, which beat the `md:[grid-template-columns:...]` utility. Now the two-column grid is `max-md:` only. Measured:
1360 px = 54 px rows / 6 columns, 800 px = same, 390 px = 100 px cards / 2 columns. Lesson: re-measure desktop after every mobile change.
