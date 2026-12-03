# راهنمای طرح‌ها

طرح‌ها با یک ابزار طراحی ساخته شده‌اند (اسم محصول در آن‌ها **Netloom** است).
- `design/original/netloom-desktop-bundle.html` و `netloom-web-bundle.html`: باندل کامل. **در مرورگر باز کنید** (خودکفا هستند، با فونت‌ها). سه «direction» در آن هست؛ direction انتخاب‌شده **Breeze Pro** (تم تیرهٔ شبیه KDE Breeze) است.
- `design/mockups/*.html`: template هر صفحه که از باندل بیرون کشیده شده (برای خواندن ساختار/متن/رنگ‌ها؛ بدون JS runtime کامل رندر نمی‌شوند). template‌ها از یک runtime کوچک با syntax شبیه Vue (`{{x}}`، آرایه‌های داده در `<script>`) استفاده می‌کنند — داده‌های نمونه و متن‌ها را از همان‌جا بخوانید.

## صفحات (۱۲)
| فایل | صفحه | نکات کلیدی |
|---|---|---|
| Breeze_Pro_Dashboard | داشبورد | کارت‌ها: Active profile + mode، Leak protection (Protected / kill switch fail-closed / IPv6 blocked / verified HH:MM)، DNS (DoH، queries/h، % encrypted، fallbacks)، Default proxy (latency، exit IP)، Traffic ↓/↑، شمارش کانکشن‌ها (proxy/direct/blocked/awaiting)، «Needs your decision»، Recent events |
| Breeze_Pro_Traffic_Monitor | مانیتور ترافیک | جدول: Application, Destination, Port, ↑/↓, Duration, Route. پنل «Why this decision» (process → rule → route → host، exe path، interface، local addr، «Verified by nftables»). «Create rule from this connection» (Via proxy / Allow direct / Block / Copy IP / Copy domain / Copy as JSON) |
| Breeze_Pro_Routing_Rules | قوانین | لیست اولویت‌دار، گروه‌ها، ویزارد New rule: Match → Action → Proxy → Duration؛ Advanced: priority, group, interface, protocol؛ «Insert at #N» |
| Breeze_Pro_Proxies | پروکسی‌ها | لیست endpointها با latency/exit IP/health |
| Breeze_Pro_DNS | DNS | DoH providers، query log، leak test |
| Breeze_Pro_Security_amp_Leak_Protection | امنیت | kill switch، IPv6، leak tests، وضعیت verify‌شده |
| Breeze_Pro_Profiles | پروفایل‌ها | Development / Strict Security / …، سوییچ سریع |
| Breeze_Pro_Network | شبکه | interfaceها، routeها، شبکهٔ فعلی (Wi-Fi) |
| Breeze_Pro_Settings | تنظیمات | capture mode، web access (localhost:7878)، API info، firewall backend `nftables · table inet netloom`، process detection |
| Netloom_Web_Sign_in | ورود وب ریموت | password + TOTP، نام سرور «vps-fra-01 · Netloom Core 0.9.0» |
| Netloom_Web_Dashboard_headless_server_ | داشبورد وب | همان داشبورد در مرورگر، برای سرور |
| Netloom_Desktop_vs_Web_features_and_connection_states | مقایسه | جدول قابلیت‌های دسکتاپ vs وب، حالت‌های اتصال (connected/reconnecting/offline/auth expired) |

## پالت رنگ (Breeze Pro، تیره)
| نقش | رنگ |
|---|---|
| پس‌زمینه‌ها | `#141618` `#1a1d20` `#1f2326` `#24282c` `#262a2e` |
| border | `#2b3035` `#2f353a` `#33393f` |
| متن | `#eef1f4` (اصلی) `#a3acb5` (ثانویه) `#8a949d` (muted) |
| accent (آبی Breeze) | `#3daee9`، `#7cc8f0`، پس‌زمینهٔ انتخاب `#1d2a35` |
| proxy / info | `#6aa8ff` `#8cbcff` |
| direct / success | `#4cc38a` `#5fd39a` (bg `#182a21`) |
| warning / awaiting | `#f5a524` `#f7b84b` (bg `#1d1404`) |
| block / danger | `#ff6b6b` `#ff8a8a` |
| بنفش (گروه/پروفایل) | `#9a7cf0` |
فونت‌ها: **Inter** (UI) و **JetBrains Mono** (IP، پورت، مسیرها). تم روشن هم باید بعداً اضافه شود (dark پیش‌فرض).

## اصلاحاتی که باید روی طرح اعمال شود (طبق تصمیم‌ها)
1. **پروتکل‌ها**: هر جا «Shadowsocks, VLESS, VMess, Trojan · built into the core» یا پروکسی‌هایی مثل «Germany VLESS» آمده → فقط `SOCKS5` / `HTTP` / `HTTPS`. نام پروکسی آزاد است ولی نوعش یکی از این سه است؛ مثال پیش‌فرض: «v2rayN · SOCKS5 · 127.0.0.1:10808». دکمه‌های Import link / QR / subscription حذف.
2. **Capture mode** در Settings الان سه گزینه دارد: `All apps (TUN) — recommended` / `System proxy only` / `Both`. در MVP:
   - گزینهٔ اول را «**All apps (transparent)** — recommended» بنامید (مکانیزم ما nftables+TPROXY است، نه TUN؛ تا وقتی TUN پیاده نشده نام TUN نیاید).
   - «System proxy only» (تنظیم proxy دسکتاپ از طریق gsettings/kwriteconfig/env) → بعد از MVP، و چون D3 «هر DE» است باید چند backend داشته باشد؛ فعلاً disabled با برچسب «Coming later».
3. **مخصوص Plasma**: «Uses the Plasma notification sound» و هر اشاره به Plasma → عبارت عمومی (freedesktop). Tray باید روی هر DE با StatusNotifier کار کند (GNOME با extension AppIndicator — در UI توضیح داده شود).
4. **Process detection**: «eBPF socket tracing (falls back to /proc)» → در MVP «netlink sock_diag + /proc» (eBPF فاز ۷). متن را با وضعیت واقعی پر کنید، نه ثابت.
5. **Interactive / «Needs your decision» / firewall modes**: بعد از MVP (فاز ۵). در MVP این کارت‌ها پنهان باشند یا با پیام «coming in a later phase»؛ default action پروفایل فقط Proxy/Direct/Block است.
6. `inet netloom` → `inet gozargah`. پورت وب 7878 و مسیر `/api/v1` حفظ شود.
7. نام محصول در UI: **Gozargah** (فارسی: گذرگاه) به جای Netloom در همهٔ متن‌ها (عنوان، sign-in، «Gozargah Core 0.x»).

## ایده‌های ZeroOmega که باید حفظ شوند
- سوییچ پروفایل با یک کلیک از tray/popup (Direct / System / پروفایل‌ها).
- پروفایل «Auto switch»: لیست rule + یک fallback.
- ساخت سریع rule برای «این دامنه/این برنامه» از روی چیزی که الان دیده می‌شود.
- رنگ برای هر پروفایل/پروکسی که در tray و لیست‌ها تکرار می‌شود.
