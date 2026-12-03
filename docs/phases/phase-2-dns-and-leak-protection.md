# فاز ۲ — DNS، قوانین دامنه‌ای و محافظت در برابر نشت

**هدف:** DoH، قوانین دامنه‌ای دقیق، kill switch، کنترل IPv6، تست leak — همه با وضعیت verify‌شده.
**پیش‌نیاز:** فاز ۱. جزئیات طراحی در `docs/04-security-model.md` و بخش DNS در `02-architecture.md`.

## کارها
- [x] **resolver داخلی** (hickory-proto): گوش روی پورت محلی؛ nft همهٔ 53 خروجی (UDP/TCP، v4/v6) را به آن redirect کند (به جز خود core).
- [x] **upstream DoH**: providerهای از پیش تعریف‌شده (Cloudflare، Google، Quad9، AdGuard، NextDNS سفارشی) + URL سفارشی؛ bootstrap IP ثابت (بدون DNS سیستم). درخواست DoH طبق یک تنظیم «DNS route» از پروکسی یا direct می‌رود (پیش‌فرض: همان پروکسی پیش‌فرض پروفایل).
- [x] cache با TTL، نگاشت IP→domain (و domain→IPs)، query log (ring buffer) با: زمان، پروسه (اگر قابل تشخیص)، نام، نوع، جواب، upstream، latency، encrypted yes/no.
- [x] **سیاست fallback**: پیش‌فرض بدون fallback (SERVFAIL). اگر کاربر روشن کند: شمارش fallbackها و نمایش در وضعیت.
- [~] (اختیاری در این فاز) DoT. DNSCrypt/DoQ → بعداً.
- [x] **match دامنه** در relay: از نگاشت DNS + **sniff** SNI (TLS ClientHello) و Host (HTTP) با بافر کوچک قبل از تصمیم؛ ارسال domain به SOCKS5.
- [x] سیاست DoH مرورگرها: گزینهٔ «Block known DoH/DoT endpoints so apps use Gozargah DNS» (لیست قابل به‌روزرسانی، 853 بلاک).
- [x] **IPv6**: حالت `Block` (پیش‌فرض) و `Route` (اگر فاز ۰ ممکن دانست). verify با خواندن nft و یک تست اتصال v6.
- [~] **kill switch**: حالت‌های Off / On / On+persistent (جدول حداقلی روی stop و پیش از شبکه در boot). verify.
- [x] **leak tests** (دستی + خودکار بعد از NetworkChanged):
  - DNS: پرس‌وجوهایی که resolver را دور زده‌اند = 0 (شمارنده در nft با `counter` روی قانون drop/redirect) + تست واقعی resolve.
  - IP: exit IP هر upstream ≠ IP مستقیم.
  - IPv6: اتصال v6 بیرونی ممکن نیست (در حالت Block).
  - WebRTC/STUN: UDP بدون پشتیبانی upstream drop می‌شود.
- [x] **NetworkChanged**: گوش به netlink (link/addr/route)، اعمال دوبارهٔ قوانین، verify، اجرای leak test، رویداد.
- [x] `SecurityStatus` کامل: `{kill_switch: {configured, verified, at}, ipv6: {...}, dns: {encrypted_pct, fallbacks, upstream, verified}, leak_tests: [{kind, result, at}]}`.

## معیار خروج
- هیچ بستهٔ DNS ساده روی interface خارجی (tcpdump در چند سناریو: عادی، upstream down، DoH down، تغییر شبکه).
- قوانین دامنه‌ای (suffix، مثلاً `*.google.com → proxy`) روی Firefox/Chrome/curl درست کار می‌کنند؛ موارد شکست (ECH، DoH داخلی مرورگر) مستند شده‌اند.
- خاموش کردن دستی nft table از بیرون ⇒ وضعیت ظرف چند ثانیه `Unverified/Degraded` شود و قوانین دوباره اعمال شوند.


## Results / findings
**تاریخ:** 2026-12-03 · همهٔ تست‌ها در lab بدون sudo؛ به host دست نخورد. `scripts/run-all-tests.sh` ⇒ **۰ suite ناموفق** (۹۶ تست واحد + ۷ suite سرتاسری + ۳ رگرسیون فاز ۰). clippy `-D warnings` و fmt تمیز.

### ساخته شد (و چطور ثابت شد)
| بخش | شواهد |
|---|---|
| **resolver داخلی** روی `127.0.0.1:7891` (UDP+TCP) + `redirect` همهٔ پورت ۵۳ خروجی با nft (جدا از capture) | `dig @9.9.9.9` روی UDP و TCP جواب گرفت با `resolv.conf` عمداً خراب؛ **۰ بستهٔ plain DNS روی سیم** (با کنترل مثبت: بدون intercept sniffer ۲ بسته دید) |
| **DoH واقعی** با TLS (rustls، ریشه‌های سیستم + `ca_file` اختیاری)، HTTP/1.1 keep-alive، chunked، حد اندازه | e2e با سرور TLS و CA آزمایشگاهی؛ ۳ نام = ۱ اتصال CONNECT به پراکسی (reuse) |
| **تأیید گواهی**: گواهی از CA ناشناس رد می‌شود | سرور «evil» با همان نام: `UnknownIssuer` ⇒ SERVFAIL و **سرور evil هیچ پرس‌وجویی ندید** |
| **مسیر DoH**: `auto` / `direct` / `proxy:<id>`؛ با پراکسی، **نام** سرور به SOCKS داده می‌شود | `CONNECT doh.lab.test:443` در لاگ پراکسی؛ بدون bootstrap، مستقیم ممکن نبود و فقط مسیر پراکسی جواب داد |
| **پراکسی‌ها همه down ⇒ DoH شکست می‌خورد، direct نمی‌شود** | `every proxy is down, so DoH has no route (it will not go direct)`؛ ۰ بستهٔ 443/53 مستقیم |
| **بدون fallback** (پیش‌فرض)؛ `fallback_plain` فقط با روشن کردن، شمارش و برچسب `plain_fallback`، `encrypted %` پایین می‌آید | سرور plain دقیقاً ۱ پرس‌وجو دید (همان fallback اختیاری) |
| cache با TTL (قدیمی‌شدن، کف ۱، سقف ظرفیت، SERVFAIL کش نمی‌شود)، query log با برنامه | تست واحد + e2e (cache hit) |
| **قانون دامنه‌ای از DNS**: IP→domain، و **ارسال نام به SOCKS** | `CONNECT app.test:80`؛ `blocked.test` با قانون suffix بلاک |
| **sniffing** SNI/Host برای IP سخت‌کد‌شده (فقط برای تطبیق قانون؛ به پراکسی آدرس برنامه می‌رود) | `curl --resolve` ⇒ proxy؛ همان IP با Host دیگر ⇒ direct. parser با هر پیشوند از ClientHello و داده‌های خراب بدون panic |
| **DoT (۸۵۳) بلاک** (TCP reset / ICMP)، **known-DoH بلاک** (اختیاری) | `connect(:853)` ⇒ refused |
| **IPv6**: Block (قانون ‌`gzg-v6`) | `curl -6` fail؛ **کنترل:** با `ipv6=pass` همان curl کار کرد ⇒ علت بلاک بود |
| **kill switch**: ICMP/غیر TCP-UDP دراپ؛ SIGTERM قوانین را **نگه می‌دارد** (قطع، نه leak)؛ `gzg disable` پاک می‌کند | کنترل: ping قبل کار می‌کند؛ با kill switch دراپ؛ بعد از SIGTERM curl قطع (نه direct)؛ برگشت daemon دوباره VERIFIED |
| **leak tests**: dns / ip / ipv6 / udp / kill_switch با نتایج `Pass|Fail|Unknown` | **کنترل منفی:** حذف قانون redirect ⇒ test dns **FAIL** (و بعد heal ⇒ PASS)؛ بدون شواهد `Unknown`، هرگز سبز پیش‌فرض |
| **NetworkChanged** با netlink: تجمیع burst (۶ رویداد ⇒ ۱ بار)، re-apply + verify + leak test | ۴ سناریو در `e2e-netchange.sh` |
| `SecurityStatus`: وضعیت هر محافظت از **خواندن مجدد nft** می‌آید (وجود قانون با comment)، نه از تنظیمات | تست واحد: حذف قانون v6 از listing ⇒ `ipv6_block=false` |

### باگ‌های واقعی که تست‌ها گرفتند
1. **پاسخ‌های resolver داخلی گرفته (capture) می‌شدند** وقتی `lan-bypass` خاموش بود؛ فقط هر پرس‌وجوی دوم بعد از re-apply timeout می‌شد (۲۰ از ۴۰) و leak test false FAIL می‌داد. **علت:** سوکت‌های resolver علامت bypass نداشتند، پس بستهٔ پاسخ به آدرس غیر-LAN با قانون capture علامت می‌خورد و به TPROXY می‌رفت. با A/B روی متن ruleset ثابت شد (نه race، نه nft). **اصلاح:** `SO_MARK` روی سوکت‌های resolver (و روی سوکت listen تراپروکسی). **تست رگرسیون** اضافه شد؛ با برگرداندن باگ ۲۵ از ۲۵ lost و با اصلاح ۰.
2. **تغییر شبکه کل cache پاسخ‌های DNS را می‌ریخت** ⇒ وقتی پراکسی لحظه‌ای down بود حتی نام‌های قبلاً دیده‌شده resolve نمی‌شدند. حالا فقط اتصال‌های pool‌شدهٔ DoH بسته می‌شوند.
3. **نوشتن route خودمان (table 2380) «تغییر شبکه» حساب می‌شد** و باعث re-apply/leak test پس از هر apply می‌شد؛ حالا پیام‌های جدول خودمان فیلتر می‌شوند (تست واحد با پیام netlink ساخته‌شده + e2e: «بیکار ۴ ثانیه ⇒ ۰ handling»).
4. Parser sniff: درخواست HTTP ناقص (headers هنوز نرسیده) اشتباهاً «Host ندارد» می‌شد؛ حالا `NeedMore`.
5. `pkill`/`ALL_PROXY`/fmt-anchor: همان مواردی که در skill هست (دوباره به آن‌ها خوردیم، فقط fmt-anchor سه بار).

### کارهای انجام‌نشده / محدودیت‌ها (صادقانه)
- [ ] **DoH واقعی اینترنتی** (Cloudflare/Google/…): فقط با سرور TLS آزمایشگاهی تست شد؛ presetها و IPهای bootstrap وارد شده‌اند ولی **از اینترنت واقعی عبور نکرده‌اند**. تأیید گواهی با ریشه‌های سیستم هم فقط با `ca_file` تست شد.
- [ ] **Firefox/Chrome واقعی** (معیار خروج «روی Firefox/Chrome/curl»): فقط curl/dig/python. مرورگرها با DoH داخلی خودشان resolver ما را دور می‌زنند؛ فقط sniffing جلویشان را می‌گیرد، و با **ECH** نام اصلی پنهان می‌ماند. گزینهٔ `block_known_doh` آدرس‌های شناخته‌شده را می‌بندد (لیست ثابت، ناقص است).
- [ ] **QUIC/HTTP3** sniff نمی‌شود (UDP 443): قانون دامنه‌ای روی QUIC فقط با DNS کار می‌کند.
- [ ] **kill switch «persistent» تا قبل از boot** (unit زودهنگام) نیست؛ فقط «با SIGTERM می‌ماند». کرش/restart سیستم = قوانین kernel پاک می‌شوند تا daemon برگردد. ICMP کلاً دراپ می‌شود (ping و PMTU).
- [ ] **IPv6 `route`** پیاده نشده (فقط Block/Pass). leak test v6 فقط «رد شدن» را اثبات می‌کند؛ timeout را `Unknown` می‌گذارد.
- [ ] **leak test «IP»** در lab `Unknown` است (سرور probe آدرس متنی نمی‌دهد)؛ منطق با تست واحد پوشیده شد ولی روی اینترنت واقعی اجرا نشده.
- [ ] **DoT** به‌عنوان upstream (فقط بلاک ۸۵۳)؛ DNSCrypt/DoQ نه.
- [ ] `SO_ORIGINAL_DST` برای TCP در چرخهٔ fallback خوانده می‌شود؛ برای UDP آدرس اولین `nameserver` غیر-loopback در `/etc/resolv.conf` فرض می‌شود (با `systemd-resolved` = stub محلی ⇒ fallback ممکن نیست؛ خطای صریح، نه حدس).
- [ ] **تست روی host واقعی** (systemd، Docker/NAT، sing-box واقعی): همان فهرست فاز ۱؛ **و اکنون یک مورد مهم‌تر**: `systemd-resolved` stub (`127.0.0.53`) و مرورگرها فقط روی host دیده می‌شوند.
- [ ] مصرف CPU/RAM و تأخیر release اندازه‌گیری نشد.

### تصمیم‌ها/انحرافات
- **`rustls` با `ring`** (نه aws-lc، نه hickory): هیچ crateٔ جدید غیر از `rustls`/`tokio-rustls`/`rustls-pki-types` اضافه نشد؛ DNS wire را خودمان نوشتیم (کوچک، تست‌شده، بدون وابستگی).
- گواهی DoH **همیشه** تأیید می‌شود؛ گزینهٔ «insecure» عمداً وجود ندارد (برای سرور خصوصی `ca_file`).
- وضعیت هر محافظت از **قانون موجود در nft** خوانده می‌شود، نه از `Settings`. اگر کسی قانون را دستی پاک کند UI «ABSENT» نشان می‌دهد و daemon ظرف ~۵ ثانیه ترمیم می‌کند.


## Pre-host-test hardening (found while preparing the real-machine test)
Three issues found by reading the host and measuring in the lab; all fixed with a regression test each.
- **Enabling capture reset every open TCP connection** (ssh, downloads) when conntrack was not already tracking it.
  Measured in the lab with an A/B (conntrack active vs not). Fix: a `ctinit` chain that references `ct`, so tracking starts
  when the table loads, plus "only a bare SYN starts a captured flow" and `ct mark` to keep a captured flow captured.
  Test: `e2e-existing-flows.sh`. Limitation (pinned by the test): connections that were captured end at our relay, so
  `disable` closes them promptly; they are not handed back to the direct path.
- **Traffic to an address of this machine** (own LAN IP, docker gateway) is never captured: `fib daddr type local return`.
- **IPv6 Block no longer blocks ULA `fc00::/7`**, which never leaves the LAN.
- Inbound services (replies of ssh / web / published docker ports) are not captured: `e2e-inbound.sh` (20/20 exchanges).
- `scripts/restore-network.sh` (copied to `~/gozargah-restore.sh`) undoes a SIGKILL-ed daemon with kill switch on, leaves
  foreign nft tables and ip rules byte-identical, and is idempotent: `e2e-restore.sh`.
- `scripts/host-test.sh`: the guided real-machine test (dead-man timer, snapshot diff, trap cleanup, `--dry-run`).
  Run on the host: see below.


## Host test on the real machine (v2rayN/sing-box on 127.0.0.1:10808, systemd-resolved, docker): 50 PASS / 0 FAIL
Verified (read back from the system, not assumed):
- `enable` takes ~40 ms, status reads VERIFIED from the live ruleset, internet stays up in both paths.
- No routing loop: the sing-box core is excluded by exe path (`*/sing-box`); its path still works with capture on.
- Per-app routing: `curl` (rule proxy) exits at the proxy address, a renamed curl (rule direct) at the real address.
- DNS: `dig @8.8.8.8` and a query aimed at the router are answered by our resolver over DoH through the proxy;
  0 plain port-53 packets left the machine (tcpdump), leak guard counter 0, 100% encrypted. systemd-resolved still works.
- A keep-alive TLS connection opened before `enable` survived it. Inbound service on the LAN address works. Docker's nft tables
  are byte-identical after the test (counters excluded).
- Kill switch: ICMP dropped, rules stay after the daemon stops (direct TCP cut), restore script brings the internet back.
- The real systemd unit with the hardening profile (capability bounding set, ProtectSystem=strict, W^X, address families)
  starts, enables capture and removes the rules on stop.
- Final state identical to the snapshot taken before the test.
Test-script bugs found by the first runs (not product bugs): kill switch tested after capture was left off, 64-byte read of a
response, unit given a path hidden by PrivateTmp, nft counters in the fingerprint.

NOT verified on the host: traffic of docker containers (FORWARD is not captured, by design for now); known-DoH block (off by
default, never switched on); browsers with built-in DoH, Flatpak/Snap/AppImage; v2rayN in TUN mode; kill switch across a reboot;
long-running stability (hours); suspend/resume and Wi-Fi roaming; IPv6 on a network that has real IPv6.
