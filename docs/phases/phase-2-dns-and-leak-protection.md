# فاز ۲ — DNS، قوانین دامنه‌ای و محافظت در برابر نشت

**هدف:** DoH، قوانین دامنه‌ای دقیق، kill switch، کنترل IPv6، تست leak — همه با وضعیت verify‌شده.
**پیش‌نیاز:** فاز ۱. جزئیات طراحی در `docs/04-security-model.md` و بخش DNS در `02-architecture.md`.

## کارها
- [ ] **resolver داخلی** (hickory-proto): گوش روی پورت محلی؛ nft همهٔ 53 خروجی (UDP/TCP، v4/v6) را به آن redirect کند (به جز خود core).
- [ ] **upstream DoH**: providerهای از پیش تعریف‌شده (Cloudflare، Google، Quad9، AdGuard، NextDNS سفارشی) + URL سفارشی؛ bootstrap IP ثابت (بدون DNS سیستم). درخواست DoH طبق یک تنظیم «DNS route» از پروکسی یا direct می‌رود (پیش‌فرض: همان پروکسی پیش‌فرض پروفایل).
- [ ] cache با TTL، نگاشت IP→domain (و domain→IPs)، query log (ring buffer) با: زمان، پروسه (اگر قابل تشخیص)، نام، نوع، جواب، upstream، latency، encrypted yes/no.
- [ ] **سیاست fallback**: پیش‌فرض بدون fallback (SERVFAIL). اگر کاربر روشن کند: شمارش fallbackها و نمایش در وضعیت.
- [ ] (اختیاری در این فاز) DoT. DNSCrypt/DoQ → بعداً.
- [ ] **match دامنه** در relay: از نگاشت DNS + **sniff** SNI (TLS ClientHello) و Host (HTTP) با بافر کوچک قبل از تصمیم؛ ارسال domain به SOCKS5.
- [ ] سیاست DoH مرورگرها: گزینهٔ «Block known DoH/DoT endpoints so apps use Gozargah DNS» (لیست قابل به‌روزرسانی، 853 بلاک).
- [ ] **IPv6**: حالت `Block` (پیش‌فرض) و `Route` (اگر فاز ۰ ممکن دانست). verify با خواندن nft و یک تست اتصال v6.
- [ ] **kill switch**: حالت‌های Off / On / On+persistent (جدول حداقلی روی stop و پیش از شبکه در boot). verify.
- [ ] **leak tests** (دستی + خودکار بعد از NetworkChanged):
  - DNS: پرس‌وجوهایی که resolver را دور زده‌اند = 0 (شمارنده در nft با `counter` روی قانون drop/redirect) + تست واقعی resolve.
  - IP: exit IP هر upstream ≠ IP مستقیم.
  - IPv6: اتصال v6 بیرونی ممکن نیست (در حالت Block).
  - WebRTC/STUN: UDP بدون پشتیبانی upstream drop می‌شود.
- [ ] **NetworkChanged**: گوش به netlink (link/addr/route)، اعمال دوبارهٔ قوانین، verify، اجرای leak test، رویداد.
- [ ] `SecurityStatus` کامل: `{kill_switch: {configured, verified, at}, ipv6: {...}, dns: {encrypted_pct, fallbacks, upstream, verified}, leak_tests: [{kind, result, at}]}`.

## معیار خروج
- هیچ بستهٔ DNS ساده روی interface خارجی (tcpdump در چند سناریو: عادی، upstream down، DoH down، تغییر شبکه).
- قوانین دامنه‌ای (suffix، مثلاً `*.google.com → proxy`) روی Firefox/Chrome/curl درست کار می‌کنند؛ موارد شکست (ECH، DoH داخلی مرورگر) مستند شده‌اند.
- خاموش کردن دستی nft table از بیرون ⇒ وضعیت ظرف چند ثانیه `Unverified/Degraded` شود و قوانین دوباره اعمال شوند.
