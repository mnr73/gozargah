# مدل امنیتی

## اصول
1. **Verified state only**: هر نشانگر امنیتی در UI (Protected، IPv6 blocked، DNS encrypted، Kill switch on) از یک `SecurityStatus` می‌آید که core با **خواندن دوبارهٔ سیستم** ساخته، با timestamp («verified 13:37»). اگر بررسی شکست خورد یا قدیمی شد → حالت `Unverified` / `Degraded` (زرد/قرمز)، نه سبز.
2. **No silent bypass**: هیچ مسیر fallback خودکار به direct وجود ندارد. upstream down ⇒ block + رویداد «held/blocked because proxy X is down».
3. **Least privilege**: فقط core دسترسی root دارد (ترجیحاً با `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_NET_BIND_SERVICE`, `CAP_SYS_PTRACE`/`CAP_DAC_READ_SEARCH` برای /proc؛ با systemd hardening). UI هرگز root نیست.
4. **Crash-safe**: کرش core = fail-closed (کانکشن‌های جدید شکست می‌خورند)، نه باز شدن همه چیز. systemd `Restart=always`.

## Kill switch
- **Off**: اگر core متوقف شود، قوانین پاک و شبکه عادی می‌شود.
- **On (fail-closed)**: تا وقتی core بالا نیست و upstream سالم نیست، ترافیکی که route آن proxy است بلاک می‌شود. پیاده‌سازی در کرنل: یک chain با policy drop برای ترافیک markشده‌ای که به relay نرسیده + جدول حداقلی که روی stop باقی می‌ماند (اختیاری «persistent across reboot» با یک unit زودهنگام).
- همیشه loopback و (اختیاری) LAN باز می‌ماند تا خود v2rayN کار کند.

## DNS leak
- همهٔ UDP/TCP 53 خروجی (به جز خود resolver core) → resolver داخلی.
- resolver فقط از DoH (و بعداً DoT) استفاده می‌کند؛ اگر DoH در دسترس نیست → **SERVFAIL**، نه fallback به DNS سیستم (مگر کاربر صریحاً fallback را روشن کند و UI آن را نشان دهد: «0 fallbacks»).
- اختیاری: بلاک DoT (853) و DoH endpointهای شناخته‌شدهٔ مرورگرها.
- `/etc/resolv.conf` و systemd-resolved: core آن‌ها را **تغییر نمی‌دهد** (redirect در nft کافی است)؛ وضعیتشان در صفحهٔ DNS نمایش داده می‌شود.
- **تست leak**: core یک دامنهٔ تصادفی (مثل `<rand>.<test-domain>`) resolve می‌کند و با یک سرویس leak-test یا با تحلیل محلی (ثبت این که کدام پرس‌وجو از کدام interface خارج شد) نتیجه می‌گیرد. حداقل نسخهٔ محلی: شمارش پرس‌وجوهای DNS که از resolver core دور زده‌اند = 0.

## IP leak / IPv6
- حالت‌های IPv6: `Route` (مثل IPv4 مدیریت شود)، `Block` (پیش‌فرض MVP — همهٔ ترافیک IPv6 خروجی جز loopback/link-local drop).
- **WebRTC/UDP leak**: چون UDP هم capture می‌شود و بدون UDP-support بلاک می‌شود، STUN direct نمی‌رود.
- **Exit IP check**: health دوره‌ای IP خروجی هر upstream را می‌گیرد (مثلاً از یک endpoint قابل تنظیم) و direct IP را هم؛ اگر برابر بودند → هشدار «proxy may not be tunnelling».
- تغییر شبکه (Wi-Fi جدید، interface بالا/پایین با netlink): rules دوباره اعمال و verify می‌شوند، تست leak اجرا می‌شود (رویداد طرح: «Network changed … rules re-applied, DNS leak test passed»).

## وب ریموت
- فقط TLS (self-signed تولیدشده یا گواهی کاربر)، password (argon2) + TOTP، rate-limit، bind روی interface انتخابی، CSRF/Origin check برای WebSocket.


## وضعیت پیاده‌سازی (فاز ۲، lab)
- ✅ DNS leak: redirect + guard counter؛ تست با کنترل منفی (حذف قانون ⇒ FAIL). ✅ SERVFAIL بدون fallback. ✅ DoT بلاک. ✅ IPv6 Block با کنترل.
- ✅ Kill switch (غیر TCP/UDP + IPv6)؛ قوانین بعد از SIGTERM می‌مانند. ❌ پیش از boot / بعد از ری‌استارت سیستم نمی‌ماند (نیاز به unit زودهنگام).
- ⚠️ Leak test `ip` و `udp` بدون شواهد `Unknown` می‌گویند. ⚠️ مرورگرهای دارای DoH داخلی resolver ما را دور می‌زنند؛ فقط `block_known_doh` (لیست ثابت) و sniffing.

## وضعیت پیاده‌سازی (فاز ۳، lab)
- ✅ سه transport: Unix socket (بدون login، مجوز فایل)، loopback با login، TLS ریموت. HTTP ساده روی آدرس غیر-loopback رد می‌شود.
- ✅ رمز اول فقط از Unix socket؛ ریموت بدون TOTP فعال‌شده login نمی‌دهد؛ TOTP یک‌بارمصرف؛ rate-limit؛ session با hash؛ CSRF/Origin؛ رمز پراکسی‌ها هرگز برنمی‌گردد.
- ⚠️ گواهی self-signed است (TOFU با fingerprint در لاگ)؛ با مرورگر واقعی و UI امتحان نشده. بدون تست بار.
