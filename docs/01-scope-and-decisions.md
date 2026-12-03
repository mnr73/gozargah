# دامنه و تصمیم‌های قطعی

## تصمیم‌های گرفته‌شده با صاحب پروژه
| # | موضوع | تصمیم |
|---|---|---|
| D1 | پروتکل‌ها | فقط مسیردهی به پروکسی موجود (مدل Proxifier). upstream = SOCKS5 و HTTP/HTTPS CONNECT. VLESS/VMess/Trojan/SS **ممنوع** — کار v2rayN است. |
| D2 | امنیت | DoH، kill switch (fail-closed)، کنترل IPv6، جلوگیری از DNS leak و IP leak، تست leak — **در دامنه**. |
| D3 | محیط دسکتاپ | **مستقل از DE** (هر DE). طرح‌ها ظاهر KDE Breeze دارند ولی چیزی مخصوص Plasma ساخته نمی‌شود؛ tray با StatusNotifier/AppIndicator، اعلان با freedesktop notifications. |
| D4 | MVP | Core + مسیردهی بر اساس برنامه/دامنه/IP با اکشن Proxy/Direct/Block + Traffic Monitor (با «Why this decision» و ساخت rule از کانکشن) + DoH/kill switch/IPv6/تست leak. **Interactive mode و firewall policies و Learning Mode بعد از MVP.** |
| D5 | رابط‌ها | دسکتاپ و وب **با هم** ساخته می‌شوند: یک UI مشترک (Vue) روی API core؛ پوستهٔ دسکتاپ Tauri، نسخهٔ وب را خود core سرو می‌کند (برای سرور headless). |
| D6 | UDP | اگر upstream SOCKS5 از UDP ASSOCIATE پشتیبانی کند UDP از پروکسی می‌رود؛ وگرنه طبق policy قانون (پیش‌فرض **Block**، تا برنامه‌ها مثل مرورگر از QUIC به TCP برگردند). هرگز بی‌صدا direct نمی‌رود. |
| D0 | نام | **Gozargah (گذرگاه)**. شناسه‌ها: crateها `gozargah-*`، daemon `gozargahd`، CLI `gzg`، جدول nft `inet gozargah`. |
| D7 | فازبندی | قبل از هر UI یک **فاز تستی (spike)** برای اثبات مکانیزم capture روی لینوکس واقعی. |

## پیشنهادهای فنی (قابل بازنگری پس از فاز ۰، با اطلاع صاحب پروژه)
- Core به **Rust** (tokio). دلیل: سرویس root، کم‌مصرف، امن از نظر حافظه، کتابخانه‌های netlink/nftables/DoH موجود.
- UI به **Vue 3 + TypeScript + Vite + Tailwind** (صاحب پروژه Vue کار می‌کند)، دسکتاپ **Tauri 2** (صاحب پروژه تجربهٔ Tauri+Vue دارد).
- ذخیره‌سازی: **SQLite** (rules, proxies, profiles, settings) + لاگ کانکشن‌ها در حافظه (ring buffer) و اختیاری روی دیسک.

## خارج از دامنه (فعلاً)
- هر پروتکل پروکسی غیر از SOCKS5/HTTP(S).
- مدیریت subscription، QR، تست سرورهای v2ray.
- VPN سرور، WireGuard management.
- ویندوز/مک.
- DPI یا MITM روی TLS (فقط خواندن SNI مجاز است، رمزگشایی نه).

## واژه‌نامه
- **Upstream / Proxy endpoint**: پروکسی محلی یا راه‌دور که کاربر تعریف می‌کند (مثلاً «v2rayN · SOCKS5 · 127.0.0.1:10808»).
- **Rule**: شرط (برنامه، دامنه، IP/CIDR، پورت، پروتکل) + اکشن (Proxy:<id> / Direct / Block) + اولویت.
- **Profile**: مجموعهٔ rules + default action + DNS + تنظیمات امنیتی؛ با یک کلیک سوییچ می‌شود (ایدهٔ ZeroOmega).
- **Fail-closed**: اگر مسیر انتخاب‌شده در دسترس نیست، کانکشن بلاک می‌شود.
- **Verified state**: وضعیتی که core با خواندن دوبارهٔ سیستم (nft list، ip rule، sysctl، تست واقعی) تأیید کرده؛ UI فقط این را نشان می‌دهد.
