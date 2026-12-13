# مرجع تنظیمات

پیکربندی یک فایل JSON است: `/var/lib/gozargah/config.json`. ترجیحاً از رابط یا `gzg` استفاده کن؛ فایل را daemon
می‌نویسد. تنظیمات و مقدار پیش‌فرضشان این‌هاست.

## عمومی

| تنظیم | پیش‌فرض | معنی |
|---|---|---|
| `enabled` | `false` | capture فقط وقتی true است اعمال می‌شود؛ نصب تازه خاموش شروع می‌شود |
| `listen_port` | `7890` | شنوندهٔ شفاف (TCP و UDP) |
| `lan_bypass` | `true` | بازه‌های خصوصی و LAN بدون پرسیدن از قانون‌ها مستقیم می‌روند |
| `capture_containers` | `false` | آزمایشی: ترافیک کانتینرهای Docker و Podman هم از قانون‌ها رد می‌شود (بخش «کانتینرها» در صفحهٔ محدودیت‌ها) |
| `container_mode` | `tproxy` | روش گرفتن کانتینر: `tproxy` (TCP و UDP؛ با `br_netfilter` کار نمی‌کند) یا `redirect` (فقط TCP) |
| `bypass_exes` | `[]` | برنامه‌هایی که هرگز capture نمی‌شوند (glob مسیر فایل اجرایی) |
| `conn_log_size` | `5000` | اتصال‌هایی که در حافظه می‌مانند |
| `health_interval_secs` | `30` | هر چند وقت پروکسی‌ها سنجیده می‌شوند |
| `probe_target` | `ifconfig.me:80/ip` | سنجش برای فهمیدن IP خروجی از آن استفاده می‌کند |

## امنیت

| تنظیم | پیش‌فرض | معنی |
|---|---|---|
| `ipv6` | `block` | `block` یا `pass` |
| `kill_switch` | `off` | `on` یا `off` |

## DNS (`dns`)

| تنظیم | پیش‌فرض | معنی |
|---|---|---|
| `enabled` | `true` | هنگام روشن بودن capture، DNS را رمز کن |
| `provider` | `cloudflare` | `cloudflare`، `google`، `quad9`، `adguard`، `custom` |
| `custom_url`، `custom_bootstrap` | – | یک سرور DoH دلخواه و آدرس‌های رسیدن به آن |
| `route` | `auto` | `auto`، `direct` یا یک پروکسی |
| `scope` | `all` | `all` یا `proxied` |
| `fallback_plain` | `false` | اجازهٔ بازگشت به متن ساده وقتی DoH شکست می‌خورد |
| `block_dot` | `true` | DNS-over-TLS (پورت ۸۵۳) را drop کن |
| `block_known_doh` | `false` | HTTPS به سرورهای DoH عمومی شناخته‌شده را drop کن |
| `ca_file` | – | CA اضافهٔ مورد اعتماد برای سرور DoH |
| `cache_size` | `4096` | تعداد پاسخ‌های نگه‌داشته‌شده |
| `port` | `7891` | resolver داخلی |

## متغیرهای محیطی سرویس

این‌ها را با یک drop-in در systemd بگذار (`/etc/systemd/system/gozargahd.service.d/override.conf`).

| متغیر | معنی |
|---|---|
| `GOZARGAH_UI_DIR` | رابط وب را از این پوشه سرو کن (`/usr/share/gozargah/ui`) |
| `GOZARGAH_API_LISTEN` | HTTP ساده روی این آدرس؛ **فقط loopback** |
| `GOZARGAH_API_TLS` | HTTPS روی این آدرس (مثلاً `0.0.0.0:7879`) |
| `GOZARGAH_API_TLS_NAMES` | نام‌ها و IPهای گواهی ساخته‌شده، با کاما جدا |
| `GOZARGAH_API_CERT`، `GOZARGAH_API_KEY` | به‌جای آن از گواهی خودت استفاده کن |
| `GOZARGAH_API_ORIGINS` | originهای مجاز مرورگر (پشت reverse proxy) |
| `GOZARGAH_KEEP_RULES=1` | با توقف عادی daemon، قوانین را نگه دار |
| `GOZARGAH_CONFIG`، `GOZARGAH_SOCKET`، `GOZARGAH_API_SOCKET` | مکان فایل و سوکت‌ها |

## متوقف کردن سرویس

توقف عادی (`systemctl stop`) قوانین را **برمی‌دارد**، مگر kill switch روشن باشد (قوانین عمداً می‌مانند تا ماشین قطع شود
و نشت نکند) یا `GOZARGAH_KEEP_RULES=1`. کرش همیشه آن‌ها را نگه می‌دارد. برای برداشتن دستی: `gzg disable` یا
`/usr/lib/gozargah/panic-reset.sh`.
