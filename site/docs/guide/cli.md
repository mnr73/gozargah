# خط فرمان

`gzg` از راه `/run/gozargah/control.sock` با daemon حرف می‌زند. کاربرت باید در گروه `gozargah` باشد. به هر دستور `--json`
بده تا خروجی ماشین‌خوان بگیری.

| دستور | کار |
|---|---|
| `gzg status` | وضعیت capture، تأیید، کلیدهای امنیتی، تست‌های نشت، پروکسی‌ها |
| `gzg enable` / `gzg disable` | نصب / برداشتن قوانین capture |
| `gzg proxy add <name> <socks5\|http\|https> <host:port> [--id ID] [--user U --pass P] [--udp auto\|on\|off]` | افزودن پروکسی |
| `gzg proxy list` / `rm <id>` / `test <id>` | فهرست، حذف، سنجش همین حالا |
| `gzg rule add <action> [matchers…] [--priority N] [--note T] [--minutes M] [--profile P]` | افزودن قانون |
| `gzg rule list` / `rm <id>` / `move <id> <priority>` / `enable <id>` / `disable <id>` | مدیریت قانون‌ها |
| `gzg rule import [action] [--file F] [--group G] [--dry-run] [--profile P]` | افزودن فهرست |
| `gzg profile list` / `add` / `use` / `rm` | پروفایل‌ها |
| `gzg profile virtual <name> --to <target>` | ساخت پروفایل مجازی |
| `gzg profile point <id> <target>` | تغییر هدف پروفایل مجازی |
| `gzg profile export <id> [--file F]` | نوشتن پروفایل و قانون‌هایش در فایل (بدون شناسه و رمز) |
| `gzg profile import <file> [--map نام=id] [--into ID] [--dry-run]` | خواندن چنین فایلی |
| `gzg bypass [paths…]` | برنامه‌هایی که هرگز capture نمی‌شوند (لیست را جایگزین می‌کند) |
| `gzg conns [--limit N]` | اتصال‌های اخیر |
| `gzg why <id>` | چرا یک اتصال این تصمیم را گرفت |
| `gzg dns status \| log \| query \| provider \| route \| fallback \| fallback-system \| scope \| block-dot \| block-known-doh \| mode \| intercept \| upstream \| record \| server-rule \| import \| export \| ca` | DNS |
| `gzg set ipv6 block\|pass` / `kill-switch on\|off` / `lan-bypass on\|off` / `containers on\|off` / `container-mode tproxy\|redirect` | کلیدهای امنیتی |
| `gzg leak-test` | اجرای تست‌های نشت |
| `gzg auth info \| set-password \| totp-enroll \| totp-confirm \| totp-disable` | ورود به وب / API |
| `gzg config` | کل پیکربندی به‌صورت JSON |

**هدف (target)** یکی از `direct`، `block`، `proxy:<id>` یا `profile:<id>` است.

## API ‏HTTP

همین کارها از راه HTTP هم زیر `/api/v1/…` در دسترس است. توضیح OpenAPI در مخزن به نام `api/openapi.yaml` است و daemon هم آن را سرو می‌کند.
