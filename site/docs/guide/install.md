# نصب

بسته‌ها را از صفحهٔ [Releases](https://github.com/mnr73/gozargah/releases) بگیر. دو بسته است:

- **`gozargah`**: daemon، `gzg`، رابط وب و یونیت systemd. سرور فقط به همین نیاز دارد.
- **`gozargah-desktop`**: آیکون tray، اعلان و پنجره. به `gozargah` وابسته است.

نصب **هرگز سرویس را اجرا نمی‌کند و تنظیمات شبکه را عوض نمی‌کند**.

## یک دستور (نصب و به‌روزرسانی)

### روی کامپیوتر شخصی (با دسکتاپ)

اگر پشت یک میز با صفحه‌نمایش کار می‌کنی، با برنامهٔ دسکتاپ نصب کن. آیکون tray، اعلان و پنجره را می‌دهد.

```sh
curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh -s -- --desktop
```

### روی سرور (بدون دسکتاپ)

اگر روی سرور یا VPS هستی (بدون صفحه‌نمایش)، بدون دسکتاپ نصب کن. فقط daemon، دستور `gzg` و رابط وب نصب می‌شود. برای
مدیریت از راه دور، [اجرا روی سرور](/guide/server) را ببین.

```sh
curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh
```

**همین دستورها برای به‌روزرسانی هم هستند.** هر وقت دوباره بزنی، فقط در صورت وجود نسخهٔ جدیدتر نصب می‌کند. بستهٔ دسکتاپ،
اگر نصب شده باشد، همراه daemon به‌روز می‌شود.

آخرین انتشار را پیدا می‌کند، بستهٔ مناسب توزیع تو را انتخاب می‌کند (**apt**، **dnf** یا **pacman**)، SHA-256 منتشرشده با
انتشار را بررسی می‌کند، نصب می‌کند و اگر سرویس در حال اجرا بوده دوباره راهش می‌اندازد.

**برای به‌روزرسانی همین دستور را دوباره بزن.** فقط وقتی نسخهٔ جدیدتری باشد نصب می‌کند و خودش هرگز به عقب برنمی‌گردد.

| گزینه | کار |
|---|---|
| `--desktop` | `gozargah-desktop` (آیکون tray و پنجره) را هم نصب می‌کند. وقتی نصب شد، با یا بدون این گزینه همراه daemon به‌روز می‌شود |
| `--check` | فقط می‌گوید به‌روزرسانی هست یا نه؛ چیزی را عوض نمی‌کند |
| `--version 0.1.10` | همان نسخه را نصب می‌کند (این یکی می‌تواند به عقب برگردد) |

هرگز سرویس را روشن نمی‌کند، capture را فعال نمی‌کند و تنظیم شبکه‌ای را عوض نمی‌کند. اگر checksum نخواند، هیچ چیز نصب
نمی‌شود. اگر نمی‌خواهی اسکریپت را به `sh` pipe کنی، `scripts/install.sh` را دانلود کن، بخوان و اجرا کن.

::: tip تست‌شده
اسکریپت روی یک نسخهٔ محلی از یک انتشار، در کانتینرهای تمیز Fedora 42، Arch و Ubuntu 24.04 اجرا شد: نصب تازه، `--desktop`،
«already up to date»، به‌روزرسانی به انتشار جدیدتر (هر دو بسته)، نبودن downgrade، برگشتن با `--version` و فایل خراب که
چیزی نصب نمی‌کند. هنوز روی خود github.com اجرا نشده.
:::

## Debian، Ubuntu، Mint

```sh
sudo apt install ./gozargah_0.1.10_amd64.deb ./gozargah-desktop_0.1.10_amd64.deb
```

::: tip خطای `Unsupported file ./x.deb given on commandline`
`apt` فایل را از آن مسیر نخوانده است. مسیر کامل بده (`/home/you/Downloads/x.deb`) یا
`sudo dpkg -i /full/path/x.deb` را بزن.
:::

::: warning نسخهٔ glibc
باینری‌ها روی glibc نسخهٔ ۲٫۳۹ ساخته شده‌اند، پس به سیستمی مثل Ubuntu 24.04، Debian 13، Fedora 40+ یا Arch نیاز دارند.
روی Ubuntu 22.04 و Debian 12 نصب نمی‌شوند؛ آنجا از سورس بساز.
:::

## Fedora و مشتقات RHEL

```sh
sudo dnf install ./gozargah-0.1.10-1.*.x86_64.rpm ./gozargah-desktop-0.1.10-1.*.x86_64.rpm
```

## Arch، Manjaro، EndeavourOS

```sh
sudo pacman -U gozargah-0.1.10-1-x86_64.pkg.tar.zst gozargah-desktop-0.1.10-1-x86_64.pkg.tar.zst
```

یک `PKGBUILD` هم در `packaging/arch/` هست که از سورس می‌سازد (`makepkg -si`).

::: tip بسته‌های Fedora و Arch
هر دو در کانتینر واقعی Fedora 42 و Arch ساخته، **نصب**، اجرا (`gzg --version`) و حذف شده‌اند و حذف سرویس را متوقف
می‌کند. روی یک سیستم Fedora یا Arch **نصب‌شدهٔ کامل** (با systemd در حال اجرا) امتحان نشده‌اند. اگر مشکلی دیدی issue بساز.
:::

## بعد از نصب

```sh
sudo usermod -aG gozargah "$USER"       # به کاربرت اجازهٔ کنترل daemon را می‌دهد (بعدش خارج و دوباره وارد شو)
sudo systemctl enable --now gozargahd   # سرویس را روشن می‌کند؛ capture هنوز خاموش است
```

## حذف

از مدیر بسته استفاده کن (`apt remove gozargah`، `dnf remove gozargah`، `pacman -R gozargah`). اسکریپت‌های حذف سرویس را
متوقف می‌کنند و `panic-reset.sh` را اجرا می‌کنند تا هیچ قانون فایروالی باقی نماند.

## ساخت از سورس

```sh
git clone https://github.com/mnr73/gozargah && cd gozargah
(cd ui && npm ci && npm run build)
cargo build --release -p gozargahd -p gozargah-cli
(cd desktop && cargo build --release --features tauri/custom-protocol)
```

ساخت بسته‌ها: `packaging/build-deb.sh`، `packaging/build-rpm.sh` و `packaging/build-arch.sh`. دو تای آخر Docker می‌خواهند.
