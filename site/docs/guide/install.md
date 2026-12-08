# نصب

بسته‌ها را از صفحهٔ [Releases](https://github.com/mnr73/gozargah/releases) بگیر. دو بسته است:

- **`gozargah`**: daemon، `gzg`، رابط وب و یونیت systemd. سرور فقط به همین نیاز دارد.
- **`gozargah-desktop`**: آیکون tray، اعلان و پنجره. به `gozargah` وابسته است.

نصب **هرگز سرویس را اجرا نمی‌کند و تنظیمات شبکه را عوض نمی‌کند**.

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
