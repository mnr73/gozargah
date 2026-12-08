# گذرگاه (Gozargah)

**مسیردهی ترافیک برنامه‌ها به پروکسی برای لینوکس، همراه با محافظت در برابر نشت.** هر برنامه، دامنه یا آدرس را از
پروکسی SOCKS5 / HTTP که خودت داری (v2rayN، sing-box، Hiddify، Xray و…) عبور بده، بقیه را مستقیم بفرست و هرچه
نمی‌خواهی را مسدود کن. اگر پروکسی از کار بیفتد، ترافیک آن مسیر **مسدود** می‌شود و بی‌صدا مستقیم نمی‌رود.

[English](README.md) · [فارسی](README.fa.md) · **مستندات:** <https://mnr73.github.io/gozargah/>

> گذرگاه **کلاینت V2Ray نیست**. VLESS، VMess، Trojan و Shadowsocks را پیاده نمی‌کند و subscription مدیریت نمی‌کند.
> جلوی همان پروکسی محلی‌ای قرار می‌گیرد که از قبل داری.

## چه کار می‌کند

- **قانون بر اساس برنامه، دامنه، IP، CIDR، پورت و پروتکل.** عمل‌ها: *Proxy*، *Direct*، *Block*. اولین تطبیق
  برنده است؛ با درگ جابه‌جا می‌شوند؛ قانون موقت با انقضا هم داری.
- **چند پروکسی و چند پروفایل.** *پروفایل مجازی* یک مقصد نام‌دار است: اگر دو پروکسی داری، با یک کلیک همهٔ چیزهایی
  که روی پروکسی A تنظیم کرده بودی به پروکسی B می‌روند.
- **افزودن گروهی.** فهرستی از دامنه‌ها، IPها یا بازه‌ها را (هر خط یکی: `*.example.com`، `10.0.0.0/8`، …) paste کن.
  اول بررسی می‌شود و یا کامل اضافه می‌شود یا هیچ؛ خط ایراددار با شماره نام برده می‌شود.
- **مانیتور ترافیک.** هر اتصال با برنامه، مقصد، مسیر و قانونی که تصمیم گرفته. از یک اتصال قانون بساز، برنامه‌ها یا
  دامنه‌های شلوغ را از فهرست پنهان کن، یا برنامه‌ای را به لیست bypass اضافه کن.
- **کانتینرها (آزمایشی).** یک کلید ترافیک کانتینرهای Docker و Podman را هم از قانون‌ها رد می‌کند؛ اگر گذرگاه از کار
  بیفتد قطع می‌شوند، نه اینکه مستقیم بروند. در مانیتور با نام `docker-container` دیده می‌شوند.
- **محافظت در برابر نشت.** DNS رمزشده (DoH) با تغییر مسیر تأییدشده، kill switch، کنترل IPv6، بستن DoT و DoHهای
  شناخته‌شده و تست‌های نشت DNS / IP / IPv6 / UDP. هر محافظت فقط وقتی «فعال» نشان داده می‌شود که از خود فایروال
  واقعی خوانده شده باشد.
- **یک رابط، دو پوسته.** همان رابط Vue هم در برنامهٔ دسکتاپ (tray و اعلان) اجرا می‌شود و هم در مرورگر، با سرو شدن
  توسط daemon، برای سرورهای بدون صفحه‌نمایش.
- **ایمن از پایه.** همهٔ قوانین فایروال در یک جدول nftables (`inet gozargah`) هستند؛ یک اسکریپت اضطراری همه‌چیز را
  برمی‌دارد؛ نصب بسته هیچ تغییری در شبکه نمی‌دهد.

## چگونه کار می‌کند

گذرگاه بسته‌های خروجی برنامه‌های capture‌شده را با nftables علامت می‌زند، با policy routing برمی‌گرداند و با یک
پروکسی شفاف (TPROXY) می‌پذیرد. صاحب هر اتصال را از جدول سوکت‌های کرنل پیدا می‌کند، تصمیم *Proxy / Direct / Block*
را می‌گیرد و جریان را به پروکسی تو منتقل می‌کند. چیزی داخل برنامه‌ها تزریق نمی‌شود و پردازش خود پروکسی تو کنار
گذاشته می‌شود تا حلقهٔ مسیریابی پیش نیاید.

## نصب

بسته‌های آماده در صفحهٔ [Releases](https://github.com/mnr73/gozargah/releases) هستند. دو بسته داریم:
**`gozargah`** (daemon، دستور `gzg`، رابط وب) و **`gozargah-desktop`** (آیکون tray و پنجره، برای کامپیوتر شخصی).
سرور فقط به اولی نیاز دارد. نصب هرگز چیزی را اجرا نمی‌کند و تنظیمات شبکه را عوض نمی‌کند.

### یک دستور (نصب و به‌روزرسانی)

**روی کامپیوتر شخصی** (با برنامهٔ دسکتاپ: آیکون tray، اعلان و پنجره):

```sh
curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh -s -- --desktop
```

**روی سرور** (بدون دسکتاپ: فقط daemon، دستور `gzg` و رابط وب):

```sh
curl -fsSL https://raw.githubusercontent.com/mnr73/gozargah/main/scripts/install.sh | sh
```

بستهٔ مناسب توزیع تو را انتخاب می‌کند (apt، dnf یا pacman)، SHA-256 انتشار را بررسی می‌کند، نصب می‌کند و اگر سرویس در
حال اجرا بوده دوباره راهش می‌اندازد. **هر وقت همین دستور را دوباره بزنی به‌روزرسانی می‌کند**: فقط وقتی نسخهٔ جدیدتری
باشد نصب می‌کند (`--check` فقط می‌گوید هست یا نه؛ `--version 0.1.10` یک نسخه را انتخاب می‌کند). وقتی بستهٔ دسکتاپ نصب
شده باشد، آن هم به‌روز نگه داشته می‌شود. هرگز سرویس را روشن نمی‌کند و capture را فعال نمی‌کند. اگر دوست نداری اسکریپت
را به `sh` pipe کنی، آن را دانلود کن، بخوان و اجرا کن.

### کامپیوتر شخصی

| توزیع | نصب |
|---|---|
| Debian / Ubuntu / Mint | `sudo apt install ./gozargah_*_amd64.deb ./gozargah-desktop_*_amd64.deb` |
| Fedora / مشتقات RHEL | `sudo dnf install ./gozargah-*.x86_64.rpm ./gozargah-desktop-*.x86_64.rpm` |
| Arch / Manjaro / EndeavourOS | `sudo pacman -U gozargah-*.pkg.tar.zst gozargah-desktop-*.pkg.tar.zst` |

اگر `apt` خطای `Unsupported file ./x.deb` داد، مسیر کامل فایل را بده (`/home/you/Downloads/x.deb`) یا از
`sudo dpkg -i` استفاده کن.

بعد، فقط یک بار:

```sh
sudo usermod -aG gozargah "$USER"        # به کاربرت اجازه بده کنترلش کند؛ بعد از آن خارج و دوباره وارد شو
sudo systemctl enable --now gozargahd    # سرویس را روشن کن
```

**Gozargah** را از منوی برنامه‌ها باز کن، پروکسی محلی‌ات را اضافه کن (مثلاً `socks5://127.0.0.1:10808`)،
**خود برنامهٔ پروکسی را به لیست bypass اضافه کن** (مثلاً `sing-box` یا `xray`) و بعد capture را روشن کن.

اگر هر وقت چیزی خراب شد: `sudo /usr/lib/gozargah/panic-reset.sh` همهٔ قوانینی را که گذرگاه گذاشته برمی‌دارد.

### سرور (بدون صفحه‌نمایش، با رابط وب)

فقط بستهٔ `gozargah` را نصب کن. امن‌ترین راه استفاده از رابط وب این است که روی آدرس loopback بماند و با تونل SSH
به آن برسی:

```sh
sudo mkdir -p /etc/systemd/system/gozargahd.service.d
sudo tee /etc/systemd/system/gozargahd.service.d/override.conf >/dev/null <<'EOF'
[Service]
Environment=GOZARGAH_UI_DIR=/usr/share/gozargah/ui
Environment=GOZARGAH_API_LISTEN=127.0.0.1:7878
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now gozargahd
gzg auth set-password                    # بدون echo پرسیده می‌شود؛ فقط از سوکت محلی ممکن است
# روی کامپیوتر خودت:  ssh -L 7878:127.0.0.1:7878 you@server   بعد http://127.0.0.1:7878 را باز کن
```

اگر می‌خواهی مستقیم از اینترنت باز شود، از شنونده TLS داخلی استفاده کن (گواهی self-signed ساخته می‌شود) **و TOTP را
ثبت کن**؛ بدون TOTP کسی نمی‌تواند از راه دور وارد شود:

```ini
Environment=GOZARGAH_UI_DIR=/usr/share/gozargah/ui
Environment=GOZARGAH_API_TLS=0.0.0.0:7879
Environment=GOZARGAH_API_TLS_NAMES=203.0.113.10,gz.example.org
```

مقدار `GOZARGAH_API_TLS_NAMES` همان IP یا نامی است که در مرورگر می‌زنی (با کاما جدا کن و مثال را عوض کن).

```sh
gzg auth set-password
gzg auth totp-enroll          # secret یا آدرس otpauth:// را در برنامهٔ authenticator ثبت کن، بعد:
gzg auth totp-confirm 123456
```

HTTP ساده روی هر آدرسی جز loopback رد می‌شود. پورت TLS را فقط برای IP خودت باز کن.

**قبل از روشن کردن capture روی سروری که دسترسی فیزیکی به آن نداری،** [راهنمای سرور](https://mnr73.github.io/gozargah/guide/server)
را بخوان: دسترسی کنسول داشته باش، یک تایمر بگذار که قوانین را برگرداند، و دربارهٔ kill switch و IPv6 تصمیم بگیر.
خلاصه:

```sh
(setsid sh -c 'sleep 120; /usr/lib/gozargah/panic-reset.sh' </dev/null >/dev/null 2>&1 &)   # تور ایمنی
gzg set kill-switch off        # تا مرگ پروکسی، به‌روزرسانی و مانیتورینگ خود سرور را هم قطع نکند
gzg bypass /usr/bin/sing-box   # هستهٔ پروکسی تو: هرگز capture نمی‌شود (این دستور کل لیست را جایگزین می‌کند)
gzg enable
```

### ساخت از روی سورس

```sh
git clone https://github.com/mnr73/gozargah && cd gozargah
(cd ui && npm ci && npm run build)
cargo build --release -p gozargahd -p gozargah-cli
(cd desktop && cargo build --release --features tauri/custom-protocol)   # اختیاری: پوستهٔ دسکتاپ
```

ساخت بسته‌ها: `packaging/build-deb.sh`، `packaging/build-rpm.sh`، `packaging/build-arch.sh` (دو تای آخر Docker
می‌خواهند). `scripts/run-all-tests.sh` همهٔ تست‌ها را داخل network namespace خصوصی اجرا می‌کند و به شبکهٔ میزبان
دست نمی‌زند.

## خط فرمان

```sh
gzg status                                   # وضعیت capture، تأیید و پروکسی‌ها
gzg enable / gzg disable                     # نصب / برداشتن قوانین capture
gzg proxy add v2 socks5 127.0.0.1:10808 --id p1
gzg rule add proxy:p1 name=firefox suffix=example.com
gzg rule add direct cidr=192.168.0.0/16
gzg rule import direct --file list.txt       # هر خط یک الگو
gzg profile virtual Abroad --to proxy:p1     # یک مقصد نام‌دار
gzg profile point <id> proxy:p2              # همهٔ قانون‌هایی که از آن استفاده می‌کنند را جابه‌جا کن
gzg dns status / gzg leak-test               # DNS رمزشده و تست‌های نشت
gzg why <connection-id>                      # توضیح یک تصمیم
```

## ایمنی

- همه‌چیز در یک جدول nftables است؛ `panic-reset.sh` آن را برمی‌دارد و چندبار اجرا کردنش اشکالی ندارد.
- وقتی kill switch روشن است، daemon متوقف‌شده قوانین را عمداً نگه می‌دارد (ماشین قطع می‌شود، نشت نمی‌کند).
  اتصال‌های ورودی و پاسخ‌هایشان هرگز مسدود نمی‌شوند، پس همیشه می‌توانی وارد شوی و درستش کنی.
- پروکسی مرده ترافیک قانون‌هایی را که از آن استفاده می‌کنند مسدود می‌کند. هیچ چیز بی‌صدا مستقیم نمی‌رود.
- قوانین در namespaceهای شبکهٔ یک‌بارمصرف تست شده‌اند، از جمله پروفایل سرور (SSH ورودی، ping، IPv6، کرش daemon،
  پروکسی مرده).

**محدودیت‌های شناخته‌شده.** capture فقط IPv4 است (IPv6 را می‌شود بست یا عبور داد، نه پروکسی کرد). ترافیک *داخل*
کانتینرهای Docker فقط با کلید آزمایشی «Containers» capture می‌شود (پردازش `dockerd` همیشه می‌شود، پس `docker pull` کار می‌کند). فقط لینوکس با systemd و nftables. بسته‌های Fedora و
Arch در کانتینر ساخته شده‌اند و روی Fedora / Arch واقعی نصب نشده‌اند.

## برای ایجنت‌های هوش مصنوعی

`skills/gozargah/SKILL.md` به یک ایجنت کدنویسی (Claude Code، Codex، Cursor، Hermes و…) یاد می‌دهد گذرگاه را از راه `gzg`
کنترل کند: چه کاری بی‌خطر است، چه کاری شبکه را قطع می‌کند (هرگز بدون درخواست `gzg enable` نزند)، خروجی `--json` را چطور
بخواند، چطور قانون اضافه کند، فهرست وارد کند، قانون‌ها را بین پروکسی‌ها جابه‌جا کند و بفهمد چرا یک اتصال این مسیر را گرفته.
فایل Markdown ساده است؛ آن را در پوشهٔ اسکیل‌های ایجنتت کپی یا لینک کن. یک تست (`e2e-skill.sh`) همهٔ دستورها و ادعاهای آن
را روی CLI واقعی اجرا می‌کند.

## مستندات

مستندات کامل به فارسی و انگلیسی: <https://mnr73.github.io/gozargah/> (سورس در `site/`).

## مجوز

[MIT](LICENSE)
