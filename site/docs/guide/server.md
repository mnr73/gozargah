# اجرا روی سرور

گذرگاه روی سرور بدون صفحه‌نمایش هم اجرا می‌شود: فقط بستهٔ `gozargah` را نصب کن و از رابط وب استفاده کن.

::: danger قبل از روشن کردن capture این را بخوان
روی سروری که دسترسی فیزیکی به آن نداری، یک قانون فایروال اشتباه می‌تواند خودت را بیرون بیندازد. گذرگاه طوری ساخته شده که
این اتفاق نیفتد (پایین را ببین)، ولی **راهی برای ورود نگه دار که به آن وابسته نباشد**: کنسول وب یا VNC ارائه‌دهندهٔ سرور.
:::

## ۱. نصب و راه‌اندازی

```sh
sudo apt install ./gozargah_0.1.10_amd64.deb      # یا dnf / pacman، بخش نصب را ببین
```

## ۲. رابط وب

سرویس به‌طور پیش‌فرض روی شبکه گوش نمی‌دهد. با یک drop-in در systemd **یکی** از این‌ها را انتخاب کن:

```sh
sudo mkdir -p /etc/systemd/system/gozargahd.service.d
sudoedit /etc/systemd/system/gozargahd.service.d/override.conf
```

### الف. تونل SSH (امن‌ترین)

```ini
[Service]
Environment=GOZARGAH_UI_DIR=/usr/share/gozargah/ui
Environment=GOZARGAH_API_LISTEN=127.0.0.1:7878
```

```sh
sudo systemctl daemon-reload && sudo systemctl enable --now gozargahd
gzg auth set-password
# روی کامپیوتر خودت:
ssh -L 7878:127.0.0.1:7878 you@server      # بعد http://127.0.0.1:7878 را باز کن
```

### ب. باز کردن از اینترنت (TLS + رمز + TOTP)

```ini
[Service]
Environment=GOZARGAH_UI_DIR=/usr/share/gozargah/ui
Environment=GOZARGAH_API_TLS=0.0.0.0:7879
Environment=GOZARGAH_API_TLS_NAMES=203.0.113.10,gz.example.org
```

`GOZARGAH_API_TLS_NAMES` فهرست IPها و نام‌هایی است که در مرورگر می‌زنی (با کاما جدا کن؛ مقدارهای مثال را عوض کن). برای
آن‌ها یک گواهی self-signed ساخته می‌شود، پس مرورگر یک بار هشدار می‌دهد.

```sh
sudo systemctl daemon-reload && sudo systemctl enable --now gozargahd
gzg auth set-password
gzg auth totp-enroll         # یک secret و یک آدرس otpauth:// چاپ می‌کند
gzg auth totp-confirm 123456 # کدی از برنامهٔ authenticator
```

- **ورود از راه دور TOTP می‌خواهد.** تا وقتی ثبت نشود، daemon هشدار می‌دهد و کسی از راه دور نمی‌تواند وارد شود.
- HTTP ساده روی هر آدرسی جز loopback رد می‌شود.
- پورت TLS را فقط برای IP خودت باز کن: `sudo ufw allow from <your-ip> to any port 7879`.
- مطمئن شو تنظیمات ماند: `systemctl show gozargahd -p Environment` و `ss -ltn | grep 7879`.
- اگر drop-in مدام برمی‌گردد، آن را با `systemctl edit` و زیر خط «discard» نوشته‌ای. فایل را مستقیم بساز، مثل بالا.

برای قرار دادن پشت nginx یا Caddy، به `127.0.0.1:7878` پروکسی کن و `GOZARGAH_API_ORIGINS` را روی origin سایتت بگذار.
(این چیدمان تست نشده است.)

## ۳. قبل از فعال کردن capture

۱. **دسترسی کنسول.** مطمئن شو بدون SSH هم به سرور می‌رسی.
۲. **یک تایمر ایمنی** که اگر خودت را قفل کردی قوانین را بردارد:
   ```sh
   (setsid sh -c 'sleep 120; /usr/lib/gozargah/panic-reset.sh' </dev/null >/dev/null 2>&1 &)
   gzg enable
   ```
   وقتی همه‌چیز کار کرد، تایمر را لغو کن (`sleep` آن را `kill` کن).
۳. **برنامهٔ پروکسی را bypass کن**: `gzg bypass /usr/bin/sing-box`.
۴. **دربارهٔ kill switch تصمیم بگیر.** با روشن بودنش، پروکسی مرده یا daemon متوقف‌شده ترافیک *خروجی* سرور (به‌روزرسانی،
   مانیتورینگ، فراخوانی API) را تا برگشتنش قطع می‌کند. بیشتر سرورها آن را **خاموش** می‌خواهند: `gzg set kill-switch off`.
۵. **IPv6.** اگر سرور از راه IPv6 قابل دسترسی است یا سرویس روی IPv6 دارد، پایین را ببین.

## چه چیزی تست شده

مجموعهٔ تست (`e2e-server.sh`) در network namespaceهای یک‌بارمصرف با یک آدرس شبیه عمومی اجرا می‌شود و با capture روشن بررسی می‌کند:

- TCP ورودی، ping و یک **نشست طولانی** هنگام روشن کردن، تغییر شبکه و خاموش کردن سالم می‌مانند؛
- همین برای **IPv6** با بلاک IPv6 روشن؛
- **daemon کشته‌شده** (قوانین می‌مانند): ورودی کار می‌کند، خروجی طبق طراحی قطع است و بعد از راه‌اندازی دوباره همه‌چیز برگشته و تأیید شده است؛
- توقف عادی با kill switch **روشن** قوانین را نگه می‌دارد (خروجی قطع، ورودی سالم)؛ با **خاموش** آن‌ها را برمی‌دارد؛
- **پروکسی مرده**: ورودی و ping سالم، ترافیک آن قانون شکست می‌خورد و *مستقیم نمی‌رود*؛
- کنترل‌های منفی: ping خروجی هنوز توسط kill switch drop می‌شود و IPv6 خروجی هنوز reject می‌شود.

این مجموعه یک باگ واقعی پیدا کرد: kill switch و بلاک IPv6 *پاسخ* به ping ورودی و ورود از راه IPv6 را drop می‌کردند. حالا
فقط بسته‌هایی را drop می‌کنند که خودشان گفتگو را شروع می‌کنند.

## چه چیزی تست نشده

شبکهٔ واقعی ارائه‌دهنده (چند اینترفیس، مسیرهای cloud-init)، راه‌اندازی مجدد واقعی، ترافیک خود کانتینرهای Docker، و
سرور واقعی Fedora یا Arch.

## IPv6 روی سرور

capture فقط IPv4 را مدیریت می‌کند. با **IPv6 = block**، IPv6 خروجی reject می‌شود تا قانون‌ها را دور نزند؛ پاسخ به
اتصال‌هایی که از راه IPv6 آمده‌اند مجاز است. با **pass**، IPv6 دست‌نخورده است و پروکسی نمی‌شود. اگر برنامهٔ پروکسی تو به
مقصد از راه IPv6 وصل می‌شود، این تنظیم خود پروکسی است (مثلاً `ipv4_only` در sing-box)، نه گذرگاه.
