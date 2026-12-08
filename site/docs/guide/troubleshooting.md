# عیب‌یابی

## با روشن کردن capture همه‌چیز از کار افتاد

اول خاموشش کن: `gzg disable` یا اگر daemon جواب نمی‌دهد `sudo /usr/lib/gozargah/panic-reset.sh`. بعد:

- **برنامهٔ پروکسی در لیست bypass هست؟** بدون آن، ترافیک خود پروکسی capture می‌شود و حلقه می‌زند.
- **پروکسی زنده است؟** `gzg proxy test <id>`. اگر قانونی به پروکسی مرده اشاره کند، آن ترافیک عمداً مسدود می‌شود.
- خط وضعیت *degraded* را با دلیلش می‌گوید: بخوانش.

## به نظر می‌رسد قانونی اعمال نمی‌شود

اتصال را در **Traffic Monitor** باز کن: پنل می‌گوید کدام قانون تصمیم گرفته و گام‌های *Why* مسیر را نشان می‌دهند. دلایل
رایج: قانون قبلی (عدد اولویت کمتر) زودتر تطبیق کرده؛ برنامه در لیست bypass است؛ اتصال نام دامنه ندارد (از IP یا بازه
استفاده کن)؛ capture بعد از باز شدن اتصال روشن شده (فقط اتصال‌های جدید).

## برنامه در Traffic Monitor دیده نمی‌شود

- فقط با `127.0.0.1` حرف می‌زند (loopback هرگز capture نمی‌شود).
- در لیست bypass است.
- با یک قانون **Hidden** پنهان شده (بج را ببین).
- داخل کانتینر اجرا می‌شود: ترافیک کانتینر capture نمی‌شود، فقط خود پردازش `dockerd`.
- pull خود Docker: اگر `docker.service` مقدار `HTTP_PROXY=http://127.0.0.1:…` دارد، `dockerd` به یک پروکسی loopback وصل
  می‌شود و گذرگاه هرگز آن را نمی‌بیند. برای مدیریت Docker با قانون، این تنظیم را بردار.

## صفحات رابط وب از ماشین دیگر باز نمی‌شود

HTTP ساده فقط روی loopback کار می‌کند. از تونل SSH یا شنوندهٔ TLS با TOTP استفاده کن (بخش [سرور](/guide/server) را ببین).
`ss -ltn | grep 7879`، فایروال و `journalctl -u gozargahd -n 30` را بررسی کن.

## override سرویس را عوض کردم و برگشت

`systemctl edit` هر چه زیر خط «Edits below this comment will be discarded» نوشته شود دور می‌ریزد. فایل
`/etc/systemd/system/gozargahd.service.d/override.conf` را مستقیم بساز و بعد `systemctl daemon-reload` را بزن.

## IP که یک سایت نشان می‌دهد IPv6 است

این انتخاب خانوادهٔ آدرس توسط برنامهٔ پروکسی در خروجی است، نه گذرگاه. پروکسی را روی ترجیح یا اجبار IPv4 بگذار
(مثلاً `ipv4_only` در DNS و `domain_strategy` در sing-box).

## بعد از sleep لپ‌تاپ باید capture را خاموش و روشن کنم

در دست بررسی است. قبل از خاموش و روشن کردن این‌ها را بگیر و به issue پیوست کن: `gzg status`، `gzg dns status`،
`journalctl -u gozargahd --since -10min`.

## اضطراری

```sh
sudo /usr/lib/gozargah/panic-reset.sh      # جدول nftables و policy routing را برمی‌دارد
```

دو بار اجرایش بی‌خطر است و هرگز به جدول‌های دیگر فایروال (Docker، firewalld، ufw) دست نمی‌زند.
