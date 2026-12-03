# فاز ۷ — کارایی، بسته‌بندی، انتشار

## کارها
- [ ] **کارایی**: cache تصمیم برای کانکشن‌های direct و bypass در کرنل (nft set از `(cgroup|uid, dst)` با timeout) تا ترافیک direct از userspace رد نشود؛ splice/zero-copy برای relay؛ benchmark (throughput، latency، CPU، RAM) و هدف‌گذاری (مثلاً < 50MB RAM idle).
- [ ] **eBPF** برای تشخیص پروسه (`cgroup/connect4/6`، `sock_ops`) با fallback به sock_diag.
- [ ] **TUN mode** اختیاری (گزینهٔ طرح) برای پوشش کامل.
- [ ] DoT کامل، DNSCrypt / DoQ (بررسی نیاز).
- [ ] بسته‌بندی: deb، rpm، AUR، AppImage/Flatpak برای UI دسکتاپ (core باید سیستمی نصب شود)، polkit policy، گروه `gozargah`، اسکریپت uninstall که panic-reset را اجرا کند.
- [ ] import/export پیکربندی (JSON) و import از ZeroOmega/Proxifier (بررسی).
- [ ] مستندات کاربر (فارسی و انگلیسی)، CI (fmt، clippy، test، build UI).
- [ ] تم روشن، RTL و ترجمهٔ فارسی.
