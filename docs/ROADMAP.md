# نقشهٔ راه

وضعیت: `[ ]` انجام‌نشده · `[~]` در حال انجام · `[x]` انجام شد (با شواهد در فایل فاز)

| فاز | عنوان | فایل | وضعیت |
|---|---|---|---|
| 0 | **Spike (فاز تستی)**: اثبات capture، تشخیص پروسه، SOCKS5، fail-closed، DNS | `phases/phase-0-spike.md` | [~] lab کامل (TCP/UDP/DNS/IPv6-Block)؛ فقط تست روی host باقی است |
| 1 | Core daemon: relay، rules، proxies، profiles، CLI، systemd | `phases/phase-1-core.md` | [~] کد و تست lab کامل؛ اجرای زیر systemd/host مانده |
| 2 | DNS (DoH)، قوانین دامنه‌ای، kill switch، IPv6، leak tests | `phases/phase-2-dns-and-leak-protection.md` | [~] کد و تست lab کامل؛ DoH اینترنتی/مرورگر واقعی/host مانده |
| 3 | API (REST + WS)، Unix socket، وب ریموت با TLS+TOTP | `phases/phase-3-api.md` | [ ] |
| 4 | UI مشترک Vue + Tauri دسکتاپ + وب | `phases/phase-4-ui.md` | [ ] |
| — | **MVP = فازهای ۰ تا ۴** | | |
| 5 | Firewall policies، Interactive، Learning mode | `phases/phase-5-firewall-interactive.md` | [ ] |
| 6 | سرور headless، کانتینرها، system proxy، launch via | `phases/phase-6-server-and-containers.md` | [ ] |
| 7 | کارایی، eBPF، TUN، بسته‌بندی، انتشار | `phases/phase-7-polish-and-packaging.md` | [ ] |

ترتیب وابستگی: 0 → 1 → (2 ∥ 3) → 4 → 5 → 6 → 7.

## سؤال‌های باز (از صاحب پروژه بپرسید، در زمان مشخص‌شده)
- [ ] (قبل از فاز ۴) تم روشن در MVP لازم است؟
- [ ] (قبل از فاز ۱) پیش‌فرض default action پروفایل اول: Direct یا Proxy؟ (پیشنهاد: پروفایل‌های آماده «Direct»، «Proxy all»، «Smart» مثل ZeroOmega)
- [x] (قبل از فاز ۲) LAN به‌طور پیش‌فرض bypass شود؟ — پیاده شد با پیش‌فرض «بله»، قابل خاموش کردن (`gzg set lan-bypass off`). **از owner تأیید نگرفته‌ایم.**
- [ ] (فاز ۵) کنترل inbound لازم است؟

## گزارش پیشرفت
| تاریخ | فاز | خلاصه |
|---|---|---|
| 2026-11-25 | — | برنامه‌ریزی و مستندات اولیه (بدون کد) |
| 2026-12-03 | 0 | lab rootless + spike TCP: TPROXY، per-app، block، fail-closed، panic-reset ثابت شد. UDP/DNS/IPv6/host مانده |
| 2026-12-03 | 0 | UDP (ASSOCIATE + drop بدون پشتیبانی)، DNS/DoH fail-closed، قانون دامنه‌ای، IPv6 Block، race در lab ثابت شد. فقط تست host (sing-box واقعی، Docker، Flatpak) مانده |
| 2026-12-03 | 1 | workspace + core + daemon + `gzg`؛ ۵۸ تست واحد + ۴ suite e2e (TCP/UDP/bypass/fail-closed) سبز؛ clippy تمیز. مانده: systemd/host، https proxy، DoH |
| 2026-12-03 | 2 | resolver داخلی + DoH (TLS واقعی، گواهی تأییدشده) + sniffing + kill switch + IPv6 block + leak tests + netlink watcher. ۹۶ تست واحد + ۷ suite e2e سبز. ۳ باگ واقعی پیدا و اصلاح شد (resolver reply capture، flush cache، self-trigger). مانده: DoH اینترنتی، مرورگر واقعی، host |
