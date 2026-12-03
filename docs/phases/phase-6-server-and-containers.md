# فاز ۶ — سرور headless، کانتینرها، system proxy

## کارها
- [ ] **کانتینرها و VMها** (طبق صفحهٔ Desktop vs Web: «server processes and containers»): capture ترافیک forward شده (docker bridge، podman، libvirt) در prerouting؛ تشخیص کانتینر از cgroup (`/proc/PID/cgroup` → docker/containerd id → نام کانتینر از API docker اختیاری). rule matcher جدید: `Container{name|image}`، `SystemdUnit{name}`، `User{uid}`.
- [ ] هماهنگی با جداول nft داکر/firewalld/ufw بدون شکستن آن‌ها (اولویت hookها مستند شود).
- [ ] **System proxy mode** (برای اپ‌هایی که فقط proxy سیستم را می‌فهمند): backendهای GNOME (gsettings)، KDE (kwriteconfig)، env (`/etc/environment.d`)؛ با یک HTTP/SOCKS listener محلی خود core که همان rule engine را اعمال می‌کند.
- [ ] «Launch via Gozargah»: اجرای برنامه در یک cgroup/scope مخصوص (`systemd-run --user --scope`) با پروفایل خاص.
- [ ] نصب روی سرور بدون GUI: فقط `gozargahd` + وب؛ wizard اولین ورود (ساخت رمز + TOTP).
