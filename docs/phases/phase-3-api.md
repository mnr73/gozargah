# فاز ۳ — API و امنیت دسترسی

**هدف:** API پایدار و نسخه‌دار که UI دسکتاپ، UI وب و CLI همه از آن استفاده کنند.
**پیش‌نیاز:** فاز ۱ (می‌تواند موازی با فاز ۲ جلو برود).

## کارها
- [ ] `api/openapi.yaml` به‌عنوان منبع واحد؛ تولید تایپ TS برای UI (`openapi-typescript`).
- [ ] axum: REST زیر `/api/v1`:
  - `GET /status` (خلاصهٔ داشبورد + SecurityStatus)
  - `/proxies` CRUD + `POST /proxies/{id}/test`
  - `/rules` CRUD + `POST /rules/{id}/move` + `POST /rules/from-connection/{conn_id}`
  - `/profiles` CRUD + `POST /profiles/{id}/activate`
  - `GET /connections` (فیلتر، صفحه‌بندی) + `GET /connections/{id}` (با decision_trace)
  - `/dns/settings`, `GET /dns/queries`, `POST /dns/leak-test`
  - `/security/settings`, `POST /security/verify`
  - `GET /network` (interfaceها، routeها، شبکهٔ فعلی)
  - `GET/PUT /settings`
- [ ] WebSocket `/api/v1/events`: subscribe به کانال‌ها (connections، events، status، dns) با پیام‌های JSON تایپ‌دار؛ throttle برای جدول کانکشن‌ها (batch هر ۵۰۰ms).
- [ ] **Transportها**:
  - Unix socket `/run/gozargah/api.sock`، گروه `gozargah`، احراز با `SO_PEERCRED`.
  - TCP `127.0.0.1:7878` (پیش‌فرض خاموش یا با رمز اختیاری) — همان API + سرو کردن build ـِ UI (static) برای نسخهٔ وب.
  - Remote: bind روی interface انتخابی، فقط TLS (rustls؛ تولید self-signed یا مسیر گواهی)، login با password (argon2) + TOTP، session cookie (HttpOnly, Secure, SameSite=Strict)، rate-limit، بررسی Origin برای WS.
- [ ] همهٔ تغییرات validate شوند (هیچ endpoint ـی دستور سیستمی خام نمی‌گیرد).
- [ ] `gzg` به کلاینت API تبدیل شود.
- [ ] تست‌های API (axum test client) و تست auth.

## معیار خروج
- تمام عملیات فاز ۱ و ۲ از طریق API و `gzg` قابل انجام.
- دسترسی remote بدون TLS/TOTP ممکن نیست؛ تلاش‌های ناموفق rate-limit می‌شوند.
