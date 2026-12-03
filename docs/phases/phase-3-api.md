# فاز ۳ — API و امنیت دسترسی

**هدف:** API پایدار و نسخه‌دار که UI دسکتاپ، UI وب و CLI همه از آن استفاده کنند.
**پیش‌نیاز:** فاز ۱ (می‌تواند موازی با فاز ۲ جلو برود).

## کارها
- [x] `api/openapi.yaml` به‌عنوان منبع واحد؛ تولید تایپ TS برای UI (`scripts/gen-api-types.sh` → `api/schema.d.ts`). تست contract: همهٔ پاسخ‌های زندهٔ daemon با spec اعتبارسنجی می‌شوند.
- [x] axum: REST زیر `/api/v1` (۴۴ عملیات، ۳۵ مسیر؛ تفاوت‌ها با طرح اولیه در «Results» آمده):
  - `GET /status` (خلاصهٔ داشبورد + SecurityStatus)
  - `/proxies` CRUD + `POST /proxies/{id}/test`
  - `/rules` CRUD + `POST /rules/{id}/move` + `POST /rules/from-connection/{conn_id}`
  - `/profiles` CRUD + `POST /profiles/{id}/activate`
  - `GET /connections` (فیلتر، صفحه‌بندی) + `GET /connections/{id}` (با decision_trace)
  - `/dns/settings`, `GET /dns/queries`, `POST /dns/leak-test`
  - `/security/settings`, `POST /security/verify`
  - `GET /network` (interfaceها، routeها، شبکهٔ فعلی)
  - `GET/PUT /settings`
- [x] WebSocket `/api/v1/events`: subscribe به کانال‌ها (connections، events، status، dns) با پیام‌های JSON تایپ‌دار؛ throttle برای جدول کانکشن‌ها (batch هر ۵۰۰ms).
- [x] **Transportها**:
  - Unix socket `/run/gozargah/api.sock`، گروه `gozargah`، احراز با `SO_PEERCRED`.
  - TCP `127.0.0.1:7878` (پیش‌فرض خاموش یا با رمز اختیاری) — همان API + سرو کردن build ـِ UI (static) برای نسخهٔ وب.
  - Remote: bind روی interface انتخابی، فقط TLS (rustls؛ تولید self-signed یا مسیر گواهی)، login با password (argon2) + TOTP، session cookie (HttpOnly, Secure, SameSite=Strict)، rate-limit، بررسی Origin برای WS.
- [x] همهٔ تغییرات validate شوند (هیچ endpoint ـی دستور سیستمی خام نمی‌گیرد).
- [~] `gzg`: دستورهای `gzg auth …` از API socket استفاده می‌کنند؛ بقیهٔ دستورها عمداً روی control socket ماندند (توضیح در Results).
- [x] تست‌های API (axum test client) و تست auth.

## معیار خروج
- تمام عملیات فاز ۱ و ۲ از طریق API و `gzg` قابل انجام.
- دسترسی remote بدون TLS/TOTP ممکن نیست؛ تلاش‌های ناموفق rate-limit می‌شوند.


## Results / findings (2026-12-03)
**What exists:** crate `gozargah-api` (axum 0.8 + rustls), `core::auth` (argon2id + TOTP), `api/openapi.yaml`, `api/schema.d.ts`,
`gzg auth {info,set-password,totp-enroll,totp-confirm,totp-disable}`, daemon wiring, systemd unit variables.

**Transports.** (1) Unix socket `api.sock` next to the control socket, 0660 + group `gozargah`, no login: the kernel decides who may connect.
(2) Loopback TCP `GOZARGAH_API_LISTEN`, login required; binding a non-loopback address for plain HTTP is refused at startup.
(3) Remote TLS `GOZARGAH_API_TLS`: TLS 1.2/1.3 via rustls, self-signed certificate generated once (key mode 0600) or the user's own,
SHA-256 fingerprint logged. All three are OFF except the Unix socket.

**Security rules, each with a test that fails when the rule is removed (mutation-checked for CSRF, Origin and password leakage):**
- The first password can only be set through the Unix socket; over the network it needs a session and the current password again.
- Remote login is refused until TOTP is enrolled and confirmed; enrolment is not enforced until a code was proven (no self lock-out).
- TOTP codes are single use (a replay inside the 30 s window is refused) and tolerate one step of clock skew.
- Failed logins: generic "invalid credentials" (password and code are both always evaluated), 5 free tries then exponential lock-out
  per address (cap 15 min) plus a global cap of 60 failures/minute against address rotation. `429` carries `Retry-After`.
- Sessions: 256-bit random token, only its SHA-256 is kept in memory, 2 h idle / 24 h absolute, max 64, changing the password revokes all.
- Cookie `HttpOnly; SameSite=Strict; Path=/api` (+`Secure` on TLS). Cookie-authenticated changes need a same-origin `Origin`;
  a foreign `Origin` is refused on every request including the WebSocket upgrade. Bearer tokens are not ambient, so need no Origin.
- Upstream-proxy passwords are write-only: no response (status, config, proxies, WebSocket) contains them; updating without a password keeps it.
- No endpoint accepts a system command; every rule/proxy/profile goes through the same `Config::validate` the CLI uses (bad regex, bad
  port range, unknown proxy are 422). Bodies are limited to 256 KiB; 256 concurrent connections; header read timeout 10 s.

**WebSocket** `/api/v1/events`: `hello`, `status` (full, only when changed, <=2/s), `connections` (batched every 500 ms: 40 connections arrived
in <=3 messages), `events`, `dns` (entries carry a `seq`), `lagged` (client too slow: refetch), `pong`. A slow client cannot slow the daemon.

**Deviations from the plan (on purpose):**
- `POST /capture/enable|disable` instead of an `/enable` on `/status`: a verb on a resource of its own.
- `gzg` was NOT turned into an HTTP client for everything. The control socket (JSON lines) stays the CLI's door: it works when the HTTP stack is
  down, has no auth surface, and both doors call the same `App` methods, so they cannot drift. `gzg auth` uses HTTP because the credential
  endpoints are HTTP-only. Revisit if a remote CLI is wanted.
- `/dns/leak-test` GET returns the last results, POST runs them; `/security/verify` re-reads the firewall and repairs drift.
- `/network` is read-only (interfaces, IPv4 routes, resolvers).

**Bugs found on the way** (all fixed with a test): `/sys/class/net` lists the HOST's interfaces inside a network namespace (use `if_nameindex`);
the netchange lab test raced the kernel's IPv6 link-local assignment (a real address change the daemon rightly handles) and a "newest log
entry" check raced the periodic leak test.

**Verified:** 12 unit + 20 integration tests of the API crate over real Unix/TCP/TLS sockets and a real WebSocket client; the real daemon in the
lab (`e2e-api.sh`: enable capture over HTTP, VERIFIED read back from nftables, curl routed and visible in `/connections`, rule from a connection,
WebSocket event for that connection, TOTP through the CLI and HTTP, password change revokes tokens); 29 live responses validated against the spec.
**NOT verified:** the web UI is not built (phase 4), so the `Secure` cookie flow and `static_dir` are only tested with a stub page;
TLS was tested with a client that trusts the generated certificate, not with a browser; no load or long-running test;


**Host run (real machine, 56 PASS / 0 FAIL):** the API under the hardened systemd unit: API socket 0660, loopback refuses unauthenticated
requests (401), OpenAPI public, TLS listener answers with the generated self-signed certificate, curl without `-k` refuses it, plain HTTP on
the TLS port is not served, fingerprint is logged; state identical to the snapshot afterwards. Caveat of that run: ICMP was already blocked
upstream (step 7a), so "ICMP dropped by the kill switch" (7b) proved nothing that time; it was proven in the earlier host run.
