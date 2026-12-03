# فاز ۱ — Core daemon: relay، قوانین، پروکسی‌ها

**هدف:** تبدیل spike به یک daemon واقعی و قابل نگهداری، بدون UI. کنترل از طریق CLI (`gzg`) و API.
**پیش‌نیاز:** فاز ۰ با معیار خروج کامل.

## کارها
- [x] Cargo workspace: `crates/gozargah-core` (lib)، `crates/gozargahd` (bin)، `crates/gozargah-cli` (bin `gzg`).
- [x] **مدل داده** (serde + SQLite با `rusqlite`، migrationها در کد):
  - `Proxy { id, name, kind: Socks5|Http|Https, host, port, auth?: {user, pass}, udp: Auto|On|Off, color }`
  - `Rule { id, priority, group?, enabled, matchers: [App{exe|name|cmdline-glob}|Domain{exact|suffix|keyword|regex}|Ip|Cidr|Port{range}|Protocol{tcp|udp}], action: Proxy(id)|Direct|Block, expires_at?, note }` — همهٔ matcherهای یک rule باید match شوند (AND)؛ اولین rule با کمترین priority برنده.
  - `Profile { id, name, color, rules: ordered, default_action, dns_settings_ref, security_settings }` + `active_profile`.
- [x] **guard (نسخهٔ ۱)**: اعمال/حذف قوانین nft به صورت اتمیک (`nft -f` با یک فایل کامل، یا `nft -j`)، مدیریت `ip rule`/route table، **verification loop** (هر N ثانیه و بعد از هر تغییر: `nft -j list table inet gozargah` را با حالت مورد انتظار مقایسه کن) → `SecurityStatus`.
- [~] **relay**: TCP + UDP (طبق نتیجهٔ فاز ۰)، SOCKS5 (no-auth + user/pass، CONNECT + UDP ASSOCIATE)، HTTP/HTTPS CONNECT (با Basic auth)، direct با SO_MARK، block. timeoutها، backpressure، شمارش بایت.
- [~] **procmon**: sock_diag + /proc با cache (inode→pid)، invalidation، fallback «unknown».
- [x] **health**: probe دوره‌ای هر upstream (TCP connect + SOCKS handshake + یک HTTP GET از طریق آن به endpoint قابل تنظیم برای latency و exit IP)، تشخیص پشتیبانی UDP. وضعیت `Up|Degraded|Down`.
- [x] **fail-closed**: route به upstream Down → block + رویداد `ProxyDown{proxy, held_connections}`.
- [x] **connection table**: ring buffer در حافظه (مثلاً ۵۰۰۰ کانکشن آخر) با `{id, pid, exe, uid, src, dst_ip, dst_domain?, port, proto, rule_id, action, proxy_id, iface, bytes_up, bytes_down, started, ended?, decision_trace}`. `decision_trace` = مراحل تصمیم برای «Why this decision».
- [x] **رویدادها**: event bus داخلی (tokio broadcast): ConnectionOpened/Closed، RuleMatched، ProxyStateChanged، SecurityStatusChanged، NetworkChanged.
- [x] **CLI** (`gzg`): `status`, `proxy add/list/test`, `rule add/list/move/rm`, `profile list/use`, `conns [--follow]`, `why <conn-id>`. فعلاً CLI مستقیم lib را صدا نزند؛ از طریق API (فاز ۳) — تا آن موقع یک Unix socket ساده JSON-RPC کافی است، یا API فاز ۳ را همین‌جا شروع کنید.
- [~] **systemd unit** (`packaging/gozargahd.service`) با hardening (`CapabilityBoundingSet`, `ProtectSystem=strict`, `StateDirectory=gozargah`, `RuntimeDirectory=gozargah`). خاموش شدن تمیز با SIGTERM.
- [x] تست‌ها: unit test برای rule engine (match، priority، expiry)، تست یکپارچه در netns (اسکریپت) برای proxy/direct/block/fail-closed.

## معیار خروج
- daemon زیر systemd اجرا می‌شود، با `gzg` پروکسی و rule تعریف می‌شود و `gzg conns --follow` کانکشن‌ها را با PID/exe/rule/route نشان می‌دهد.
- تست‌های fail-closed و panic-reset فاز ۰ روی daemon هم پاس می‌شوند.
- restart daemon/سیستم: پیکربندی حفظ و دوباره اعمال می‌شود.


## Results / findings
**تاریخ:** 2026-12-03 · همهٔ تست‌ها در lab بدون sudo و بدون دست‌زدن به شبکهٔ host. اجرای همه‌چیز: `scripts/run-all-tests.sh` (آخرین اجرا: **۰ suite ناموفق**؛ ۵۸ تست واحد + e2e برای TCP/proxy/fail-closed، UDP با و بدون پشتیبانی upstream، bypass، و ۳ تست رگرسیون فاز ۰). `cargo clippy -D warnings` و `cargo fmt` تمیز.

### ساخته شد
| بخش | وضعیت |
|---|---|
| workspace: `gozargah-core` (lib)، `gozargahd`، `gozargah-cli` (باینری `gzg`) | ✅ |
| `model` (Proxy/Rule/Profile/Settings/Config، `validate`، schema نسخه‌دار) | ✅ ۷ تست |
| `engine` (قانون‌ها: app/name/cmdline/domain×4/ip/cidr/port/proto/unknown-process، اولویت، انقضا، LAN و bypass، **ProxyDown ⇒ Block**، trace برای «Why») | ✅ ۱۰ تست |
| `store` (JSON اتمیک، فایل خراب هرگز با پیش‌فرض عوض نمی‌شود) | ✅ ۴ تست |
| `guard` (جدول `inet gozargah`، `ip rule`، verify با بازخوانی سیستم، heal، remove) | ✅ تست واحد برای رندر + e2e برای رفتار واقعی |
| `relay` TCP+UDP (TPROXY، domain به SOCKS، fail-closed، UDP بدون پشتیبانی ⇒ drop) | ✅ e2e |
| `upstream` (SOCKS5 با user/pass، CONNECT، UDP ASSOCIATE؛ HTTP CONNECT با Basic) | ✅ ۸ تست با سرور جعلی |
| `procmon` (netlink `sock_diag` + کش inode→pid) | ✅ ۵ تست |
| `health` (probe: تأخیر، exit IP، پشتیبانی UDP؛ ۲ خطا ⇒ Down) | ✅ ۴ تست |
| `conntable` (ring buffer، بایت‌ها)، `events` (bus)، `control` (JSON-lines روی Unix socket)، `app` (عملیات + عملیات سیستم زیر یک قفل) | ✅ |
| `gozargahd` (SIGTERM ⇒ پاک‌کردن rules؛ SIGKILL ⇒ rules می‌مانند ⇒ fail-closed؛ restart دوباره اعمال می‌کند) | ✅ e2e |
| `gzg`: `status enable disable proxy{list,add,rm,test} rule{list,add,rm,move,enable,disable} profile{list,add,use,rm} bypass conns [-f] why config` | ✅ |
| `packaging/gozargahd.service` (با hardening) | ⚠️ نوشته شد ولی **با systemd اجرا نشد** |

### e2e روی daemon واقعی (همه PASS)
نصب‌نشدن چیزی قبل از enable · `enable` فقط با VERIFIED · per-app proxy/direct با IP خروجی درست · Strict profile بلاک می‌کند · **proxy خاموش ⇒ ۴ تلاش curl، ۰ بسته به مقصد، `why` می‌گوید «BLOCKED instead of going direct»** · حذف دستی جدول ⇒ ظرف ~۶ ثانیه heal و دوباره VERIFIED · SIGKILL ⇒ rules می‌مانند و curl direct نمی‌شود، restart = بازگشت · `disable` ⇒ `nft list ruleset` **دقیقاً** مثل قبل · SIGTERM ⇒ rules پاک · config خراب ⇒ daemon بالا نمی‌آید و فایل دست‌نخورده می‌ماند · bypass list ⇒ هستهٔ ساختگی direct می‌رود و بقیه proxy.

### باگ‌های واقعی که تست‌ها گرفتند
1. **`sock_diag` برای UDP سوکت اشتباه (سمت سرور) برمی‌گرداند.** تست اول (فقط مقایسهٔ pid) سبز بود چون هر دو سوکت در یک پروسه بودند؛ در e2e، برنامه به‌صورت `gozargahd` (سوکت جعلی خودمان) شناسایی شد. اصلاح: TCP با `(src,dst)` و UDP با `(dst,src)` پرسیده می‌شود؛ تست حالا **inode** را مقایسه می‌کند.
2. **`reapply` relay را دوباره bind می‌کرد و خودش با «address in use» می‌شکست.** حالا اگر فقط ruleset عوض شده، relay دست‌نخورده می‌ماند؛ `stop_listeners` منتظر پایان واقعی task می‌شود.
3. **متغیر محیطی `ALL_PROXY` از caller وارد lab می‌شد** و curlهای lab را به پروکسی واقعی می‌فرستاد (۷ شکست ظاهراً بی‌ربط، بعد از `rustup` با `ALL_PROXY` در همان shell). `netns-lab.sh` حالا همهٔ proxy varها را `unset` می‌کند.
4. tcpdump و `pkill -f` در اسکریپت‌ها: اولی بدون `-Z root` بی‌صدا کار نمی‌کرد (فاز ۰)، دومی توسط ابزار ایمنی رد شد ⇒ kill با PID.

### چیزهایی که **انجام نشده یا با آن‌ها فاصله داریم** (صادقانه)
- [ ] **اجرا زیر systemd و host واقعی** (unit فقط نوشته شده؛ hardening مثل `MemoryDenyWriteExecute` و `ProtectSystem=strict` روی خود daemon امتحان نشده؛ معیار «restart سیستم» فقط به‌صورت restart daemon تست شد).
- [ ] **proxy نوع `https`** (TLS به خود پروکسی): در مدل هست ولی `connect_via` عمداً خطای صریح می‌دهد (نیاز به crate TLS).
- [ ] **DNS/DoH داخل daemon**: در فاز ۲. فعلاً `DomainMap` و ارسال domain به SOCKS آماده است ولی کسی آن را پر نمی‌کند، پس قانون دامنه‌ای در daemon هنوز در عمل match نمی‌شود (در spike فاز ۰ جواب داد).
- [ ] **IPv6**: فقط حالت Block (nft). relay v6 نیست.
- [ ] **اشتباه‌گرفتن ping/ICMP و کانتینرها**: capture فقط OUTPUT است؛ ترافیک forward شدهٔ Docker فاز ۶.
- [ ] **اتصال‌های فوراً بسته‌شونده** هنوز `unknown process` می‌شوند (محدودیت فاز ۰). matcher `unknown-process` هست.
- [ ] throughput/مصرف RAM در release اندازه‌گیری نشد؛ سرعت lookup پروسه (کش) هم نه.
- [ ] تست با sing-box/v2rayN واقعی و بای‌پس آن (در فاز ۰ هم «نیاز به host» ثبت شد). **توجه:** هستهٔ v2rayN با uid شما (۱۰۰۰) اجرا می‌شود؛ بای‌پس روی مسیر فایل اجرایی تنظیم می‌شود (`gzg bypass '*/sing-box'`)، نه uid.
- [ ] CLI بدون API HTTP (فاز ۳)؛ مجوز سوکت با گروه `gozargah` هنوز با packaging واقعی تست نشده.
- [ ] `ConnectionClosed` فقط یک بار می‌آید؛ ConnRecord بایت‌های UDP را به‌صورت جمع می‌شمارد (دقیق‌تر از «بسته‌ها» نیست).

### تصمیم‌ها/انحراف از طرح
- **JSON به‌جای SQLite** برای config (کوچک، خوانا و diff‌پذیر مثل `.erd.json`/preset‌های turbo-sticker؛ تاریخچهٔ کانکشن فقط در حافظه). اگر لازم شد تاریخچه بماند، SQLite بعداً.
- **`serve` کنترل با JSON-lines روی Unix socket** (نه HTTP) تا فاز ۳؛ همان `App` زیر آن است.
- پروفایل پیش‌فرض «Direct» و `enabled=false`: نصب تازه **هیچ چیز را تغییر نمی‌دهد** تا کاربر صریحاً روشنش کند.
