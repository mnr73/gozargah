# معماری

> وضعیت (2026-12-03): **مکانیزم capture در lab تأیید شد** (فاز ۰ و ۱): nft `type route hook output` + mark، `ip rule fwmark` → `local default dev lo`، TPROXY برای TCP و UDP، سوکت‌های خودی با `SO_MARK` بای‌پس. هنوز روی host واقعی (Docker/NAT، sing-box واقعی، Flatpak/Snap) تست نشده.
> **انحرافات اجراشده نسبت به این سند:** config = JSON (نه SQLite)؛ کنترل = JSON-lines روی Unix socket تا فاز ۳؛ بای‌پس هستهٔ پروکسی = لیست مسیر exe در تنظیمات (`gzg bypass`)، نه uid؛ تشخیص پروسه با netlink `sock_diag` (TCP: `(src,dst)`، **UDP: `(dst,src)`**)؛ نام جدول/مارک: `inet gozargah`، `0x475a` (بای‌پس)، `0x4741` (capture).

## نمای کلی
```
┌───────────────────────── user session ─────────────────────────┐
│  gozargah-desktop (Tauri)        Browser → https://host:7878    │
│         └──────── shared UI (Vue 3, packages/ui) ───────┘       │
└───────────────┬─────────────────────────────┬───────────────────┘
        Unix socket (peer-cred auth)    TCP+TLS (password+TOTP)
┌───────────────┴─────────────────────────────┴───────────────────┐
│ gozargahd  (Rust, systemd service, root w/ limited caps)        │
│  api      REST + WebSocket (events, live connections)           │
│  rules    rule engine (priority-ordered, first match wins)      │
│  relay    transparent TCP/UDP listener → Direct / SOCKS5 / HTTP │
│  procmon  socket → PID → exe path / cmdline / cgroup / uid      │
│  dns      local resolver 127.0.0.53-like on 127.0.0.1:5353? →DoH│
│  guard    nftables table `inet gozargah`, ip rules, IPv6, kill  │
│           switch, verification loop                             │
│  health   upstream probes (latency, exit IP, UDP support)       │
│  store    SQLite config + in-memory connection ring buffer      │
└─────────────────────────────────────────────────────────────────┘
```

## مکانیزم capture (انتخاب‌شده برای MVP): «Redirect-all + تصمیم در userspace»
همان مدل Proxifier: **همهٔ** ترافیک خروجی (به جز استثناها) به relay داخلی core هدایت می‌شود؛ core برای هر کانکشن تصمیم می‌گیرد.

1. **nftables** (جدول اختصاصی `inet gozargah`):
   - زنجیرهٔ `output` (type route / filter): ترافیک لوکال‌جنریتد را **mark** می‌کند، به جز:
     - مقصد loopback / شبکه‌های محلی پیکربندی‌شده (LAN bypass اختیاری)،
     - سوکت‌های خود core (با `SO_MARK` مخصوص، مثلاً `0x475a`)،
     - پروسه‌های bypass (هستهٔ v2rayN/xray/sing-box) — با `meta skuid`، یا `socket cgroupv2`، یا تشخیص خودکار پروسه‌ای که روی پورت upstream گوش می‌دهد.
   - policy routing: `ip rule add fwmark <M> lookup <T>` + `ip route add local default dev lo table <T>` ⇒ بسته دوباره از lo وارد `prerouting` می‌شود و آنجا **TPROXY** به پورت relay (TCP و UDP).
   - جایگزین سادهٔ TCP-only برای شروع spike: `nat output … redirect to :PORT` و خواندن مقصد اصلی با `SO_ORIGINAL_DST`.
2. **relay**: سوکت `IP_TRANSPARENT` مقصد اصلی را می‌داند. procmon پروسه را پیدا می‌کند. rules تصمیم می‌گیرد:
   - **Direct** → core خودش با `SO_MARK` (که capture نمی‌شود) وصل می‌شود.
   - **Proxy** → SOCKS5 CONNECT / UDP ASSOCIATE یا HTTP CONNECT به upstream. اگر domain معلوم است، **domain** به upstream فرستاده می‌شود (resolve راه‌دور، بدون DNS leak).
   - **Block** → RST / بستن.
   - upstream در دسترس نیست → **Block** (fail-closed) + رویداد.
3. **Kill switch در سطح کرنل**: اگر core کرش کند، چون TPROXY به سوکتی که وجود ندارد اشاره می‌کند، کانکشن‌ها شکست می‌خورند (fail-closed طبیعی). یک «حالت emergency direct» فقط با اقدام صریح کاربر.
4. **حذف تمیز**: روی stop، جدول و ip ruleها پاک می‌شوند — مگر kill switch «persistent» روشن باشد (آن‌وقت یک جدول حداقلی block-all-except-loopback باقی می‌ماند). `scripts/panic-reset.sh` همیشه همه چیز را پاک می‌کند.

### چرا این مدل؟
- per-app روی برنامه‌های **در حال اجرا** هم کار می‌کند (نیاز نیست برنامه از داخل Gozargah اجرا شود).
- «Why this decision» و Traffic Monitor مستقیم از relay می‌آیند.
- هزینه: کل ترافیک از userspace رد می‌شود. برای دسکتاپ قابل قبول است؛ بهینه‌سازی (مسیر direct در کرنل با cache تصمیم و nft set) در فاز ۷.

### جایگزین‌ها (در فاز ۰ مقایسه/ثبت شود)
- **cgroup-based**: فقط ترافیک cgroupهای خاص capture شود (`socket cgroupv2 level …`). سبک‌تر ولی برنامهٔ در حال اجرا باید به cgroup منتقل شود (`systemd-run --scope` یا نوشتن PID در `cgroup.procs`). برای «Launch via Gozargah» مفید است.
- **TUN** (مثل sing-box/tun2socks): پوشش کامل‌تر ولی تشخیص پروسه سخت‌تر و پیچیدگی بیشتر. بعد از MVP.

## تشخیص پروسه (procmon)
- برای کانکشن ورودی به relay، 4-tuple اصلی معلوم است. با **netlink sock_diag (INET_DIAG)** سوکت سمت برنامه پیدا می‌شود → `inode` + `uid`.
- `inode` → PID با اسکن `/proc/*/fd` (با cache و ایندکس افزایشی؛ پرهزینه است، اندازه‌گیری شود).
- از PID: `/proc/PID/exe`، `cmdline`، `cgroup` (برای تشخیص flatpak/snap/systemd unit/container)، `status` (uid).
- بعداً: eBPF (`cgroup/connect4/6` یا kprobe روی `tcp_connect`) برای دقت و سرعت.
- کانکشن‌های کوتاه‌عمر/UDP ممکن است قبل از lookup بسته شوند → حالت «unknown process» باید در rules پشتیبانی شود.

## DNS و قوانین دامنه‌ای
- برنامه‌ها خودشان DNS می‌پرسند؛ relay فقط IP می‌بیند. راه‌حل:
  1. **resolver داخلی** core: همهٔ ترافیک پورت 53 (UDP/TCP) به resolver داخلی redirect می‌شود (و DoT 853 به بیرون بلاک/مدیریت). resolver از طریق **DoH** (و بعداً DoT) جواب می‌گیرد — درخواست DoH خودش طبق rule از پروکسی یا direct می‌رود.
  2. resolver نگاشت `IP → domain` (با TTL) نگه می‌دارد؛ relay از آن برای match دامنه و برای فرستادن domain به SOCKS5 استفاده می‌کند.
  3. **Sniffing**: خواندن SNI از TLS ClientHello و Host از HTTP به‌عنوان منبع دوم (ECH این را محدود می‌کند — ثبت شود).
  4. اختیاری (بعداً): **fake-ip** مثل Clash برای دقت کامل دامنه.
- برنامه‌هایی که DoH خودشان را دارند (Firefox/Chrome) از resolver دور می‌زنند؛ سیاست: لیست endpointهای DoH شناخته‌شده را بلاک کن (اختیاری) یا به sniffing تکیه کن. در UI شفاف گفته شود.

## DNS (پیاده‌شده در فاز ۲)
- `chain dnsnat` (nat output) همهٔ UDP/TCP پورت ۵۳ را به `127.0.0.1:dns.port` می‌فرستد؛ سوکت‌های خودمان `SO_MARK` دارند و از redirect معاف‌اند. `chain out` پورت ۵۳ را **capture نمی‌کند** (وگرنه redirect دور زده می‌شد). `chain guard` هر بستهٔ باقی‌ماندهٔ :53 را با counter دراپ می‌کند (شاخص نشت).
- **سوکت‌های resolver باید علامت bypass داشته باشند** (پاسخ‌ها): بدون آن، با lan-bypass خاموش پاسخ به کلاینت غیر-LAN capture می‌شود.
- resolver: cache TTL، DoH (rustls، گواهی همیشه تأیید)، مسیر `auto|direct|proxy:<id>`؛ با پراکسی، **نام** سرور DoH به SOCKS داده می‌شود. خطا ⇒ SERVFAIL، fallback فقط اختیاری و شمارش‌شده.
- IP→domain از جواب‌های DNS (TTL کلمپ ۳۰ ثانیه..۱ ساعت)؛ اگر نبود و قانونی دامنه‌ای وجود دارد، SNI/Host از اولین بایت‌های اتصال خوانده می‌شود (فقط پورت‌های ۸۰/۴۴۳/۸۰۸۰/۸۴۴۳، حداکثر ۴۰۰ms) و **فقط برای تطبیق قانون** استفاده می‌شود.
- وضعیت محافظت‌ها: `guard.verify` فهرست nft را دوباره می‌خواند؛ `Features` از **وجود قانون** (comment) می‌آید.

## API
- REST (JSON) + WebSocket برای stream رویدادها و کانکشن‌های زنده. نسخه‌دار: `/api/v1`.
- دسکتاپ: Unix socket `/run/gozargah/api.sock` با احراز هویت از روی `SO_PEERCRED` (عضو گروه `gozargah`).
- وب: `127.0.0.1:7878` پیش‌فرض (رمز اختیاری)؛ remote فقط با TLS + password + TOTP و bind روی interfaceهای انتخابی.
- OpenAPI spec در `api/openapi.yaml` (منبع واحد برای تایپ‌های TS در UI).

## استک
| بخش | انتخاب | crateها/کتابخانه‌ها (پیشنهاد) |
|---|---|---|
| core | Rust stable, tokio | `tokio`, `socket2`, `nix`, `rtnetlink`/`netlink-packet-sock-diag`, `nftables` (JSON via `nft -j`), `hickory-resolver`/`hickory-proto` (DoH), `reqwest` (rustls), `axum` + `tokio-tungstenite`, `rusqlite`, `serde`, `tracing`, `clap` |
| UI | Vue 3 + TS + Vite + Tailwind 4 + Pinia + vue-router | فونت Inter + JetBrains Mono (مثل طرح) |
| desktop | Tauri 2 | tray, notification plugin |
| packaging | systemd unit، deb/rpm/AUR | فاز ۷ |

## ساختار پیشنهادی repo
```
Gozargah/
  crates/
    gozargah-core/      # lib: rules, relay, procmon, dns, guard, health, store
    gozargahd/          # bin: daemon (systemd)
    gozargah-cli/       # bin: gzg — CLI روی همان API (برای سرور و تست)
  spike/                # کد دورریختنی فاز ۰
  api/openapi.yaml
  ui/                   # Vue app مشترک (pnpm workspace)
  desktop/              # Tauri shell
  packaging/            # systemd, polkit, deb/rpm
  scripts/panic-reset.sh, scripts/netns-lab.sh
  docs/
  design/
```

## جریان یک کانکشن (مثال طرح)
Firefox (pid 4182, `/usr/lib/firefox/firefox`) → `www.youtube.com` 142.250.185.78:443
1. nft output: mark ← (نه bypass) → TPROXY → relay:7890
2. procmon: sock_diag → inode → pid 4182 → exe
3. dns map: 142.250.185.78 → www.youtube.com (یا SNI)
4. rules: «#6 Browsers via Germany» match → Proxy(v2rayN-socks)
5. health: upstream up → SOCKS5 CONNECT `www.youtube.com:443` (domain، نه IP)
6. ثبت در connection table: app, dest, port, ↑/↓, duration, route, rule id, interface → WebSocket → UI
