# فاز ۰ — Spike (فاز تستی): اثبات capture و مسیردهی

**هدف:** قبل از ساختن هر چیز، روی لینوکس واقعی ثابت کنیم که می‌توانیم ترافیک برنامه‌ها را به‌طور شفاف بگیریم، پروسه را تشخیص دهیم، به SOCKS5 بفرستیم یا direct/block کنیم، و وقتی پروکسی خاموش است **fail-closed** باشیم. کد این فاز **دورریختنی** است (`spike/`) ولی یافته‌هایش معماری را قطعی می‌کند.

**مدت تخمینی:** ۳–۵ روز کاری.

## پیش‌نیازها
- لینوکس با nftables (kernel ≥ 5.x)، `nft`, `ip`, `curl`, `tcpdump`, `dig`، Rust stable (`rustup`).
- upstream تست: v2rayN روی `127.0.0.1:10808` (SOCKS5). برای تست UDP اگر v2rayN UDP را پشتیبانی نکرد، یک SOCKS5 محلی دیگر (مثلاً `microsocks` یا `gost`) — این یکی برای تست fail-closed هم راحت خاموش/روشن می‌شود.
- **هشدار:** این ماشین روزمرهٔ صاحب پروژه است و Docker اجرا می‌کند. ترجیحاً در **network namespace** کار کنید؛ قوانین host فقط در جدول `inet gozargah`؛ اول `scripts/panic-reset.sh` را بسازید. شبکه ممکن است کند باشد؛ برای دانلود crate/ابزار از پروکسی `socks5h://127.0.0.1:10808` استفاده کنید.

## کارها
### 0.1 ابزار ایمنی و آزمایشگاه
- [ ] `scripts/panic-reset.sh`: حذف `table inet gozargah`، حذف `ip rule`/`ip -6 rule` با fwmark مخصوص، flush جدول route مخصوص (مثلاً table 2380). idempotent.
- [ ] `scripts/netns-lab.sh up|down`: یک netns `gzg-lab` با veth به host و NAT، تا spike داخل namespace اجرا شود و برنامهٔ تست (`curl`) هم در همان namespace. upstream (10808 روی host) از داخل ns از طریق IP ـِ veth host در دسترس باشد (اگر v2rayN فقط روی 127.0.0.1 گوش می‌دهد، یک `socat` یا SOCKS5 تست داخل ns بالا بیاورید).
- [ ] مستند کنید کدام تست‌ها در ns و کدام روی host انجام شد.

### 0.2 گرفتن TCP (نسخهٔ ساده)
- [ ] قوانین nft: `nat output` → `redirect to :7890` برای TCP، با استثنای: loopback، mark خود relay (`meta mark 0x475a`)، uid/cgroup هستهٔ upstream.
- [ ] باینری Rust `spike/gzg-spike`: listener روی 7890، خواندن مقصد اصلی با `getsockopt(SO_ORIGINAL_DST)`، ارسال به SOCKS5 upstream (CONNECT با IP) یا direct (با `SO_MARK`=0x475a)، کپی دوطرفه.
- [ ] تست: `curl https://ifconfig.me` (یا هر endpoint نمایش IP) → IP خروجی پروکسی؛ `tcpdump -i <wan> host <dest>` نشان دهد بسته‌ای مستقیم به مقصد نرفته.

### 0.3 TPROXY (مدل هدف) + UDP
- [ ] جایگزین redirect با mark در output + `ip rule fwmark … lookup 2380` + `local default dev lo table 2380` + TPROXY در prerouting (TCP و UDP). listener با `IP_TRANSPARENT`.
- [ ] UDP: دریافت با `IP_RECVORIGDSTADDR`، ارسال از طریق SOCKS5 UDP ASSOCIATE؛ اگر upstream پشتیبانی نکرد → drop. تست با `dig @1.1.1.1 example.com` (UDP به 53 — البته در فاز ۲ به resolver داخلی می‌رود) و یک تست QUIC (`curl --http3` اگر موجود).
- [ ] اندازه‌گیری: throughput (دانلود یک فایل بزرگ direct از طریق relay در برابر بدون relay)، CPU و RAM spike.
- [ ] تصمیم: TPROXY یا redirect برای MVP؟ IPv6 هم با همین مدل کار می‌کند؟ (حداقل تست کنید `ip -6` و TPROXY v6؛ در MVP IPv6 بلاک است ولی ببینیم ممکن است.)

### 0.4 تشخیص پروسه
- [ ] برای هر کانکشن ورودی: netlink `sock_diag` با 4-tuple سمت برنامه → inode, uid → PID با اسکن `/proc/*/fd` → `/proc/PID/exe`, `cmdline`, `cgroup`.
- [ ] لاگ کنید: `pid=4182 exe=/usr/lib/firefox/firefox dst=… → action=proxy`.
- [ ] اندازه‌گیری latency lookup (p50/p99) روی سیستمی با چند صد پروسه؛ نرخ «unknown» برای کانکشن‌های کوتاه و UDP.
- [ ] تست با: Firefox، یک اپ Flatpak (اگر نصب است)، یک AppImage، یک کانتینر Docker (فقط ثبت رفتار — در MVP ترافیک کانتینرها از FORWARD می‌آید، نه OUTPUT).

### 0.5 قانون ساده + fail-closed
- [ ] فایل `spike/rules.toml`: مثلاً `exe="/usr/bin/curl" → proxy`، `exe=*firefox* → proxy`، `cidr=192.168.0.0/16 → direct`، default → direct (برای spike).
- [ ] upstream خاموش (SOCKS5 تست را kill کنید): کانکشن‌های route proxy باید **fail شوند**، نه direct. با tcpdump ثابت کنید.
- [ ] spike را kill کنید (`kill -9`): ببینید کانکشن‌های capture‌شده چه می‌شوند (انتظار: fail، نه direct). ثبت کنید.
- [ ] جلوگیری از loop: بدون استثنای هستهٔ v2rayN چه می‌شود؟ روش تشخیص خودکار پروسه‌ای که روی پورت upstream گوش می‌دهد و bypass کردن آن (uid یا cgroup) را امتحان کنید.

### 0.6 DNS (حداقلی، برای سنجش)
- [ ] redirect UDP/TCP 53 به یک resolver کوچک در spike که با DoH (مثلاً `https://1.1.1.1/dns-query` از طریق upstream) جواب می‌دهد؛ نگاشت IP→domain را لاگ کند.
- [ ] CONNECT به SOCKS5 با **domain** (از نگاشت) به جای IP.
- [ ] تأیید کنید هیچ بسته‌ای به پورت 53 از interface خارجی نرفته (`tcpdump -i <wan> port 53`).

## معیار خروج (Exit criteria) — همه با خروجی واقعی دستور
1. `curl` (capture‌شده) با IP پروکسی خارج می‌شود؛ برنامهٔ دیگر طبق rule مستقیم.
2. PID و exe برای ≥ 95٪ کانکشن‌های TCP تست درست تشخیص داده می‌شود.
3. upstream خاموش ⇒ صفر بستهٔ direct برای route proxy (tcpdump).
4. kill -9 روی spike ⇒ نشت direct ندارد.
5. DNS: صفر بستهٔ 53 روی interface خارجی؛ CONNECT با domain.
6. `panic-reset.sh` سیستم را کاملاً به حالت قبل برمی‌گرداند (`nft list ruleset` و `ip rule` قبل/بعد diff شود).

## خروجی این فاز
- کد در `spike/` (README کوتاه برای اجرا).
- بخش «Results / findings» در انتهای همین فایل: اعداد، مشکلات، تصمیم TPROXY vs redirect، رفتار Flatpak/Snap/Docker، محدودیت‌ها.
- به‌روزرسانی `docs/02-architecture.md` در صورت تغییر.
- گزارش به صاحب پروژه (فارسی) و پرسیدن اینکه فاز ۱ شروع شود.

## Results / findings

**تاریخ:** 2026-12-03 · **محیط:** آزمایشگاه rootless (`scripts/netns-lab.sh`، user+net namespace؛ هیچ تغییری روی host داده نشد، sudo استفاده نشد) · kernel 7.0.0-44 · build دیباگ.
اجرا: `scripts/netns-lab.sh spike/tests/0N-*.sh` (برای لاگ: `GZG_LOG_DIR=$TMPDIR/x`). تست‌ها `01`، `02`، `03` و `00-lab-smoke`.

### انجام شد و با خروجی واقعی ثابت شد
| مورد | نتیجه |
|---|---|
| 0.1 ابزار ایمنی | `scripts/panic-reset.sh` idempotent است؛ `nft list ruleset + ip rule + route table` قبل و بعد از reset **diff = IDENTICAL** |
| 0.1 آزمایشگاه | `netns-lab.sh`: namespace A (سیستم) و B («اینترنت» با SOCKS5 تستی که با exit IP `192.0.2.1` وصل می‌شود). direct → `src=10.0.0.1`، via SOCKS → `src=192.0.2.1` |
| 0.3 TPROXY (TCP) | **کار می‌کند** (nft `type route hook output` + mark، `ip rule fwmark` + `local default dev lo`، `tproxy` در prerouting، listener با `IP_TRANSPARENT`). مقصد اصلی همان `local_addr()` سوکت است (نیازی به `SO_ORIGINAL_DST` نیست) |
| 0.2/0.5 مسیردهی per-app | `curl`→proxy: `src=192.0.2.1`؛ کپی `othercurl`→direct: `src=10.0.0.1`؛ پایتون (default)→block: `Connection reset` |
| 0.4 تشخیص پروسه | pid/uid/exe در هر ۳ کانکشن درست (۳ از ۳). خواندن `/proc/net/tcp` + اسکن `/proc/*/fd` |
| 0.5 fail-closed | upstream خاموش ⇒ curl `exit=56` (reset)؛ spike با `kill -9` ⇒ curl `exit=28` (timeout). tcpdump با `-Z root`: **۰ بسته به مقصد از curl** در حالت خرابی. هر دو حالت fail-closed |
| حلقه | بدون mark بای‌پس، سوکت خود relay هم capture و بلاک می‌شود (`gzg-spike → 10.0.0.2:10808 => BLOCK`) ⇒ **mark بای‌پس (`SO_MARK`) الزامی است** و کار می‌کند |

### نتایج عددی (با احتیاط بخوانید)
- Throughput یک فایل ۲۰۰MB روی veth داخل یک ماشین: بدون capture حدود ۳٫۲ GB/s، از طریق relay (SOCKS) حدود ۱٫۱ GB/s. عددها فقط **نسبی** هستند (لوپ‌بک‌مانند، build دیباگ، CPU مشترک با سرور تست) و نشان‌دهندهٔ سرعت واقعی اینترنت نیستند.
- زمان lookup پروسه با ~۶۰۰ پروسهٔ اضافه: **۱۶ تا ۳۳ میلی‌ثانیه** برای هر کانکشن (اسکن کامل `/proc/*/fd` در build دیباگ). **برای محیط واقعی بالاست**؛ فاز ۱ باید با netlink `sock_diag` و cache (inode→pid) و اندازه‌گیری در release جایگزین شود.

### دور دوم (2026-12-03): UDP، DNS، IPv6، race — همه در lab، با خروجی واقعی
تست‌ها: `04-udp.sh` (دو بار: upstream با UDP و با `GZG_SOCKS_OPTS=noudp`)، `05-dns.sh`، `06-ipv6.sh`، `07-race-and-core-bypass.sh`.

| مورد | نتیجه |
|---|---|
| **UDP از پراکسی** | TPROXY UDP + `IP_RECVORIGDSTADDR` + SOCKS5 UDP ASSOCIATE کار می‌کند. `socat-proxy` پاسخ را با `src=192.0.2.1` گرفت؛ پاسخ با آدرس مقصد اصلی جعل می‌شود (`IP_TRANSPARENT`) پس برنامه چیزی نمی‌فهمد. بستهٔ مستقیم به مقصد: **۰** |
| **UDP بدون پشتیبانی upstream** | `UDP ASSOCIATE refused (reply 7)` ⇒ **drop**؛ باز هم ۰ بستهٔ مستقیم (سیاست D6 اثبات شد). direct و block برای UDP هم درست کار کردند |
| **DNS** | با `resolv.conf` عمداً خراب (192.168.99.99) و dig به 9.9.9.9 روی **UDP و TCP**، جواب از resolver داخلی آمد. بستهٔ `:53` روی veth0 در مراحل ۱ تا ۵: **۰** (تست شمارنده قبلش ۲ بسته دید، پس sniffer کار می‌کند) |
| **DoH + fail-closed** | وقتی DoH خاموش شد جواب `SERVFAIL` بود، بدون fallback به DNS ساده. سرور DNS ساده در فاز capture هیچ پرس‌وجویی ندید. **توجه:** DoH در lab روی HTTP ساده (بدون TLS) است؛ TLS و پروتکل واقعی در فاز ۲ تست می‌شود |
| **قانون دامنه‌ای** | `domain=app.test proxy` و `domain=blocked.test block` از روی نگاشت IP→domain درست match شدند |
| **بدون DNS leak در پراکسی** | upstream برای `app.test` دقیقاً `CONNECT app.test:80` (دامنه، نه IP) دید و خودش resolve کرد |
| **IPv6 Block** | همه چیز v6 بیرون `lo` drop شد: `curl -6` قبل از rule کار کرد (`src=fd00::1`) و بعد از آن timeout (exit=28)؛ شمارندهٔ nft ۷ بسته drop. `::1` سالم ماند |
| **TPROXY v6** | فقط **امکان‌سنجی**: قانون `tproxy ip6` و `ip -6 rule/route` را کرنل پذیرفت؛ relay v6 پیاده نشد |
| **نادیده‌گرفتن هستهٔ پراکسی** | با rule مبتنی بر exe (`direct`) کار کرد (در lab). کانکشن‌های خود relay با `SO_MARK` بای‌پس می‌شوند |
| **race (کانکشن‌های معمولی)** | ۳۰۰ کانکشن کوتاه با ۲۰ موازی: **۳۰۰ از ۳۰۰** درست شناسایی شد |
| **race (بستن فوری)** | ۲۰۰ اتصال که فوراً بعد از ارسال بسته می‌شوند: **۲۰۰ از ۲۰۰ «unknown»**، چون سوکت قبل از lookup از `/proc` رفته. نتیجه: block (چون default=block) |

### هنوز انجام نشده — این‌ها نیاز واقعی به host دارند
- [ ] **sing-box/v2rayN واقعی:** در lab فقط با rule مبتنی بر exe شبیه‌سازی شد. روی host باید تأیید شود که همان بای‌پس (`uid` یا `cgroup`، هستهٔ واقعی در `app-v2rayN@autostart.service` با uid 1000 اجرا می‌شود) حلقه نمی‌سازد و بقیهٔ برنامه‌های uid 1000 همچنان گرفته می‌شوند. **توجه:** بای‌پس با uid برای هستهٔ v2rayN غلط است چون همهٔ برنامه‌های کاربر uid یکسان دارند؛ باید cgroup یا مسیر exe باشد.
- [ ] **اینترنت واقعی**، Docker/NAT/conntrack روی host، Flatpak/Snap/AppImage و `systemd-resolved` (خارج از lab ممکن نیست).
- [ ] relay واقعی IPv6 (فقط امکان‌سنجی شد)، DoH با TLS واقعی.

### نکات یافته‌شده برای معماری
1. **تشخیص پروسه ارزان نیست** (بالا). تصمیم کش per-(exe,dst) و sock_diag در فاز ۱.
2. `tcpdump` داخل user-namespace باید با `-Z root` اجرا شود، وگرنه بی‌صدا هیچ چیز ثبت نمی‌کند و «۰ بسته» **بی‌معنی** می‌شود (در اولین اجرا همین اتفاق افتاد). هر تست «۰ بسته» باید قبلش یک شمارندهٔ مثبت (sanity) داشته باشد.
3. TPROXY به‌همراه `type route hook output` زیر user namespace کار می‌کند، یعنی تست‌های بعدی هم بدون sudo ممکن‌اند.
4. در فاز ۱ بدون conntrack bypass برای ترافیک پاسخ، رفتار با NAT/Docker روی host بررسی شود (در lab فقط یک مسیر ساده بود).

5. **UDP:** پاسخ‌ها باید با `IP_TRANSPARENT` و آدرس مقصد اصلی جعل شوند وگرنه برنامه (مثل socat/QUIC) پاسخ را از مبدأ ناشناس می‌بیند و رد می‌کند.
6. **race:** اتصال‌هایی که قبل از lookup بسته می‌شوند قابل شناسایی نیستند (در تست: ۱۰۰٪ برای بستن فوری). فاز ۱ باید «unknown process» را به‌عنوان matcher رسمی داشته باشد؛ eBPF (فاز ۷) یا گرفتن PID در لحظهٔ connect این را حل می‌کند. فعلاً سیاست امن: همان default action.
7. **حل DNS و capture با هم:** قانون `nat output redirect` برای 53 باید جدا از جدول mangle باشد و mark بای‌پس را بشناسد؛ در غیر این صورت DoH خود relay هم redirect می‌شود.
8. در lab، `resolv.conf` را باید با bind-mount عمداً به یک آدرس غیرقابل‌دسترس اشاره داد؛ وگرنه نمی‌شود فهمید جواب DNS از redirect آمده یا از مسیر مستقیم.
