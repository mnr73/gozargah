# فاز ۵ — Firewall policies، Interactive mode، Learning mode (بعد از MVP)

**هدف:** قابلیت‌های شبه‌Portmaster/Windows Firewall Control که در MVP عقب افتادند.

## کارها
- [ ] حالت‌های پروفایل: **Allow All** (هر چیز بدون rule → default action)، **Default Deny** (بدون rule → block)، **Proxy Only** (بدون rule → proxy پیش‌فرض، هرگز direct)، **Interactive** (بدون rule → hold و پرسش).
- [ ] **Hold**: relay کانکشن unmatched را با timeout نگه دارد (TCP: accept و منتظر بماند؛ UDP: بافر محدود)، رویداد `DecisionRequired`. timeout ⇒ action قابل تنظیم (پیش‌فرض block).
- [ ] UI: کارت «Needs your decision» در داشبورد، اعلان native با دکمه (دسکتاپ)، banner درون صفحه (وب). گزینه‌ها: Via <proxy> / Direct / Block × Once / Until restart / 1h / Forever، با scope (این مقصد / این دامنه / کل برنامه).
- [ ] **مجوز موقت/دائم**: rule با `expires_at` یا scope «until app exits».
- [ ] **Learning mode**: برای مدت مشخص، همه چیز طبق default می‌رود ولی پیشنهاد rule ساخته می‌شود (گروه‌بندی بر اساس برنامه/دامنه)؛ کاربر در پایان دسته‌ای تأیید می‌کند.
- [ ] کنترل ورودی (inbound) اختیاری — بررسی شود لازم است یا نه (از صاحب پروژه بپرسید).
