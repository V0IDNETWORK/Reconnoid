# ReconToolkit

ابزار جمع‌آوری اطلاعات (Recon / OSINT) برای تست‌نفوذ قانونی و باگ‌بانتی — ریکان، ساب‌دامین فایندر، IP و DNS، WHOIS، تشخیص تکنولوژی، بررسی هدرهای امنیتی، اسکن پورت و تشخیص Subdomain Takeover، همه در یک ابزار.

[![Website](https://img.shields.io/badge/Website-voidnetwork.ir-1a73e8?style=flat-square)](https://voidnetwork.ir)
[![GitHub](https://img.shields.io/badge/GitHub-V0IDNETWORK-181717?style=flat-square&logo=github)](https://github.com/V0IDNETWORK)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-ilianothing-0A66C2?style=flat-square&logo=linkedin)](https://linkedin.com/in/ilianothing)
[![PyPI](https://img.shields.io/badge/PyPI-ilianothing-3775A9?style=flat-square&logo=pypi)](https://pypi.org/user/ilianothing/)
[![TryHackMe](https://img.shields.io/badge/TryHackMe-ilianothingg-212C42?style=flat-square)](https://tryhackme.com/p/ilianothingg)
[![Medium](https://img.shields.io/badge/Medium-%40ilianothingg-000000?style=flat-square&logo=medium)](https://medium.com/@ilianothingg)
[![YouTube](https://img.shields.io/badge/YouTube-locailife-FF0000?style=flat-square&logo=youtube)](https://youtube.com/@locailife)
[![Instagram](https://img.shields.io/badge/Instagram-ilianothing-E4405F?style=flat-square&logo=instagram)](https://instagram.com/ilianothing)
[![Telegram](https://img.shields.io/badge/Telegram-voidxMaster-26A5E4?style=flat-square&logo=telegram)](https://t.me/voidxMaster)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)

## ⚠️ ملاحظات قانونی و اخلاقی — حتماً بخوانید

- این ابزار را **فقط** روی دامنه/سیستم‌هایی اجرا کنید که مجوز رسمی و مکتوب برای
  تست دارید — مثلاً یک هدف داخل Scope یک برنامه‌ی Bug Bounty، یا زیرساخت
  خودتان.
- اسکن پورت، brute-force ساب‌دامین، و بررسی takeover حتی وقتی "بی‌خطر" به نظر
  می‌رسند، ممکن است بر اساس قوانین محلی یا policy میزبان (مثلاً AWS، Cloudflare)
  خلاف مقررات محسوب شوند. قبل از اجرا، Scope و Rules of Engagement برنامه‌ی
  بانتی را با دقت بخوانید.
- این ابزار **هیچ ماژول اکسپلویت، بروت‌فورس رمز عبور، یا حمله‌ی فعال ندارد** و
  صرفاً اطلاعات عمومیِ در دسترس را جمع‌آوری می‌کند (مشابه Sublist3r، theHarvester،
  Amass، Nmap در حالت پایه).
- در حالت پیش‌فرض، ابزار قبل از اجرا از شما تاییدیه‌ی مجوز قانونی می‌گیرد
  (می‌توانید با `-y` این پرسش را در اسکریپت‌های خودکار رد کنید — اما مسئولیت
  با شماست).

## قابلیت‌ها

| ماژول | توضیح |
|---|---|
| `--ip` | Resolve آدرس IP + Reverse DNS |
| `--dns` | رکوردهای A, AAAA, MX, NS, TXT, CNAME, SOA |
| `--whois` | اطلاعات WHOIS (Registrar، تاریخ ثبت/انقضا، Name Servers) |
| `--subdomains` | Certificate Transparency (crt.sh) + DNS Brute-force موازی |
| `--tech` | تشخیص Server، فریم‌ورک، CMS (وردپرس، جوملا، دروپال، ...) |
| `--headers` | بررسی هدرهای امنیتی گمشده (HSTS، CSP، X-Frame-Options، ...) |
| `--ports` | اسکن TCP Connect روی ~۳۰ پورت رایج |
| `--takeover` | تشخیص امضای سرویس‌های مستعد Subdomain Takeover |

## نصب

```bash
git clone https://github.com/V0IDNETWORK/recon-toolkit.git
cd recon-toolkit
pip install -r requirements.txt
```

## استفاده

اجرای کامل (همه ماژول‌ها):
```bash
python3 recon_toolkit.py -d example.com --all
```

فقط پیدا کردن ساب‌دامین‌ها (crt.sh + brute-force):
```bash
python3 recon_toolkit.py -d example.com --subdomains
```

فقط از crt.sh (بدون brute-force، سریع‌تر و passive):
```bash
python3 recon_toolkit.py -d example.com --subdomains --no-bruteforce
```

استفاده از wordlist سفارشی (مثلاً لیست‌های SecLists):
```bash
python3 recon_toolkit.py -d example.com --subdomains --wordlist my_wordlist.txt
```

فقط WHOIS و رکوردهای DNS:
```bash
python3 recon_toolkit.py -d example.com --whois --dns
```

فقط اسکن پورت:
```bash
python3 recon_toolkit.py -d example.com --ports
```

فقط تشخیص تکنولوژی و هدرهای امنیتی:
```bash
python3 recon_toolkit.py -d example.com --tech --headers
```

بررسی احتمال Subdomain Takeover:
```bash
python3 recon_toolkit.py -d example.com --takeover
```

ذخیره در دیتابیس SQLite (علاوه بر JSON) برای تاریخچه‌ی اسکن‌ها:
```bash
python3 recon_toolkit.py -d example.com --all --db
```

## پارامترهای کامل

```
-d, --domain          دامنه هدف، مثلا example.com  (الزامی)
-o, --output          پوشه خروجی (پیش‌فرض: output)
--all                 اجرای همه ماژول‌ها
--ip                  فقط resolve IP و reverse DNS
--dns                 فقط رکوردهای DNS
--whois               فقط WHOIS
--subdomains          فقط پیدا کردن ساب‌دامین‌ها
--no-bruteforce       غیرفعال کردن brute-force ساب‌دامین (فقط crt.sh)
--wordlist            مسیر فایل wordlist سفارشی برای brute-force
--tech                فقط تشخیص تکنولوژی
--headers             فقط بررسی هدرهای امنیتی
--ports               فقط اسکن پورت
--takeover            فقط بررسی Subdomain Takeover
--threads             تعداد thread (پیش‌فرض: 40)
--timeout             timeout به ثانیه (پیش‌فرض: 5)
--db                  ذخیره در دیتابیس SQLite علاوه بر JSON
-y, --yes             تایید خودکار مجوز قانونی (بدون پرسش تعاملی)
```

## خروجی

- **JSON**: در پوشه‌ی `output/` با نام `{domain}_{timestamp}.json` ذخیره می‌شود
  و شامل تمام اطلاعات جمع‌آوری‌شده است.
- **SQLite** (اختیاری با `--db`): در `output/recon_history.db`، برای نگه‌داشتن
  تاریخچه‌ی همه‌ی اسکن‌های قبلی روی همه‌ی دامنه‌ها.

## گسترش با Wordlist بزرگ‌تر

برای نتایج بهتر می‌توانید wordlist بزرگ‌تری مثل [SecLists](https://github.com/danielmiessler/SecLists)
(`Discovery/DNS/subdomains-top1million-5000.txt`) دانلود کرده و با `--wordlist`
به ابزار بدهید.

## مشارکت

Pull Request ها و Issue های شما خوش‌آمد است. لطفاً قبل از ارسال PR بزرگ، ابتدا
یک Issue برای بحث درباره‌ی تغییر باز کنید.

## لایسنس

این پروژه تحت لایسنس [MIT](LICENSE) منتشر شده است.

---

## 🔗 راه‌های ارتباطی

| | |
|---|---|
| 🌐 Website | [voidnetwork.ir](https://voidnetwork.ir) |
| 💻 GitHub | [github.com/V0IDNETWORK](https://github.com/V0IDNETWORK) |
| 💼 LinkedIn | [linkedin.com/in/ilianothing](https://linkedin.com/in/ilianothing) |
| 📦 PyPI | [pypi.org/user/ilianothing](https://pypi.org/user/ilianothing/) |
| 🔐 TryHackMe | [tryhackme.com/p/ilianothingg](https://tryhackme.com/p/ilianothingg) |
| ✍️ Medium | [medium.com/@ilianothingg](https://medium.com/@ilianothingg) |
| ▶️ YouTube | [youtube.com/@locailife](https://youtube.com/@locailife) |
| 📸 Instagram | [instagram.com/ilianothing](https://instagram.com/ilianothing) |
| 💬 Telegram | [t.me/voidxMaster](https://t.me/voidxMaster) |
| 🖼 Gravatar | [gravatar.com/profound851a01b866](https://gravatar.com/profound851a01b866) |
| 💼 Myket | [myket.ir/developer/dev-97436](https://myket.ir/developer/dev-97436) |
| 📧 Email | [ilianothingg@gmail.com](mailto:ilianothingg@gmail.com) |
