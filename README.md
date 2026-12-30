<p align="center"><a href="https://mahdinosrati.github.io/NetManager-Pro/"><img width="720" src="docs/assets/social.png" alt="NetManager Pro 4.0 Enterprise"></a></p>

<p align="center"><a href="README.md">فارسی</a> · <a href="README.en.md">English</a> · <a href="https://mahdinosrati.github.io/NetManager-Pro/">Website</a> · <a href="https://github.com/mahdinosrati/NetManager-Pro/discussions">Discussions</a></p>

<p align="center"><img src="https://img.shields.io/github/v/release/mahdinosrati/NetManager-Pro" alt="Release"> <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-blue" alt="Windows x64"> <img src="https://img.shields.io/badge/UI-Persian-teal" alt="Persian"> <img src="https://img.shields.io/badge/Python-3.13-blue" alt="Python"> <img src="https://img.shields.io/github/downloads/mahdinosrati/NetManager-Pro/total?label=asset%20downloads" alt="Asset downloads"> <img src="https://img.shields.io/github/stars/mahdinosrati/NetManager-Pro" alt="Stars"> <img src="https://img.shields.io/github/forks/mahdinosrati/NetManager-Pro" alt="Forks"> <img src="https://img.shields.io/github/last-commit/mahdinosrati/NetManager-Pro" alt="Last commit"> <img src="https://img.shields.io/badge/Setup%204.0.0-30%20MiB-00766e" alt="Installer size"> <a href="https://github.com/mahdinosrati/NetManager-Pro/actions/workflows/windows.yml"><img src="https://github.com/mahdinosrati/NetManager-Pro/actions/workflows/windows.yml/badge.svg" alt="Windows CI"></a></p>

<p align="center"><a href="https://github.com/mahdinosrati/NetManager-Pro/releases/latest/download/Setup.exe"><img src="docs/assets/download.svg" width="300" alt="Download Setup.exe"></a><br><a href="https://github.com/mahdinosrati/NetManager-Pro/releases/latest/download/Setup.sha256">SHA256</a> · <a href="https://github.com/mahdinosrati/NetManager-Pro/releases/latest">Release notes</a></p>

<div dir="rtl">

# مدیریت و پایش شبکه با رابط فارسی

[دانلود مستقیم Setup.exe](https://github.com/mahdinosrati/NetManager-Pro/releases/latest/download/Setup.exe) · [امکانات](#features) · [گالری](#gallery) · [نصب](#install) · [سازگاری](#compatibility) · [مستندات](#docs)

**نسخهٔ ۴٫۰٫۰ امضای دیجیتال ندارد.** پیش از نصب [راهنمای تصویری و بررسی هش](INSTALLATION.md) را بخوانید.

از نمای پورت‌ها تا پیش‌نمایش دستور و پایش ترافیک در آزمایشگاه آفلاین

![نمای متحرک چهار بخش با داده‌های نمونه](docs/assets/demo.gif)

<a id="features"></a>

## امکانات برنامه

## NetManager Pro 4.0 Enterprise

- داشبورد NOC، تاریخچهٔ پورت‌ها، درخواست تغییر، برچسب QR و چرخهٔ دارایی
- پنل موبایل فقط‌خواندنی با HTTPS و گواهی دوطرفه، آرشیو خودکار پیکربندی روی NAS و SFTP و ثبت نمونه‌های سلامت در PostgreSQL
- دریافت شواهد از SSH برای بررسی توسط کاربر و ارسال اختیاری به Ollama
- شبیه‌سازی حذف چند دستگاه و بررسی مسیر جایگزین بر پایهٔ گراف همسایگی
- پنل‌های شماتیک تازه و خواندن داده‌های بیشتر از MikroTik، Aruba CX و HP Comware با قالب‌های پشتیبانی‌شده
- مسیر آزمایشگاهی C9300 در حالت INSTALL برای اصلاحیهٔ همان شاخه روی دستگاه تکی یا Stack هم‌مدل، با فایل از پیش موجود روی هر عضو، بازبینی هش، دو بکاپ و مجوز محلی یک‌بارمصرف. نصب و ریست خودکار پس از تأیید انجام می‌شود و تأیید نتیجه با مدیر است.

[راهنمای فارسی اتصال‌ها و محدودیت‌ها](https://github.com/mahdinosrati/NetManager-Pro/blob/v4.0.0/ENTERPRISE4.md)

نصب‌کننده امضای دیجیتال ندارد و از مسیر مشترک نسخه‌های قبلی استفاده می‌کند. پیش از نصب بکاپ بگیرید و برنامه را از سینی ویندوز ببندید. آزمون‌ها نرم‌افزاری و محلی بوده‌اند. ارتقا روی سوئیچ واقعی، سرویس‌های بیرونی و محیط عملیاتی تأیید نشده‌اند. ابتدا در محیط مجزا بررسی کنید.

- جست‌وجوی نام، IP و MAC با اطلاعات پورت، رک و پچ‌پنل. برای تطبیق کابل، نام تجهیز و پورت را مانند SW1 Gi1/0/1 ثبت کنید.
- پنل شماتیک سوئیچ و مسیر پیشنهادی روی نقشه بر اساس همسایگی، با خروجی SVG و چاپ PDF. مسیر واقعی ترافیک ممکن است متفاوت باشد.
- گزارش‌های ۱، ۷ و ۳۰ روزه، قطعی، ده پورت پرترافیک و نرخ ترافیک رابط انتخابی WAN به تفکیک شعبه.
- دستیار فارسی اختیاری با سرویس Ollama روی همین رایانه و مدل محلی نصب‌شده. پاسخ‌ها را پیش از اجرا بررسی کنید و اطلاعات محرمانه وارد نکنید.
- اتصال حساب برنامه به حساب ویندوز یا دامنه، تأیید دوم برای عملیات حساس و خروجی دستی رمزگذاری‌شده روی پوشهٔ اشتراکی NAS. رمز فایل را جدا نگه دارید.
- آماده‌سازی زمان‌بندی‌شدهٔ IOS با پشتیبان‌گیری برای مدل‌های تکی سازگار 2960/S/X، 3560/G و 3750/G کلاسیک. برنامه باید فعال باشد. راه‌اندازی مجدد جداگانه است. برای 3850 فقط بررسی و برنامه‌ریزی در نظر گرفته شده است.

نصب‌کننده امضای دیجیتال ندارد. پیش از نصب از داده‌ها نسخهٔ پشتیبان بگیرید و برنامه را از سینی ویندوز ببندید. آزمون‌ها نرم‌افزاری بوده‌اند. نصب در محیط عملیاتی، سوئیچ واقعی، دامنه، مدل واقعی و NAS آزمایش نشده‌اند. ابتدا روی محیط آزمایشی بررسی کنید.

[راهنمای ارتقای 2960](UPGRADE-2960.md)

- پزشک شبکه با تحلیل محلی لاگ و خروجی Ping، تغییر CRC، ناسازگاری Duplex، تداخل احتمالی IP، VLAN، STP و نشانه‌های حلقه
- داشبورد سلامت با نمای تمام‌صفحه، دسترس‌پذیری نمونه‌ای ۲۴ ساعته، دریافت گروهی وضعیت و بکاپ از نشست‌های باز و خواندن مشخصات SNMPv3
- شناسایی غیرفعال همسایه‌ها از CDP و LLDP، نمایش MAC و IP پورت و قرار دادن تجهیزات روی تصویر ساختمان
- بکاپ رمزگذاری‌شده پیش از تغییر از مسیر SSH برنامه، مقایسه با مرجع مدیر و بازگشت اختیاری در خطای صریح روی IOS سازگار
- تجمیع هشدارهای تکراری، ساعت سکوت، گزارش روزانه، اعلان مرورگر، تلگرام و ایمیل
- مخزن محلی IOS با مدل، نسخه، فیلتر، کنترل SHA256 و خروجی فایل. فایل سیستم‌عامل همراه برنامه نیست و روی سوئیچ نصب نمی‌شود.
- جست‌وجوی Ctrl+K و اجرای PuTTY و WinSCP از سینی ویندوز

برای دریافت از ۲.۱ گزینهٔ «به‌روزرسانی از GitHub» را انتخاب کنید. از ۲.۰ فایل را مستقیم دریافت کنید. پیش از نصب از سینی خارج شوید. بسته امضای دیجیتال ندارد. هش را بررسی کنید. آزمون‌های نرم‌افزاری با داده‌های نمونه انجام شده‌اند. بازگشت خودکار نیازمند اتصال فعال، فلش و پشتیبانی configure replace است. پیش از تغییر، دسترسی کنسول آماده باشد.

[راهنمای نسخه](https://github.com/mahdinosrati/NetManager-Pro/blob/v4.0.0/work/v2/Guide.txt)

| پزشک شبکه | به‌روزرسانی و مخزن IOS |
|---|---|
| ![پزشک شبکه](docs/screenshots/doctor.jpg) | ![نمونهٔ محلی](docs/screenshots/ios.jpg) |

### امکانات پایه


- در سینی ویندوز، «به‌روزرسانی از GitHub» آخرین نسخهٔ پایدار را بررسی می‌کند. بسته پس از تطبیق اندازه، هش GitHub و Setup.sha256 ذخیره می‌شود. نصب دستی است.
- کد راه‌اندازی ۲۴ نویسه‌ای فقط برای ساخت اولین مدیر است. دکمهٔ کپی در نصب‌کننده جای نمایش کد را گرفته است. ورود دومرحله‌ای تغییری نکرده است.
- دستیار آفلاین سیسکو ۳۲ نمونه دارد. «علت قطعی پورت ۷» را برای دریافت دستورهای بررسی لینک، VLAN و STP امتحان کنید.
- آیکون جدید در فایل‌های ویندوز، صفحهٔ ورود و سربرگ برنامه قرار دارد.

| بخش | کاربرد |
| --- | --- |
| **مدیریت پورت‌ها** | با راست‌کلیک روی پورت، شبکهٔ داده و صوت، سرعت، Duplex، توضیحات و برق PoE را تنظیم کنید. |
| **پایش شبکه** | مصرف پردازنده، حافظه و ترافیک رابط‌ها را در طول زمان ببینید. سرویس ویندوز پس از بستن پنجره هم پایش فعال و بکاپ‌های زمان‌بندی‌شده را ادامه می‌دهد. |
| **عیب‌یابی** | با IP یا MAC پورت دستگاه را در داده‌های ثبت‌شده پیدا کنید. نقشهٔ همسایگان از خروجی CDP و LLDP ساخته می‌شود. |
| **دستورها و اتصال** | در کتابخانهٔ فارسی CCNA جست‌وجو کنید، حالت اجرای هر خط را ببینید و از حداکثر هشت نشست SSH یا کنسول سریال استفاده کنید. |
| **پشتیبان‌گیری و تغییرات** | نسخه‌های تنظیمات را مقایسه کنید. روی تجهیزات سازگار سیسکو، پیش از تغییر نقطهٔ بازگشت بسازید. |
| **هشدارها و دسترسی** | پیام‌های Syslog را دریافت کنید، هشدار ایمیل یا تلگرام را به‌دلخواه فعال کنید و برای کاربران نقش و ورود دومرحله‌ای تعریف کنید. |
| **مستندسازی** | آدرس‌ها، دارایی‌ها، رک‌ها و مسیر کابل‌ها را ثبت کنید. گزارش Word و Excel بگیرید یا از پنجرهٔ چاپ، PDF ذخیره کنید. |

<a id="gallery"></a>

## گالری برنامه

[![داشبورد آزمایشگاه](docs/screenshots/dashboard.png)](docs/screenshots/dashboard.png)

برای دیدن جزئیات، روی هر تصویر کلیک کنید.

<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/screenshots/monitoring.png"><img src="docs/screenshots/monitoring.png" alt="نمودارهای پردازنده، حافظه و ترافیک ورودی و خروجی در حالت تاریک"></a>
      <br><strong>پایش زنده در حالت تاریک</strong>
    </td>
    <td width="50%" align="center">
      <a href="docs/screenshots/vlan.png"><img src="docs/screenshots/vlan.png" alt="تنظیم شبکهٔ مجازی پورت پنجم و بررسی وضعیت ترانک"></a>
      <br><strong>مدیریت پورت و VLAN</strong>
    </td>
  </tr>
</table>

### از انتخاب پورت تا ساخت دستور

در این نمونه، پورت اول به شبکهٔ ۱۰ اختصاص داده می‌شود. با انتخاب گزینهٔ «ساخت مسیر ورود از حالت مدیریتی»، برنامه دستورهای ورود به تنظیمات رابط و خروج از آن را هم به پیش‌نمایش اضافه می‌کند. پیش از اجرا، نام رابط و دستگاه مقصد را بررسی کنید.

[![نمونهٔ ساخت دستور عضویت در VLAN 10 با توضیح فارسی و حالت اجرای هر خط](docs/screenshots/commands.png)](docs/screenshots/commands.png)

<a id="install"></a>

## نصب و اولین ورود

۱. [نصب‌کنندهٔ ویندوز](https://github.com/mahdinosrati/NetManager-Pro/releases/download/v4.0.0/Setup.exe) و [فایل هش](https://github.com/mahdinosrati/NetManager-Pro/releases/download/v4.0.0/Setup.sha256) را در یک پوشه ذخیره کنید. نیازی به نصب جداگانهٔ Python یا فونت فارسی ندارید.

۲. فایل نصب **امضای دیجیتال ناشر ندارد**. برای بررسی سلامت دانلود، در همان پوشه PowerShell را باز کنید و دو مقدار زیر را مقایسه کنید. اگر متفاوت بودند، فایل را اجرا نکنید.

</div>

```powershell
(Get-FileHash .\Setup.exe -Algorithm SHA256).Hash
Get-Content .\Setup.sha256
```

<div dir="rtl">

۳. نصب را با دسترسی مدیر ویندوز انجام دهید. **پیش از بستن پنجرهٔ نصب، کد یک‌بارمصرف را کپی کنید.** برنامه را از منوی Start باز کنید و با آن کد، اولین حساب مدیر را بسازید.

۴. برای شروع بدون اتصال به تجهیزات، «آزمایشگاه آفلاین» را انتخاب کنید. روی پورت ۵ راست‌کلیک کنید، عضویت VLAN را تغییر دهید و پیش‌نمایش را ببینید. تغییرات پنل نمونه موقتی‌اند.

### مقایسهٔ نسخه‌ها

| قابلیت | نسخهٔ ۱ | نسخهٔ ۲ Enterprise |
|---|---|---|
| اتصال SSH | یک نشست | تا ۸ نشست |
| پشتیبان‌گیری زمان‌بندی‌شده | هنگام اجرای برنامه | سرویس ویندوز |
| مدیریت کاربران | بدون تفکیک نقش | مدیر، اپراتور و مشاهده‌گر |

<a id="compatibility"></a>

## سازگاری و محدودهٔ آزمون

| محیط | نوع بررسی | وضعیت |
|---|---|---|
| ویندوز x64 | ساخت و بررسی بسته | موفق در [GitHub Actions](https://github.com/mahdinosrati/NetManager-Pro/actions/workflows/windows.yml) |
| SSH و سریال | سرور آزمایشی و حلقهٔ محلی | آزمون نرم‌افزاری |
| Cisco IOS / XE | سوئیچ یا روتر فیزیکی | تأیید نشده |
| MikroTik، Aruba و HP | تجهیزات فیزیکی | تأیید نشده |

- **Cisco IOS و IOS XE** تمرکز اصلی برنامه‌اند. تنظیم گرافیکی پورت‌ها و بازگردانی مستقیم به پشتیبانی مدل و نسخهٔ سیستم‌عامل بستگی دارد.
- پشتیبانی از **MikroTik RouterOS، Aruba AOS-CX و HP Comware** اولیه است و اتصال SSH، قالب‌های وضعیت، خواندن برخی شاخص‌ها و دریافت پیکربندی را پوشش می‌دهد.
- دستیار فارسی و تحلیلگر تنظیمات با الگوهای محلی کار می‌کنند. پیش‌نمایش دستورها رفتار دقیق سخت‌افزار را شبیه‌سازی نمی‌کند.
- آزمون‌ها با سرور SSH آزمایشی، داده‌های نمونه و حلقهٔ نرم‌افزاری سریال انجام شده‌اند. نصب روی سیستم مقصد و عملکرد روی تجهیزات فیزیکی هنوز تأیید نشده‌اند.

برای راه‌اندازی واقعی، ابتدا [راهنمای اتصال، پشتیبان‌گیری و بازگردانی](work/v2/Guide.txt) را بخوانید و روی یک دستگاه آزمایشگاهی شروع کنید.

<a id="docs"></a>

## مستندات و مشارکت

[راهنمای تصویری](INSTALLATION.md) · [پرسش‌ها](FAQ.md) · [تغییرات](CHANGELOG.md) · [نقشهٔ راه](ROADMAP.md) · [معماری](ARCHITECTURE.md) · [امنیت](SECURITY.md) · [مشارکت](CONTRIBUTING.md) · [حقوق اثر](LICENSE)

[ساخت از سورس](BUILD.txt) · [سرویس ویندوز](work/v2/agent.py) · [رابط فارسی](work/v2/Assistant.html) · [آزمون محلی](work/v2/test.py) · [نصب‌کننده](work/v2/Setup.cs)

در [گزارش خطا](https://github.com/mahdinosrati/NetManager-Pro/issues)، نسخهٔ ویندوز، مدل دستگاه و مراحل بازتولید مشکل را بنویسید. پیش از ارسال تصویر یا خروجی، رمزها، توکن‌ها و اطلاعات داخلی شبکه را حذف کنید.

رابط فارسی از فونت [دستخط](https://github.com/dastyar-io/dastkhat-font) استفاده می‌کند. [مجوز فونت SIL OFL](work/v2/OFL.txt)

</div>
