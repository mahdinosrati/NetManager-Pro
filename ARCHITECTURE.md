# NetManager Pro 2.0

```mermaid
flowchart TD
  Setup --> Service[Windows service]
  Launcher --> UI[Local browser UI]
  UI --> Service
  Service --> Data[(Local data and backups)]
  Service --> SSH[SSH sessions]
  Service --> Serial[Serial console]
  Service --> Lab[Offline fixtures]
```

<div dir="rtl">

[نصب‌کننده](work/v2/Setup.cs) سرویس را ثبت می‌کند. [راه‌انداز](work/v2/Launcher.cs) رابط را باز می‌کند. [رابط فارسی](work/v2/Assistant.html) فرم‌ها و پیش‌نمایش دستور را نشان می‌دهد. [سرویس](work/v2/agent.py) مجوز کاربر را بررسی و اتصال و زمان‌بندی را مدیریت می‌کند. با بستن پنجره، سرویس فعال می‌ماند.

[آزمون‌ها](work/v2/test.py) از دادهٔ محلی استفاده می‌کنند. [گردش‌کار ویندوز](.github/workflows/windows.yml) با هر ارسال، از جمله برچسب نسخه، بسته را می‌سازد و بررسی می‌کند. فایل نصب و هش آن در بخش Artifacts ذخیره می‌شوند. انتشار عمومی نسخه مرحله‌ای جداگانه است.

</div>
