# نصب و راه‌اندازی · Windows x64
<div dir="rtl">

### ۱. دریافت و بررسی

ویندوز ۱۰ یا ۱۱ نسخهٔ ۶۴ بیتی، مرورگر و دسترسی مدیر برای نصب سرویس لازم است. [Setup.exe](https://github.com/mahdinosrati/NetManager-Pro/releases/latest/download/Setup.exe) و [Setup.sha256](https://github.com/mahdinosrati/NetManager-Pro/releases/latest/download/Setup.sha256) را در یک پوشه ذخیره کنید. نسخهٔ ۲٫۱٫۰ امضای دیجیتال ندارد. در همان پوشه PowerShell را باز کنید.

</div>

```powershell
(Get-FileHash .\Setup.exe -Algorithm SHA256).Hash
Get-Content .\Setup.sha256
```

<div dir="rtl">

اگر دو هش متفاوت‌اند، فایل را اجرا نکنید. تطابق هش به‌تنهایی هویت ناشر را تأیید نمی‌کند.

### ۲. نصب یا به‌روزرسانی

برای ارتقا از ۲.۰، رابط و آیکون سینی ویندوز را ببندید و فایل را دستی اجرا کنید. از نسخهٔ ۲.۱ برای دریافت نسخه‌های بعد روی آیکون سینی راست‌کلیک کنید، «به‌روزرسانی از GitHub» را بزنید و پوشه‌ای بدون Setup.exe انتخاب کنید. پس از تأیید هش، برنامه را ببندید و فایل را اجرا کنید. پس از تأیید فایل طبق رویهٔ سازمان، نصب‌کننده را اجرا و «نصب یا به‌روزرسانی» را انتخاب کنید.

![فرم نصب](docs/screenshots/install.png)

### ۳. ورود اولیه

با دکمهٔ «کپی کد راه‌اندازی» کد مخفی ۲۴ نویسه‌ای را پیش از بستن پنجرهٔ نصب اولیه کپی کنید. از Start برنامه را باز کنید و با این کد و گذرواژه‌ای حداقل ۱۲ نویسه‌ای مدیر بسازید. ورود دومرحله‌ای را در حساب و امنیت فعال کنید و کلید بازیابی را خصوصی نگه دارید.

### ۴. تمرین بدون تجهیز

آزمایشگاه آفلاین را باز کنید. روی پورت ۵ راست‌کلیک کنید، VLAN را انتخاب کنید و دستورها را در پیش‌نمایش بخوانید.

![تنظیم آزمایشی پورت](docs/screenshots/vlan.png)

[راهنمای کامل](work/v2/Guide.txt) · [رفع اشکال](FAQ.md)

</div>

**English** · Download both files above. Run the PowerShell commands in their folder. Stop if the hashes differ. The installer is unsigned. After approval, install as administrator, copy the one-time code before closing Setup, then launch from Start and create the first admin with a password of at least 12 characters. Start with the offline lab.
