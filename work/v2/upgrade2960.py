"""Conservative, standalone Catalyst 2960 BIN upgrade adapter."""
import hashlib,re,time
from scp import SCPClient

class Refused(Exception):pass

def need(ok,message):
    if not ok:raise Refused(message)

def capture(pattern,text):
    match=re.search(pattern,text,re.M|re.I)
    need(match,'خروجی سوئیچ برای تأیید مدل، فلش یا بوت کافی نیست.')
    return match[1].strip()

def version(v):
    v=v.strip().upper()
    m=re.fullmatch(r'(\d{2})\.(\d)\((\d+)\)([A-Z]+)(\d*)([A-Z]?)',v) or re.fullmatch(r'(\d{2})(\d)-(\d+)\.([A-Z]+)(\d*)([A-Z]?)',v)
    need(m,'نسخه باید دقیقاً مانند 15.2(7)E10 یا 152-7.E10 باشد.')
    return int(m[1]),int(m[2]),int(m[3]),m[4],int(m[5] or 0),m[6]

def identity(run):
    text=run('show version')
    model=capture(r'^ *Model number *: *(WS-C(?:2960|3560|3750)[A-Z0-9-]+)\s*$',text).upper()
    need(re.fullmatch(r'WS-C(?:2960(?:X|S)?|3560G?|3750G?)-[A-Z0-9-]+',model),'فقط مدل‌های تکی 2960، 3560 و 3750 کلاسیک پشتیبانی می‌شوند.')
    need(len(re.findall(r'(?im)^ *Model number *:',text))==1 and len(re.findall(r'(?im)^ *\*? *\d+ +\d+ +WS-C',text))<=1,'استک مجاز نیست.')
    if model.startswith(('WS-C2960S-','WS-C2960X-','WS-C3750')):
        rows=re.findall(r'(?im)^ *\*? *\d+ +(.+)$',run('show switch'))
        need(len(rows)==1 and re.search(r'\b(?:Master|Active)\b.*\bReady\b',rows[0],re.I),'وضعیت تکی و آمادهٔ سوئیچ تأیید نشد.')
    active=capture(r'System image file is "flash:/?([a-zA-Z0-9._/-]+\.bin)"',text)
    need(all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*',v) for v in active.split('/')),'مسیر فایل فعال نامعتبر است.')
    current=capture(r'Cisco IOS Software[^\n]*?Version +([^,\s]+)',text)
    return model,current,active

def bootpaths(run):
    text=run('show boot')
    need(re.search(r'(?im)^ *Manual Boot *: *no\s*$',text),'بوت خودکار تأیید نشد.')
    paths=capture(r'^ *BOOT path-list *:[ \t]*([^\r\n]*)',text)
    return [p.strip().replace('flash:/','flash:') for p in paths.split(';') if p.strip()]

def normalized(cfg):
    lines=cfg.splitlines()
    start=next((i for i,l in enumerate(lines) if l.startswith('version ')),None)
    need(start is not None and cfg.rstrip().endswith('\nend') and re.search(r'(?m)^hostname\s+',cfg),'پیکربندی کامل نیست.')
    return [l.rstrip() for l in lines[start:] if l.strip() and not l.startswith('!')]

def pair(run):
    live=run('show running-config')
    saved=run('show startup-config')
    need(normalized(live)==normalized(saved),'تنظیمات فعال و ذخیره‌شده فرق دارند. ابتدا اختلاف را دستی بررسی کن.')
    return live,saved

def preflight(run,b,installed=False):
    model,current,active=identity(run)
    need(model in [m.strip().upper() for m in re.split('[,،]',b['models'])],'مدل دقیق خوانده‌شده '+model+' در فهرست مجاز فایل نیست.')
    name=b['name']
    pattern=r'((?:c2960(?:x|s)?-(?:lanbase|lanlite|universal)|c(?:3560|3750)-(?:ipbase|ipservices|advipservices))k9-mz)\.(\d{3}-\d+\.[A-Za-z]+\d*[a-z]?)\.bin'
    old=re.fullmatch(pattern,active.split('/')[-1])
    new=re.fullmatch(pattern,name)
    need(old and new and old[1]==new[1] and new[1].split('-')[0]==model.split('-')[1].lower().removesuffix('g'),'نام اصلی BIN و خانوادهٔ نرم‌افزاری آن باید با IOS فعال و مدل یکسان باشد.')
    target=version(b['version'])
    source=version(current)
    need(target==version(new[2]) and source==version(old[2]),'نسخه با نام فایل یا خروجی دستگاه تطبیق ندارد.')
    need(target[:4]==source[:4] and target[4:]>source[4:],'نسخهٔ آزمایشی فقط ارتقای اصلاحیه در همان شاخه را می‌پذیرد.')
    boot=bootpaths(run)
    want=['flash:'+name,'flash:'+active]
    need(boot==want if installed else boot in ([],['flash:'+active]),'مسیر بوت با وضعیت مورد انتظار تطبیق ندارد. show boot را بررسی کن.')
    listing=run('dir flash:')
    free=int(capture(r'(\d+) bytes free',listing))
    exists=any(line.split()[-1].lower()==name.lower() for line in listing.splitlines() if line.strip())
    need(exists or (not installed and free>=b['size']+1048576),'فایل موجود نیست یا فلش فضای آزاد کافی ندارد. فایل قبلی حذف نمی‌شود.')
    need(active.split('/')[-1] in run('dir flash:/'+active),'فایل قبلی در فلش پیدا نشد.')
    return dict(model=model,current=current,active=active,name=name,version=b['version'],sha=b['sha'],free=free,exists=exists,boot=boot)

def transfer(s,path,name,size):
    with path.open('rb') as f,SCPClient(s['tr'],socket_timeout=60,progress=s.get('progress')) as scp:
        scp.putfo(f,'flash:/'+name,size=size)

def verify(run,path,b):
    # IOS legacy transport checksum only. Trust is checked separately with SHA256.
    with path.open('rb') as f:local=hashlib.file_digest(f,'md5').hexdigest()
    result=run('verify /md5 flash:/'+b['name'])
    got=capture(r'=\s*([a-f0-9]{32})\s*$',result)
    need(got.lower()==local,'محتوای فلش با فایل محلی تفاوت دارد. بوت تغییر نمی‌کند.')

def stage(run,s,path,b,plan,save,upload=transfer):
    need(preflight(run,b)==plan,'وضعیت دستگاه تغییر کرده است. بررسی را تکرار کن.')
    live,saved=pair(run)
    save(live,saved)
    if not plan['exists']:upload(s,path,b['name'],b['size'])
    verify(run,path,b)
    need(identity(run)==(plan['model'],plan['current'],plan['active']) and bootpaths(run)==plan['boot'],'هویت یا بوت تغییر کرده است.')
    need(normalized(pair(run)[0])==normalized(live),'تنظیمات هنگام انتقال تغییر کرده‌اند.')
    paths=['flash:'+b['name'],'flash:'+plan['active']]
    run('configure terminal')
    try:run('boot system '+';'.join(paths))
    finally:run('end')
    need(bootpaths(run)==paths,'مسیرهای بوت تأیید نشدند. ری‌استارت نکن و show boot را بررسی کن.')
    need('[OK]' in run('write memory'),'ذخیرهٔ تنظیمات تأیید نشد. ری‌استارت نکن.')
    need(bootpaths(run)==paths,'بوت ذخیره‌شده تأیید نشد.')
    return paths

def reboot(channel):
    channel.sendall(b'reload\n')
    until=time.monotonic()+15
    output=b''
    while time.monotonic()<until and not channel.closed:
        if channel.recv_ready():
            data=channel.recv(4096)
            if not data or len(output)>16384:break
            output+=data
            if re.search(rb'Proceed with reload\?\s*\[confirm\]\s*$',output,re.I):
                channel.sendall(b'\n')
                return
            if b'[yes/no]' in output or b'[y/n]' in output:break
        else:time.sleep(.05)
    raise Refused('اعلان استاندارد reload دریافت نشد. تأیید خودکار ارسال نشد. وضعیت دستگاه را بررسی کن.')
