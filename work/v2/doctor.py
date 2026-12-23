"""Local diagnostics. Findings are evidence, never automatic repair commands."""
import re,datetime,asyncio
from collections import defaultdict

def inspect(s,logs=''):
    issues=[]
    def add(level,reason,step,cmd,fix=''):
        entry=[level,reason,step,cmd,fix]
        if entry not in issues:issues.append(entry)
    text='\n'.join(s.get('notes',[]))+'\n'+logs
    rules=[
      ('DUPLEX_MISMATCH|نیمه','ناسازگاری احتمالی Duplex','تنظیم سرعت و مذاکره را در دو سمت تطبیق بده.','show interfaces status','متوسط · duplex auto فقط روی دو سمت سازگار'),
      ('NATIVE_VLAN_MISMATCH|فعال نیست|not-trunking','ناهماهنگی VLAN یا ترانک','شناسهٔ شبکه و Native VLAN دو سر را بررسی کن.','show interfaces trunk','زیاد · switchport trunk native vlan <ID> پس از تطبیق دو سمت'),
      ('ERR_DISABLE|err-disabled|suspended','پورت حفاظتی متوقف شده','علت حفاظتی را پیش از فعال کردن رفع کن.','show interfaces status err-disabled','زیاد · shutdown و سپس no shutdown فقط پس از رفع علت'),
      ('LOOPGUARD|MACFLAP|LOOP_DETECT|SPANTREE.*LOOP','احتمال حلقه یا جابه‌جایی MAC','مسیرهای موازی و تاریخچهٔ تغییر ریشه را بررسی کن.','show spanning-tree detail'),
      ('PWR_DENY|POWER_DENIED','توان کافی برای پورت تأمین نشده','بودجه و مصرف برق پورت‌ها را بررسی کن.','show power inline'),
      ('DUPADDR|IP_CONFLICT','گزارش آدرس تکراری','مالک آدرس را در DHCP و ARP تطبیق بده.','show ip arp'),
      ('LINK-\\d-UPDOWN.*state to down|LINEPROTO.*state to down','افت لینک در رخدادها','وضعیت فعلی و کابل سمت مقابل را بررسی کن.','show interfaces status')]
    for pattern,title,step,cmd,*fix in rules:
        if re.search(pattern,text,re.I):add(2,title,step,cmd,*fix)
    if re.search(r'(?i)\b[1-9]\d* CRC\b',text):add(1,'خطای CRC ثبت شده','روند خطا و کابل را مقایسه کن.','show interfaces counters errors')
    for k,n in [('cpu','پردازنده'),('ram','حافظه')]:
        v=re.search(r'\d+',str(s.get(k,'')))
        if v and int(v[0])>=85:add(2,'مصرف بالای '+n+' · '+v[0]+'٪','روند چند نمونه را با بار عادی مقایسه کن.','show processes '+('cpu' if k=='cpu' else 'memory'))
    for port in s.get('ports',[]):
        if port.get('blocked'):add(1,port['name']+' · مسیر مسدود STP','مسدود شدن می‌تواند طبیعی باشد و به تنهایی نشانهٔ حلقه نیست.','show spanning-tree blockedports')
    for port,n in s.get('crc',{}).items():
        if n:add(1,port+' · CRC تجمعی '+str(n),'اگر شمارنده رشد می‌کند کابل، ماژول و Duplex را بررسی کن.','show interfaces '+port)
    ips=defaultdict(set)
    for mac,port,vlan,addresses in s.get('mac',[]):
        for ip in addresses.split(', '):
            if ip:ips[ip].add(re.sub('[.:-]','',mac.lower()))
    for ip,owners in ips.items():
        if len(owners)>1:add(2,ip+' · چند MAC برای یک IP','پیش از نتیجه‌گیری، افزونگی و جابه‌جایی میزبان را بررسی کن.','show ip arp')
    for line in s.get('environment','').splitlines():
        if re.search(r'fail|critical|over.?temp|fault|shutdown|not ok',line,re.I) and not re.search('threshold|no fault',line,re.I):
            add(2,line[:120],'وضعیت فن، دما و منبع تغذیه را در محل بررسی کن.','show environment all')
    for pat,invert in [(r'(\d+(?:\.\d+)?)%\s*packet loss',False),(r'Success rate is (\d+) percent',True)]:
        for v in re.findall(pat,text,re.I):
            loss=100-float(v) if invert else float(v)
            if 0<loss<=100:add(2,'اتلاف بسته '+str(round(loss,2))+'٪','نتیجه را با مقصد دیگر و شمارندهٔ رابط مقایسه کن.','show interfaces counters errors')
    return sorted(issues,key=lambda x:-x[0])[:80]

def enrich(s,raw):
    port='';crc={}
    for line in raw.get('rate','').splitlines():
        m=re.match(r'^(\S+) is (?:up|down|administratively)',line)
        if m:port=m[1]
        m=re.search(r'(\d+) CRC\b',line)
        if m and port:crc[port]=int(m[1])
    s['crc']=crc
    s['issues']=inspect(s,raw.get('logs',''))
    return s

def quiet(settings,hour):
    a,b=settings.get('start',0),settings.get('end',0)
    return a<=hour<b if a<=b else hour>=a or hour<b

def changed(old,new):
    def stable(v):
        return [l.rstrip() for l in v.splitlines() if not re.match(r'^(! Last configuration change|! NVRAM config last updated|Current configuration :|Building configuration)',l)]
    return stable(old)!=stable(new)

async def read_snmp(ip,user,auth,privacy):
    from pysnmp.hlapi.v3arch.asyncio import (SnmpEngine,UsmUserData,USM_AUTH_HMAC192_SHA256,USM_PRIV_CFB128_AES,UdpTransportTarget,ContextData,ObjectType,ObjectIdentity,get_cmd)
    engine=SnmpEngine()
    try:
        target=await UdpTransportTarget.create((ip,161),timeout=2,retries=1)
        fields={'description':'1.3.6.1.2.1.1.1.0','ticks':'1.3.6.1.2.1.1.3.0','name':'1.3.6.1.2.1.1.5.0','interfaces':'1.3.6.1.2.1.2.1.0'}
        error,status,index,values=await get_cmd(engine,UsmUserData(user,auth,privacy,authProtocol=USM_AUTH_HMAC192_SHA256,privProtocol=USM_PRIV_CFB128_AES),target,ContextData(),*[ObjectType(ObjectIdentity(oid)) for oid in fields.values()],lookupMib=False)
        if error or status:raise ValueError()
        return {key:v[1].prettyPrint()[:240] for key,v in zip(fields,values)}
    finally:engine.close_dispatcher()
