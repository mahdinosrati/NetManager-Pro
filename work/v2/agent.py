from pathlib import Path
import base64, hashlib, hmac, http.server, ipaddress, json, logging, re, secrets, socket, sys, threading, time, webbrowser
ROOT=Path(__file__).resolve().parent

import paramiko,doctor,asyncio,upgrade2960,enterprise,ops4,connect4,xe4
logging.getLogger('paramiko').addHandler(logging.NullHandler())
TOKEN=secrets.token_urlsafe(32)
LOCK=threading.Lock()
SESSION=None
class Stop(Exception): pass
class IdentityFailure(Stop): pass
ACTIVE_TRANSFERS={}

def retry_policy(x,error):
    if isinstance(error,(IdentityFailure,paramiko.AuthenticationException)):
        x.pop('cred',None)
        x.update(period=0,watch=False,retry=0,failures=0)
        return
    failures=min(6,x.get('failures',0)+1)
    x.update(failures=failures,retry=time.time()+min(900,30*2**(failures-1)))


def target(d):
    host=d['host'].strip()
    try: ipaddress.ip_address(host)
    except ValueError:
        if len(host)>253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',x) for x in host.split('.')):
            raise Stop('نام میزبان یا IP معتبر نیست.')
    port=int(d['port'])
    if not 1<=port<=65535:raise Stop('شمارهٔ پورت معتبر نیست.')
    return host,port

def dial(d):
    sock=socket.create_connection(target(d),timeout=10)
    try:
        tr=paramiko.Transport(sock)
        tr.auth_timeout=15
        tr.start_client(timeout=12)
        key=tr.get_remote_server_key()
        fp='SHA256:'+base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
        return tr,fp,key.get_name()
    except Exception:
        sock.close()
        raise

def receive(ch,seconds=15,enable=False):
    end=time.monotonic()+seconds
    chunks=bytearray()
    last=0
    while time.monotonic()<end:
        if ch.recv_ready():
            b=ch.recv(32768)
            if not b:break
            chunks.extend(b)
            if len(chunks)>600000:raise Stop('حجم خروجی بیش از حد است. دستور را محدودتر کن.')
            last=time.monotonic()
            continue
        if ch.closed:break
        if last and time.monotonic()-last>.22:
            text=re.sub(r'\x1b\[[0-9;?]*[A-Za-z]','',chunks.decode('utf8','replace')).replace('\r','').rstrip()
            line=text.split('\n')[-1].strip()
            if enable and re.fullmatch('Password:',line,re.I):return text,':'
            if re.fullmatch(r'(?:[\w./:@-]+(?:\([^\r\n()]*\))*[>#]|<[^<>]+>|\[[^\r\n\]]+\](?:[^\n]*[>#])?)',line):return text,line
            if re.search(r'--More--|\[confirm\]|\[yes/no\]|\(y/n\)|[Pp]assword:|[Ff]ilename.*\?',line):
                raise Stop('دستگاه پاسخ تعاملی خواست. ادامه متوقف شد. '+line[:120])
            last=0
        time.sleep(.035)
    raise Stop('اعلان کامل دستگاه دریافت نشد یا ارتباط قطع شد. وضعیت آخرین دستور را روی دستگاه بررسی کن.')

def send(ch,line):
    ch.sendall((line+'\n').encode())
def check(lines):
    if not isinstance(lines,list) or not 1<=len(lines)<=80:raise Stop('بین ۱ تا ۸۰ دستور انتخاب کن.')
    for c in lines:
        if not isinstance(c,str) or not re.fullmatch(r'[\x20-\x7e]{1,512}',c) or not c.strip() or '?' in c:
            raise Stop('هر دستور باید یک خط انگلیسی بدون علامت سؤال باشد.')
        if re.search(r'(?i)^(?:enable$|disable$|reload\b|erase\b|delete\b|format\b|factory-reset\b|install\b|archive download|copy\b|crypto key generate|ssh\b|telnet\b|connect\b|conf(?:igure)? replace\b|write erase\b)|\b(?:secret|password)\b|AUTHSECRET|PRIVSECRET',c.strip()):
            raise Stop('فرمان مربوط به رمز، تعاملی یا پرخطر در اجرای گروهی پشتیبانی نمی‌شود. از کنسول استفاده کن.')

def close():
    global SESSION
    if SESSION:
        SESSION['tr'].close()
        SESSION=None
def expire():
    if SESSION and time.monotonic()-SESSION['last']>300:close()

def is_change(lines):
    return any(not re.match(r'^(?:show |ping |traceroute |display |/system resource print$|/interface print$)',c,re.I) or '|' in c for c in lines)

def guard_change(s,d):
    x=DB['dev'][s['id']]
    if x.get('vendor','Cisco IOS')=='Cisco IOS' and not re.fullmatch(r'[\w./:@-]+#',s['prompt']):
        raise Stop('برای تغییر، همهٔ خطوط را از حالت مدیریتی # در یک درخواست بفرست.')
    if x.get('fp')!=s['fp']:raise Stop('هویت دستگاه تغییر کرده است.')
    backup(x,s)
    if d.get('recover'):
        if x.get('vendor','Cisco IOS')!='Cisco IOS' or d.get('recover')!=x['id']:raise Stop('بازگشت خودکار برای این دستگاه تأیید نشده است.')
        checkpoint(x,s)
        return x['points'][0]

def recover_change(s,point):
    x=DB['dev'][s['id']]
    try:
        if s['fp']!=point['fp'] or x.get('fp')!=s['fp']:raise Stop('کلید تغییر کرده است.')
        if '(config' in s['prompt']:execute(s,'end')
        if not re.fullmatch(r'[\w./:@-]+#',s['prompt']):raise Stop('حالت نامشخص')
        out=execute(s,'configure replace flash:'+point['name']+' force',90)
        if not re.search(r'(?i)success|rollback done|no changes',out):raise Stop('بررسی لازم است.')
        msg='دستگاه موفقیت بازگشت را گزارش کرد. تنظیمات را بازبینی کن.'
    except Exception:msg='بازگشت تأیید نشد. کنسول و نقطهٔ '+point['name']+' را بررسی کن.'
    record(x['id'],'بازگشت پس از خطا',msg,True)
    return msg

def examine(x,snap):
    old=x.get('snap',{})
    issues=snap.setdefault('issues',doctor.inspect(snap))
    for p,n in snap.get('crc',{}).items():
        before=old.get('crc',{}).get(p)
        if before is not None and n>before:
            issues.insert(0,[2,p+' · افزایش CRC به میزان '+str(n-before),'کابل و ماژول را بررسی کن.','show interfaces counters errors',''])
    issues.extend(doctor.trends(x,snap,time.time()))
    known={i[1] for i in old.get('issues',[])}
    for item in [i for i in issues if i[0]==2 and i[1] not in known][:3]:
        record(x['id'],'پزشک شبکه',item[1],True)

def health_board():
    rows=[]
    for x in DB['dev'].values():
        s=x.get('snap',{})
        issues=list(s.get('issues',[]))
        if x.get('drift'):issues.insert(0,[2,'تفاوت با نسخهٔ مرجع','تفاوت را با درخواست تغییر تطبیق بده.','show running-config',''])
        if x.get('health')=='fault':issues.insert(0,[3,x.get('cause','پایش ناموفق'),'دسترسی مدیریت و آخرین زمان دریافت را بررسی کن.','',''])
        if not s:issues.append([0,'بدون نمونه','دادهٔ دستگاه را دریافت کن.','',''])
        with SQL_LOCK:
            success,n=VAULT.execute('select sum(ok),count(*) from samples where id=? and t>=?',(x['id'],int(time.time())-86400)).fetchone()
        rows.append(dict(score=doctor.rating(issues,bool(s)),retry=x.get('retry',0),id=x['id'],name=x['name'],site=x.get('site',''),at=s.get('at','—'),watch=x.get('watch',False),issues=issues[:80],cpu=s.get('cpu'),ram=s.get('ram'),temp=s.get('temperature'),up=s.get('uptime'),n=n,sla=round(100*success/n,2) if n else None))
    return rows

def dispatch_alert(id,kind,msg):
    now=time.time()
    settings=DB.get('notice',{})
    if doctor.quiet(settings,datetime.datetime.now().hour):return
    key=hashlib.sha256((id+kind+msg).encode()).hexdigest()
    recent=DB.setdefault('recent',{})
    if now-recent.get(key,0)<900:return
    DB['recent']={k:v for k,v in recent.items() if now-v<900}
    if not ALERTS.full():
        ALERTS.put_nowait(str(DB['dev'].get(id,{}).get('name',id))+' | '+kind+' | '+msg[:250])
        DB['recent'][key]=now
        DB['bell']=dict(at=now,title=kind)

def daily_report():
    now=datetime.datetime.now()
    options=DB.get('notice',{})
    if not options.get('daily') or now.hour<options.get('hour',8) or doctor.quiet(options,now.hour) or DB.get('sentDay')==str(now.date()):return
    rows=health_board()
    count=sum(any(i[0]>=2 for i in r['issues']) for r in rows)
    msg=f'تجهیزات {len(rows)} · نیازمند بررسی {count} · بدون نمونهٔ روزانه {sum(not r["n"] for r in rows)}'
    dispatch_alert('NetManager','گزارش روزانه',msg)
    DB['sentDay']=str(now.date());persist()

def care_api(d):
    a=d['action']
    if a=='healthBoard':return dict(rows=health_board(),notice=DB.get('notice',{}))
    if a=='bell':return DB.get('bell',{})
    if a=='doctor':
        s=devinfo(d).get('snap',{}) if d.get('id') else pro({'action':'demo'})
        return dict(issues=doctor.inspect(s,str(d.get('log',''))[:30000]),mac=s.get('mac',[])[:500])
    if a=='notice':
        opt={k:int(d[k]) for k in ('start','end','hour')}
        if not all(0<=v<=23 for v in opt.values()):raise Stop('ساعت بین ۰ تا ۲۳ باشد.')
        DB['notice']=dict(**opt,daily=bool(d['daily']));persist();return {}
    if a=='baseline':
        x=devinfo(d)
        readcopy(x,d['uid'])
        x.update(baseline=d['uid'],drift=False)
        record(x['id'],'مرجع','نسخهٔ مرجع به تأیید مدیر رسید.');return {}
    if a=='snmpRead':
        x=devinfo(d)
        try:
            ip=str(ipaddress.IPv4Address(x['host']))
            if not d['snUser'] or min(len(d['snAuth']),len(d['snPriv']))<8:raise ValueError()
            return asyncio.run(doctor.read_snmp(ip,d['snUser'],d['snAuth'],d['snPriv']))
        except Exception:raise Stop('خواندن SNMPv3 ناموفق بود. IPv4 ثبت‌شده، دسترسی UDP 161، SHA256 و AES128 را بررسی کن.')

def api(d):
    global SESSION
    expire()
    a=d['action']
    if a=='probe':
        if SESSION:raise Stop('ابتدا نشست قبلی را ببند.')
        tr,fp,kind=dial(d)
        tr.close()
        return dict(fp=fp,kind=kind)
    if not SESSION or d.get('sid')!=SESSION['sid']:return dict(closed=True,error='نشست بسته شده است. دوباره وصل شو.')
    if a=='close':
        close()
        return dict(closed=True)
    if a!='run':raise Stop('درخواست ناشناخته')
    lines=d['lines']
    check(lines)
    s=SESSION
    if DB['dev'][s['id']].get('vendor','Cisco IOS')=='Cisco IOS' and s['prompt'].endswith('>') and not all(re.match(r'^(show |ping |traceroute )',v,re.I) for v in lines):
        raise Stop('برای تنظیمات باید با دسترسی مدیریتی وصل شوی.')
    if d.get('prompt')!=s['prompt']:raise Stop('مود دستگاه تغییر کرده است. دوباره وصل شو.')
    log=[]
    point=None
    try:
        change=None
        if is_change(lines):
            point=guard_change(s,d)
            device=DB['dev'][s['id']]
            change=dict(at=stamp(),user=PERSON.user,before=device['copies'][0]['uid'],after='',count=len(lines),result='در حال اجرا',risk='زیاد' if any(re.search(r'(?i)shutdown|trunk|route|access-list|spanning-tree|no vlan|reload|boot system',l) for l in lines) else 'نیازمند بازبینی')
            device.setdefault('changes',[]).insert(0,change)
            del device['changes'][100:]
            persist()
        deadline=time.monotonic()+120
        for line in lines:
            if time.monotonic()>deadline:raise Stop('مهلت اجرای مجموعه پایان یافت.')
            if s['ch'].recv_ready():raise Stop('خروجی دیگری از دستگاه رسیده است. برای جلوگیری از ناهماهنگی دوباره متصل شو.')
            log.append(s['prompt']+' '+line)
            send(s['ch'],line)
            text,s['prompt']=receive(s['ch'],30)
            body=text.splitlines()[:-1]
            if body and body[0].strip()==line:body.pop(0)
            log.extend(body)
            if len(text)>0 and re.search(r'(?im)^\s*(?:%|error:|failed:|invalid input|authorization failed)',text):
                if point:raise Stop('خطای دستور. '+recover_change(s,point))
                raise Stop('پیام خطا یا هشدار دریافت شد. دستورهای بعدی ارسال نشدند.')
            if sum(map(len,log))>1000000:raise Stop('سقف حجم خروجی رسید.')
        if change:
            change['result']='ارسال شد · بررسی دستی لازم است'
            if device.get('vendor','Cisco IOS')=='Cisco IOS' and re.fullmatch(r'[\w./:@-]+#',s['prompt']):
                try:
                    backup(device,s)
                    change['after']=device['copies'][0]['uid']
                    change['result']='پیکربندی پس از اجرا دریافت شد'
                except Exception:
                    change['result']='ارسال شد · بکاپ پس از اجرا ناموفق بود'
                    log.append(change['result'])
            persist()
        s['last']=time.monotonic()
        return dict(output='\n'.join(log+[s['prompt']]),prompt=s['prompt'])
    except Exception as e:
        if change:
            change['result']='خطا · نتیجه را روی دستگاه بررسی کن'
            persist()
        close()
        return dict(output='\n'.join(log),closed=True,error=(str(e) if isinstance(e,Stop) else 'ارتباط قطع شد.')+' تغییرات قبلی ممکن است اعمال شده باشند.')

import os, io, ctypes as ct, difflib, datetime, subprocess, tempfile
import serial, serial.tools.list_ports, xlsxwriter
from types import SimpleNamespace
class Blob(ct.Structure):
    _fields_=[('size',ct.c_uint32),('data',ct.c_void_p)]
def protect(b,decode=False):
    data=ct.create_string_buffer(b)
    src=Blob(len(b),ct.addressof(data));out=Blob()
    fn=ct.windll.crypt32.CryptUnprotectData if decode else ct.windll.crypt32.CryptProtectData
    if not fn(ct.byref(src),None,None,None,None,1,ct.byref(out)):raise Stop('ویندوز به دادهٔ محافظت‌شده دسترسی ندارد.')
    try:return ct.string_at(out.data,out.size)
    finally:ct.windll.kernel32.LocalFree(ct.c_void_p(out.data))

def stamp():return datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
def init(folder):
    global HOME,DB
    HOME=folder
    HOME.mkdir(parents=True,exist_ok=True)
    file=HOME/'vault.dat'
    DB=json.loads(protect(file.read_bytes(),True)) if file.exists() else dict(dev={},events=[],dark=False)
def persist():
    tmp=HOME/'vault.tmp'
    tmp.write_bytes(protect(json.dumps(DB,ensure_ascii=False).encode()))
    tmp.replace(HOME/'vault.dat')
def record(id,kind,msg,alert=False):
    dev=DB['dev'].get(id,{})
    DB['events'].insert(0,[stamp(),dev.get('name',id),kind,str(msg)[:5000],alert])
    if alert:dispatch_alert(id,kind,str(msg))
    del DB['events'][1000:]
    persist()
def public():
    return dict(dev=[{k:v for k,v in x.items() if k not in ('timeline','cred','snap','fp','flaps')}|{'saved':bool(x.get('cred'))} for x in DB['dev'].values()],events=DB['events'],dark=DB['dark'])
def devkey(d):return str(target(d)[0]).lower()+'|'+str(target(d)[1])
def devinfo(d):
    x=DB['dev'].get(d.get('id'))
    if not x:raise Stop('ابتدا یک دستگاه ثبت‌شده انتخاب کن.')
    return x
def shell(d):
    if not SESSION or d.get('sid')!=SESSION['sid'] or d.get('id')!=SESSION['id']:raise Stop('ابتدا به همین دستگاه در زبانهٔ SSH وصل شو.')
    if DB['dev'][d['id']].get('vendor','Cisco IOS')=='Cisco IOS' and not re.fullmatch(r'[\w./:@-]+#',SESSION['prompt']):raise Stop('در ترمینال به حالت مدیریتی # برگرد.')
    SESSION['last']=time.monotonic()
    return SESSION
def execute(s,cmd,wait=20,allow=False):
    if s['ch'].recv_ready():raise Stop('خروجی معوق روی دستگاه وجود دارد. دوباره وصل شو.')
    send(s['ch'],cmd)
    text,prompt=receive(s['ch'],wait)
    s['prompt']=prompt
    body=text.splitlines()[:-1]
    if body and body[0].strip()==cmd:body.pop(0)
    out='\n'.join(body)
    if re.search(r'(?im)^\s*(%|Error:|Failed:|Invalid input|Authorization failed)',out):
        if allow:return ''
        raise Stop('دستگاه دستور را نپذیرفت. '+out[:150])
    return out.strip()
def first(rx,text):
    m=re.search(rx,text,re.I|re.M)
    return m[1].strip() if m else ''
def parse(raw):
    ports=[];nodes=[];mac=[];arp={};vlans=[];notes=[]
    for row in raw.get('status','').splitlines():
        m=re.match(r'^(\S+)\s+(.*?)\b(connected|notconnect|err-disabled|disabled|inactive|monitoring|suspended|sfpAbsent|down|up)\s+(\S+)\s+(\S+)\s+(\S+)',row.strip(),re.I)
        if not m:continue
        name,label,state,vlan,duplex,speed=m.groups()
        ports.append(dict(name=name,label=label.strip(),state=state,vlan=vlan,duplex=duplex,speed=speed,media=row.strip()[m.end():].strip()))
        if 'half' in duplex:notes.append(name+' · حالت نیمه‌دوطرفه است. تنظیم دو سمت را مقایسه کن.')
        if state in ['err-disabled','suspended']:notes.append(name+' · '+state+' · علت حفاظتی را در رخدادهای دستگاه بررسی کن.')
    if not ports:
        for row in raw.get('brief','').splitlines():
            m=re.match(r'^(\S+)\s+(\S+)\s+(?:YES|NO)\s+\S+\s+(administratively down|up|down|reset)\s+(\S+)',row.strip())
            if m:
                name,ip,status,proto=m.groups()
                ports.append(dict(name=name,label=ip,state='up' if status==proto=='up' else 'down',vlan='routed',duplex='—',speed='—'))
    for row in raw.get('vlan','').splitlines():
        m=re.match(r'^\s*(\d+)\s+(\S+)\s+(active|suspend|act/unsup)',row)
        if m:vlans.append(list(m.groups()))
    active={v[0] for v in vlans if v[2]=='active'}
    for item in ports:
        if active and item['vlan'].isdigit() and item['vlan'] not in active:notes.append(item['name']+' · شبکهٔ '+item['vlan']+' در فهرست شبکه‌های فعال نیست.')
    for row in raw.get('arp','').splitlines():
        m=re.search(r'Internet\s+([\d.]+)\s+\S+\s+([0-9a-f.:-]{12,17})',row,re.I)
        if m:arp.setdefault(re.sub('[^0-9a-f]','',m[2].lower()),[]).append(m[1])
    for row in raw.get('mac','').splitlines():
        m=re.search(r'(\d+)\s+([0-9a-f.:-]{12,17})\s+(?:dynamic|static|secure)\s+.*?(\S+)\s*$',row.strip(),re.I)
        if m:
            vid,ma,ifname=m.groups()
            mac.append([ma,ifname,vid,', '.join(arp.get(re.sub('[^0-9a-f]','',ma.lower()),[]))])
    for ma,ips in arp.items():
        if not any(re.sub('[^0-9a-f]','',v[0].lower())==ma for v in mac):mac.append([ma,'—','—',', '.join(ips)])
    for key in ['cdp','lldp']:
        for block in re.split(r'(?m)^-{4,}',raw.get(key,'')):
            name=first(r'^(?:Device ID|System Name):[ \t]*(.+)',block)
            if name:nodes.append([name,first(r'^(?:Interface|Local Intf|Local Port id):[ \t]*([^,\n]+)',block),first(r'Port ID(?: \(outgoing port\))?:[ \t]*(.+)',block),key.upper()])
    for row in raw.get('logs','').splitlines():
        if re.search('NATIVE_VLAN_MISMATCH|DUPLEX_MISMATCH|ERR_DISABLE|PWR_DENY|MACFLAP|LOOP|DUPADDR|UPDOWN|STORM_CONTROL|DHCPD-4',row,re.I):notes.append(row[-220:])
    trunk=raw.get('trunk','')
    for row in trunk.splitlines():
        if 'not-trunking' in row.lower():notes.append(row+' · حالت دو سر ترانک را بررسی کن.')
    ver=raw.get('version','')
    mem=re.search(r'Processor Pool Total:\s*(\d+)\s+Used:\s*(\d+)',raw.get('ram',''),re.I)
    return dict(at=stamp(),ports=ports,nodes=nodes,mac=mac,vlans=vlans,notes=notes[:80],poe=raw.get('poe',''),stack=raw.get('stack',''),trunk=trunk,
        cpu=first(r'five seconds:\s*(\d+%)',raw.get('cpu','')),ram=str(round(100*int(mem[2])/max(1,int(mem[1]))))+'%' if mem else '',uptime=first(r'uptime is (.+)',ver),version=first(r'Version ([\w.()-]+)',ver))

SHOW={'version':'version','cpu':'processes cpu | include CPU utilization','ram':'memory statistics | include Processor Pool','status':'interfaces status','brief':'ip interface brief','vlan':'vlan brief','trunk':'interfaces trunk','poe':'power inline','stack':'switch','cdp':'cdp neighbors detail','lldp':'lldp neighbors detail','mac':'mac address-table dynamic','arp':'ip arp','logs':'logging | include MISMATCH|ERR_DISABLE|PWR_DENY|MACFLAP|LOOP|DUPADDR|UPDOWN|STORM_CONTROL|DHCPD-4'}
def grab(x,s):
    snap=collect(x,s)
    examine(x,snap)
    x.update(health='ok',lastCheck=stamp())
    metric(x,snap)
    dropped(x,snap['ports'])
    added=ops4.new_hosts(x,snap)
    ops4.capture(x,snap)
    if added:record(x['id'],'مشاهدهٔ تازه روی پورت دسترسی',', '.join(m+' '+p for m,p in added[:12]),True)
    x['snap']=snap
    x['at']=snap['at']
    record(x['id'],'وضعیت','دریافت اطلاعات دستگاه')
    return snap
def dropped(x,ports):
    if not ports:return
    up=[p['name'] for p in ports if p['state'] in ('up','connected')]
    lost=set(x.get('up',[]))-{p['name'] for p in ports if p['name'] in up}
    lost&={p['name'] for p in ports}
    x['up']=up
    if lost:record(x['id'],'قطع پورت',', '.join(sorted(lost)),True)
def backup(x,s):
    vendor=x.get('vendor','Cisco IOS')
    cfg=execute(s,brands.get(vendor,{}).get('config','show running-config'),40)
    if len(cfg)<32 or vendor=='Cisco IOS' and (not re.search(r'(?m)^hostname\s+',cfg) or not re.search(r'(?m)^end\s*$',cfg)):raise Stop('نسخهٔ دریافتی کامل نیست. ذخیره نشد.')
    if x.get('baseline'):
        drift=doctor.changed(readcopy(x,x['baseline']),cfg)
        if drift and not x.get('drift'):record(x['id'],'تغییر پیکربندی','تفاوت با مرجع تأییدشده در بکاپ تازه. مجوز تغییر را بررسی کن.',True)
        x['drift']=drift
    uid=secrets.token_hex(10)
    (HOME/(uid+'.bin')).write_bytes(protect(cfg.encode()))
    x.setdefault('copies',[]).insert(0,dict(uid=uid,date=stamp(),size=len(cfg.encode())))
    x['lastBackup']=time.time()
    record(x['id'],'پشتیبان','پیکربندی فعال در ویندوز ذخیره شد.')
def readcopy(x,uid):
    if not any(b['uid']==uid for b in x.get('copies',[])):raise Stop('نسخه یافت نشد.')
    return protect((HOME/(uid+'.bin')).read_bytes(),True).decode()
def hide(c):
    return '\n'.join('[protected]' if re.search(r'(?i)secret|password|community|key-string|private-key|pre-shared|snmp-server user|key 7|key 6|authentication-key',l) else l for l in c.splitlines())
def checkpoint(x,s):
    name='nmp-'+secrets.token_hex(6)+'.cfg'
    cmd='copy running-config flash:'+name
    send(s['ch'],cmd)
    buf=b'';end=time.monotonic()+15
    while time.monotonic()<end:
        if s['ch'].recv_ready():buf+=s['ch'].recv(16384)
        if ('Destination filename ['+name+']?').encode() in buf:
            send(s['ch'],'')
            text,s['prompt']=receive(s['ch'],35)
            buf+=text.encode()
            break
        if re.search(rb'\n[\w.-]+#\s*$',buf):break
        time.sleep(.04)
    if not re.search(rb'\[OK\]|bytes copied',buf) or b'%Error' in buf:raise Stop('نتیجهٔ ذخیره روی فلش تأیید نشد. وضعیت دستگاه را بررسی کن.')
    x.setdefault('points',[]).insert(0,dict(name=name,date=stamp(),fp=s['fp']))
    record(x['id'],'نقطهٔ بازگشت',name)
def restore(x,s,d):
    point=next((v for v in x.get('points',[]) if v['name']==d['name'] and v['fp']==s['fp']),None)
    if not point or d.get('confirm')!=x['host']:raise Stop('نام میزبان یا کلید دستگاه مطابقت ندارد.')
    backup(x,s)
    record(x['id'],'شروع بازگشت',point['name'])
    val=execute(s,'configure replace flash:'+point['name']+' force',90)
    record(x['id'],'پاسخ بازگشت','پیکربندی فعال را بازبینی کن.')
    return val

def sheet(d):
    stream=io.BytesIO()
    book=xlsxwriter.Workbook(stream,{'in_memory':True,'strings_to_formulas':False,'strings_to_urls':False})
    header=book.add_format({'bold':1,'font_color':'white','bg_color':'#173956','align':'right'})
    for item in d['tables'][:20]:
        ws=book.add_worksheet(item['name'][:31]);ws.right_to_left();ws.freeze_panes(1,0)
        ws.set_column(0,10,26);ws.set_row(0,26)
        for i,row in enumerate(item['rows'][:10001]):
            for j,v in enumerate(row[:16]):ws.write_string(i,j,str(v)[:32000],header if not i else None)
        ws.autofilter(0,0,i,max(0,len(item['rows'][0])-1))
    book.close()
    return dict(file=base64.b64encode(stream.getvalue()).decode())
COM=None
def serialop(d):
    global COM
    a=d['action']
    if a=='serialList':return dict(ports=[(p.device,p.description) for p in serial.tools.list_ports.comports()])
    if a=='serialOpen':
        if COM:raise Stop('یک پورت باز است.')
        if d['port'] not in [p.device for p in serial.tools.list_ports.comports()]:raise Stop('این پورت در دسترس نیست.')
        COM=serial.Serial(d['port'],baudrate=int(d['speed']),timeout=0,write_timeout=2)
        record(COM.port,'کنسول','اتصال سریال')
    if not COM:raise Stop('کنسول متصل نیست.')
    if a=='serialClose':
        COM.close();COM=None;return {}
    if a=='serialWrite':
        line=d['line']
        if '\n' in line or '\r' in line or len(line)>512:raise Stop('هر بار یک خط وارد کن.')
        COM.write((line+'\r').encode())
        record(COM.port,'کنسول','ارسال یک خط به کنسول')
    try:return dict(output=COM.read(32768).decode('utf8','replace'))
    except serial.SerialException:
        COM.close()
        COM=None
        raise Stop('ارتباط با پورت سریال قطع شد.')

def connect(d):
        user=d['user'].strip()
        if not user or not d['password']:raise Stop('نام کاربر و رمز لازم است.')
        tr,fp,_=dial(d)
        try:
            if fp!=d['fp']:raise IdentityFailure('کلید میزبان تغییر کرده است. اتصال متوقف شد.')
            tr.auth_password(user,d['password'],fallback=False)
            if not tr.is_authenticated():raise IdentityFailure('ورود کامل نشد.')
            ch=tr.open_session(timeout=10)
            ch.settimeout(10)
            ch.get_pty(term='vt100',width=240,height=1000)
            ch.invoke_shell()
            _,prompt=receive(ch)
            vendor=d.get('vendor','Cisco IOS')
            if vendor=='Cisco IOS' and prompt.endswith('>') and d.get('enable'):
                send(ch,'enable')
                _,prompt=receive(ch,enable=True)
                if prompt==':':
                    if re.search(r'[\r\n\x00]',d['enable']):raise IdentityFailure('رمز معتبر نیست.')
                    send(ch,d['enable'])
                    _,prompt=receive(ch,enable=True)
                if not prompt.endswith('#'):raise IdentityFailure('ورود به حالت مدیریتی موفق نبود.')
            if (vendor=='Cisco IOS' and prompt.endswith('#')) or vendor in ('HP Comware','Aruba CX'):
                send(ch,{'HP Comware':'screen-length disable','Aruba CX':'no page'}.get(vendor,'terminal length 0'))
                msg,prompt=receive(ch)
                if re.search(r'(?m)^ *%',msg):raise Stop('تنظیم نمایش خروجی در این نشست پذیرفته نشد.')
            session=dict(id=devkey(d),fp=fp,tr=tr,ch=ch,prompt=prompt,sid=secrets.token_urlsafe(24),last=time.monotonic())
            return session
        except Exception:
            tr.close()
            raise

def pro(d):
    global COM
    a=d['action']
    if a=='finish':
        DONE.set()
        if COM:COM.close();COM=None
        close()
        threading.Thread(target=srv.shutdown,daemon=True).start()
        return dict(closed=True)
    if a=='heartbeat':return {}
    if a=='theme':DB['dark']=bool(d.get('value'));persist();return {}
    if a=='state':return public()|dict(connected=bool(SESSION and d.get('sid')==SESSION['sid']),license=(ROOT/'OFL.txt').read_text(encoding='utf8') if d.get('first') else None)
    if a.startswith('serial'):return serialop(d)
    if a=='excel':return sheet(d)
    if a=='saveDev':
        host,port=target(d)
        id=devkey(d)
        x=DB['dev'].setdefault(id,dict(host=host,port=port,id=id))
        for k in ['name','model','site','user']:x[k]=str(d[k]).strip()[:100]
        if x.get('cred') and x['user']!=x['cred'].get('user'):
            x.pop('cred');x.update(watch=False,period=0)
        x['name']=x['name'] or host
        record(id,'تجهیزات','ثبت یا ویرایش مشخصات')
        return dict(id=id)
    if a=='search':
        return dict(items=[dict(name=x['name'],at=x.get('at',''),mac=x.get('snap',{}).get('mac',[])) for x in DB['dev'].values()])
    if a=='demo':return parse(json.loads((ROOT/'demo.json').read_text(encoding='utf8')))
    if a in ('run','login','close','probe'):
        who=SESSION['id'] if SESSION else ''
        if a=='login':
            if SESSION:raise Stop('ابتدا نشست قبلی را ببند.')
            s=connect(d)
            globals()['SESSION']=s
            id=s['id']
            if id not in DB['dev']:
                DB['dev'][id]=dict(id=id,host=target(d)[0],port=target(d)[1],user=d['user'].strip(),name=d['host'],site='',model='')
            x=DB['dev'][id]
            if (x.get('fp') and x['fp']!=s['fp']) or x.get('user')!=d['user'].strip():
                x.pop('cred',None);x.update(period=0,watch=False);x.pop('snap',None)
            x.update(user=d['user'].strip(),fp=s['fp'],lastCheck=stamp(),health='ok')
            if d.get('remember'):
                x.update(cred={k:d.get(k,'') for k in ('user','password','enable')},retry=0)
            record(id,'اتصال',d['user'][:80])
            return dict(sid=s['sid'],prompt=s['prompt'],id=id)
        if a=='run' and SESSION and d.get('sid')==SESSION['sid']:
            check(d['lines'])
            record(who,'درخواست اجرا',hide('\n'.join(d['lines'])))
        result=api(d)
        if a=='run' and who:record(who,'نتیجه',result.get('error','پایان ارسال'),bool(result.get('error')))
        if a=='close' and who:record(who,'اتصال','پایان نشست')
        return result
    x=devinfo(d);id=x['id']
    if a=='forget':
        if SESSION and SESSION['id']==id:raise Stop('ابتدا اتصال را ببند.')
        if d.get('confirm')!=x['host']:raise Stop('میزبان یکسان نیست.')
        record(id,'تجهیزات','حذف مشخصات محلی و نسخه‌های محلی')
        for b in x.get('copies',[]):(HOME/(b['uid']+'.bin')).unlink(missing_ok=True)
        del DB['dev'][id];persist();return {}
    if a=='schedule':
        if (d['watch'] or d['period']) and not x.get('cred'):raise Stop('برای زمان‌بندی، هنگام ورود SSH ذخیرهٔ اختیاری حساب را فعال کن.')
        if d['period'] not in (0,1,7):raise Stop('بازه معتبر نیست.')
        x.update(watch=bool(d['watch']),period=d['period'],retry=0,checked=0)
        record(id,'زمان‌بندی','تنظیمات پایش و پشتیبان به‌روز شد.')
        return {}
    if a=='unsave':
        x.pop('cred',None);x.update(watch=False,period=0);record(id,'حساب','اطلاعات ورود حذف شد.');return {}
    if a=='snapshot':return x.get('snap',{})
    if a=='diff':
        old=readcopy(x,d['old']);new=readcopy(x,d['new'])
        delta=list(difflib.unified_diff(old.splitlines(),new.splitlines(),fromfile='before',tofile='after',lineterm=''))
        return dict(text=hide('\n'.join(delta)) or 'دو نسخه یکسان هستند.')
    if a=='exportConfig':return dict(text=readcopy(x,d['uid']))
    s=shell(d)
    try:
        if a=='refresh':return grab(x,s)
        if a=='backup':backup(x,s)
        elif a=='checkpoint':checkpoint(x,s)
        elif a=='rollback':return dict(text=restore(x,s,d))
        else:raise Stop('درخواست ناشناخته')
        return {}
    except Exception as e:
        close()
        return dict(closed=True,error=str(e) if isinstance(e,Stop) else 'ارتباط قطع شد. وضعیت دستگاه را بررسی کن.')
DONE=threading.Event()

HEART=time.monotonic()
class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup();self.connection.settimeout(30)
    def log_message(self,*a):pass
    def reply(self,obj,code=200):
        html=isinstance(obj,bytes)
        data=obj if html else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type',('text/html' if html else 'application/json')+'; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; img-src data:; frame-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        if self.path!='/' or self.headers.get('Host')!=self.server.addr:return self.reply({},404)
        self.reply((ROOT/'Assistant.html').read_bytes())
    def do_POST(self):
        if self.path!='/ssh' or self.headers.get('Host')!=self.server.addr or self.headers.get('Origin')!='http://'+self.server.addr or 'X-Session' not in self.headers:return self.reply({},403)
        if not LOCK.acquire(timeout=12):return self.reply(dict(error='درخواست قبلی هنوز در حال اجرا است.'))
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=12000000:raise Stop('اندازهٔ درخواست نامعتبر است.')
            global HEART
            msg=json.loads(self.rfile.read(n))
            HEART=time.monotonic()
            obj=process(msg,self.headers['X-Session'])
        except (ValueError,TypeError,KeyError):obj=dict(error='ورودی یا قالب داده معتبر نیست.')
        except Stop as e:obj=dict(error=str(e))
        except paramiko.AuthenticationException:obj=dict(error='ورود با رمز پذیرفته نشد. حساب و روش احراز هویت را بررسی کن.')
        except paramiko.SSHException:obj=dict(error='مذاکرهٔ SSH یا ایجاد پوسته موفق نبود. تنظیمات SSH و سازگاری دستگاه را بررسی کن.')
        except Exception:obj=dict(error='اتصال برقرار نشد. آدرس، پورت و دسترسی شبکه را بررسی کن.')
        finally:LOCK.release()
        self.reply(obj)

class Server(http.server.ThreadingHTTPServer):
    pass

import sqlite3,queue,smtplib,ssl,urllib.request,urllib.parse,logging.handlers
import argon2,pyotp,qrcode,docx,shutil
import win32service,win32serviceutil,servicemanager
from email.message import EmailMessage
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt
from collections import defaultdict,deque
from concurrent.futures import ThreadPoolExecutor
VAULT=None
PERSON=threading.local()
SESS={}
LOGINS={}
TRIES=defaultdict(deque)
PH=argon2.PasswordHasher()
SQL_LOCK=threading.RLock()
ALERTS=queue.Queue(100)
CURRENT_COM=''
ipver=['Cisco IOS','MikroTik','Aruba CX','HP Comware']
def setup_store(folder):
    init(folder)
    for k in ['people','registry','alerts','policies','positions','syslog','dash','images']:
        DB.setdefault(k,{})
    global VAULT
    for part in HOME.glob('*.part'):
        if re.fullmatch('[a-f0-9]{28}',part.stem):part.unlink(missing_ok=True)
    VAULT=sqlite3.connect(folder/'history.sqlite',check_same_thread=False)
    with VAULT:
        VAULT.executescript('''CREATE TABLE IF NOT EXISTS samples(id TEXT,t INTEGER,ok INTEGER,cpu INTEGER,ram INTEGER,temp TEXT,rates TEXT);
        CREATE INDEX IF NOT EXISTS timed ON samples(id,t);
        CREATE TABLE IF NOT EXISTS messages(t INTEGER,src TEXT,line TEXT);
        CREATE TABLE IF NOT EXISTS log(t INTEGER,who TEXT,action TEXT,target TEXT,result TEXT);
        CREATE TABLE IF NOT EXISTS activity(id TEXT,port TEXT,first INTEGER,seen INTEGER,last INTEGER,PRIMARY KEY(id,port));''')
def audit(a,d,result='ok'):
    with SQL_LOCK,VAULT:
        VAULT.execute('INSERT INTO log VALUES(?,?,?,?,?)',(int(time.time()),getattr(PERSON,'user','service'),a,str(d.get('id',d.get('host','')))[:145],str(result)[:160]))
        VAULT.execute('delete from log where rowid <= (select max(rowid) from log)-50000')
def credential(pw):
    if not isinstance(pw,str) or not 12<=len(pw)<=256:raise Stop('رمز باید بین ۱۲ تا ۲۵۶ نویسه باشد.')
    return PH.hash(pw)
def match(user,pw,otp='',second=True,windows=False):
    now=time.time();tr=TRIES[user]
    while tr and tr[0]<now-300:tr.popleft()
    if len(tr)>=6:raise Stop('ورود موقتاً محدود است. پنج دقیقه صبر کن.')
    item=DB['people'].get(user,{})
    try:
        if windows:
            if not item.get('windows') or not enterprise.check_user(item['windows'],pw):raise ValueError()
        elif not item or not PH.verify(item['hash'],pw):raise ValueError()
        if item.get('totp') and second:
            totp=pyotp.TOTP(item['totp'])
            if not totp.verify(str(otp)) or int(now/30)<=item.get('previous',-1):raise ValueError()
            item['previous']=int(now/30);persist()
    except Exception:
        tr.append(now);raise Stop('حساب، رمز یا کد یک‌بارمصرف معتبر نیست.')
    tr.clear()
def release(key):
    global COM,CURRENT_COM
    entry=LOGINS.pop(key,{})
    if entry.get('transfer'):(HOME/(entry['transfer']['uid']+'.part')).unlink(missing_ok=True)
    for c in [s for s in SESS.values() if s['owner']==key]:
        c['tr'].close();SESS.pop(c['sid'],None)
    if COM and CURRENT_COM==key:COM.close();COM=None;CURRENT_COM=''
def expire_all():
    for key in list(LOGINS):
        if time.monotonic()-LOGINS[key]['at']>900:release(key)
    for key,s in list(SESS.items()):
        if s['id'] not in ACTIVE_TRANSFERS and time.monotonic()-s['last']>300:
            s['tr'].close();SESS.pop(key,None)
def auth(d,key):
    a=d['action']
    if a=='welcome':return dict(fresh=not DB['people'])
    if a in ('register','signin'):
        user=d['account'].strip().lower()
        if not re.fullmatch(r'[\w.@-]{2,48}',user):raise Stop('نام کاربر ۲ تا ۴۸ نویسه باشد.')
        PERSON.user=user
        if a=='register':
            path=HOME/'first.txt'
            if DB['people'] or not path.is_file() or not secrets.compare_digest(path.read_text(encoding='ascii').strip(),d['pin'].strip()):raise Stop('کد راه‌اندازی معتبر نیست.')
            DB['people'][user]={'role':'Admin','hash':credential(d['pw'])};persist();path.unlink(missing_ok=True)
        else:match(user,d['pw'],d.get('otp'),windows=d.get('windows') is True)
        token=secrets.token_urlsafe(32)
        LOGINS[token]=dict(user=user,at=time.monotonic())
        return dict(token=token,role=DB['people'][user]['role'],user=user)
    if key not in LOGINS:return dict(locked=True,error='نشست قفل شد. دوباره وارد شو.')
    user=PERSON.user=LOGINS[key]['user'];account=DB['people'][user];role=account['role']
    if a=='logout' or a=='finish':release(key);return dict(closed=True)
    if a not in ['noc4','localResult','state','idle','iosProgress','healthBoard','bell','doctor','serialRead','metrics','snapshot','messages','heartbeat']:LOGINS[key]['at']=time.monotonic()
    if a=='idle':
        if d.get('active'):LOGINS[key]['at']=time.monotonic()
        return dict(ok=True)
    if a=='otpStart':
        secret=pyotp.random_base32()
        LOGINS[key]['pending']=secret
        stream=io.BytesIO()
        qrcode.make(pyotp.TOTP(secret).provisioning_uri(name=user,issuer_name='NetManager Pro')).save(stream,format='PNG')
        return dict(qr=base64.b64encode(stream.getvalue()).decode(),secret=secret)
    if a=='otpConfirm':
        match(user,d['authpw'],d.get('authotp'))
        secret=LOGINS[key].get('pending')
        if not secret or not pyotp.TOTP(secret).verify(d['code']):raise Stop('کد برنامهٔ احراز هویت صحیح نیست.')
        account.update(totp=secret,previous=int(time.time()/30));persist();return {}
    if a=='profile':
        match(user,d['authpw'],d.get('authotp'))
        if d.get('pw'):account['hash']=credential(d['pw'])
        if d.get('disable'):account.pop('totp',None)
        for k,r in list(LOGINS.items()):
            if k!=key and r['user']==user:release(k)
        persist();return {}
    safe={'bridge4','asset4','noc4','qr4','timeline4','changes4','fleetStats','endpoints','iosProgress','imageCheck','healthBoard','doctor','bell','demo','search','state','snapshot','excel','dash','registry','metrics','word','messages','who','theme','tabs','topology'}
    operate=safe|{'ticket4','models','askLocal','localResult','refresh','ping','trace','dns','probe','login','run','close','backup','newitem','delitem','mapSave','analyze','imageCheck'}
    if role!='Admin' and (a not in (safe if role=='Read Only' else operate) or (a=='login' and d.get('remember'))):
        raise Stop('نقش کاربری اجازهٔ این عملیات را ندارد.')
    if role!='Admin' and a=='run':
        if not all(re.fullmatch(r'(?:show (?:version|clock|interfaces(?: status| trunk)?|ip interface brief|vlan brief|switch|power inline)|/system resource print|/interface print|display (?:version|interface brief))',l) for l in d['lines']):
            raise Stop('اجرای دستور دلخواه فقط برای مدیر ممکن است.')
    sensitive=a in {'xeCommit','wanSet','window','preferred','dual','linkWindows','iosStage','iosReload','imageEdit','notice','baseline','snmpRead','userSave','userDel','forget','checkpoint','rollback','exportConfig','notify','syslogSave','schedule','serialOpen','purgeImage','imageSave','unsave','policySave'} or (a=='run' and any(not re.match(r'^(?:show |ping |traceroute |display |/system resource print$|/interface print$)',c,re.I) or '|' in c for c in d['lines']))
    if sensitive:
        dual=bool(DB.get('dual'))
        if not d.get('authpw'):return dict(challenge=True,otp=bool(account.get('totp')),dual=dual)
        match(user,d['authpw'],d.get('authotp'))
        if dual:
            other=str(d.get('approver','')).strip().lower()
            if other==user or DB['people'].get(other,{}).get('role')!='Admin':raise Stop('مدیر دوم مستقل لازم است.')
            match(other,d.get('approval',''),d.get('approvalOTP',''))
            audit('approved-'+a,d,other)
            PERSON.approver=other
        else:PERSON.approver=''
    if a=='userSave' or a=='userDel':
        name=d['name'].strip().lower()
        if not re.fullmatch(r'[\w.@-]{2,48}',name) or name==user:raise Stop('نام کاربر دیگر را وارد کن.')
        if DB.get('dual') and DB['people'].get(name,{}).get('role')=='Admin' and (a=='userDel' or d.get('role')!='Admin') and sum(r['role']=='Admin' for r in DB['people'].values())<=2:raise Stop('حداقل دو مدیر لازم است.')
        if a=='userDel':DB['people'].pop(name,None)
        else:
            if d['role'] not in ['Admin','Operator','Read Only']:raise Stop('نقش معتبر نیست.')
            h=credential(d['newpw'])
            DB['people'][name]={'role':d['role'],'hash':h}
        for k,r in list(LOGINS.items()):
            if r['user']==name:release(k)
        persist();return {}
    if a=='who':
        return dict(name=user,role=role,otp=bool(account.get('totp')),people=[[u,x['role'],bool(x.get('totp'))] for u,x in DB['people'].items()] if role=='Admin' else [])
    return None

def metric(x,snap,ok=1):
    ts=int(time.time());rates=snap.get('rates',{})
    def num(k):
        v=first(r'(\d+)',str(snap.get(k,'')))
        return int(v) if v else None
    with SQL_LOCK,VAULT:
        VAULT.execute('INSERT INTO samples VALUES(?,?,?,?,?,?,?)',(x['id'],ts,ok,num('cpu'),num('ram'),snap.get('temperature',''),json.dumps(rates)))
        for p in snap.get('ports',[]):
            up=p['state'].lower() in ['connected','up','running']
            VAULT.execute('''INSERT INTO activity VALUES(?,?,?,?,?) ON CONFLICT(id,port) DO UPDATE SET first=CASE WHEN excluded.last-activity.last>600 THEN excluded.first ELSE activity.first END, seen=MAX(excluded.seen,activity.seen), last=excluded.last''',(x['id'],p['name'],ts,ts if up else 0,ts))
        VAULT.execute('delete from samples where id=? and t<?',(x['id'],ts-35*86400))
def metrics(id):
    now=int(time.time())
    start=int(datetime.datetime.now().replace(day=1,hour=0,minute=0,second=0,microsecond=0).timestamp())
    with SQL_LOCK:
        up,total=VAULT.execute('select sum(ok),count(*) from samples where id=? and t>=?',(id,start)).fetchone()
        unused=[v[0] for v in VAULT.execute('select port from activity where id=? and first<=? and seen<=? and last>?',(id,now-30*86400,now-30*86400,now-600))]
        rows=VAULT.execute('select t,cpu,ram,temp,rates,ok from samples where id=? order by rowid desc limit 480',(id,)).fetchall()
    return dict(rows=[[t,c,r,h,json.loads(b),o] for t,c,r,h,b,o in reversed(rows)],uptime=round(100*up/total,2) if total else None,count=total,unused=unused)
def shortport(x):
    for a,b in [('TwentyFiveGigE','Twe'),('TenGigabitEthernet','Te'),('GigabitEthernet','Gi'),('FastEthernet','Fa'),('Port-channel','Po'),('Ethernet','Et'),('HundredGigE','Hu')]:
        if x.startswith(a):return b+x[len(a):]
    return x
def moredata(snapshot,raw):
    rates={};env=raw.get('env','')
    for section in re.split(r'(?m)(?=^\S+ is (?:up|down|administratively))',raw.get('rate','')):
        if not section.strip():continue
        incoming=first(r'input rate\s+(\d+)',section);out=first(r'output rate\s+(\d+)',section)
        if incoming and out:rates[shortport(section.split()[0])]=[int(incoming),int(out)]
    stp={shortport(n) for n in re.findall(r'(?mi)^\s*(\S+)\s+\S+\s+(?:BLK|BKN|DISCARDING)\b',raw.get('stp',''))}
    group={shortport(n) for n in re.findall(r'([\w/.-]+)\(P\)',raw.get('group',''))}
    for p in snapshot['ports']:
        p.update(blocked=p['name'] in stp,bundle=p['name'] in group)
    snapshot.update(rates=rates,environment=env[:5000],temperature=first(r'(?:temperature[^:\n]*:\s*|temperature\s+)(\d+(?:\.\d+)?\s*(?:Celsius|C)?)',env))
    return doctor.enrich(snapshot,raw)
SHOW.update(rate='interfaces | include line protocol|input rate|output rate|CRC',env='environment all',stp='spanning-tree | include BLK|BKN',group='etherchannel summary')
brands={
 'MikroTik':dict(version='/system resource print',ports='/interface print terse without-paging',config='/export',rates='/interface monitor-traffic [find] once',health='/system health print'),
 'Aruba CX':dict(version='show version',ports='show interface brief',config='show running-config',health='show system resource-utilization',env='show environment temperature',vlan='show vlan',poe='show power-over-ethernet brief',stack='show vsf'),
 'HP Comware':dict(version='display version',ports='display interface brief',config='display current-configuration',health='display cpu-usage',ram='display memory',env='display environment',vlan='display vlan brief',stack='display irf')
}
brands['MikroTik'].update(addresses='/ip arp print terse without-paging',hosts='/interface bridge host print terse without-paging',peers='/ip neighbor print terse without-paging')
brands['Aruba CX'].update(addresses='show arp',hosts='show mac-address-table',peers='show lldp neighbor-info detail')
brands['HP Comware'].update(addresses='display arp',hosts='display mac-address',peers='display lldp neighbor-information verbose')
def foreign(v,raw):
    sn=parse(raw)
    text=raw.get('version','')+'\n'+raw.get('health','')
    sn.update(uptime=first(r'uptime\s*(?:is|:)\s*(.+)',text),cpu=first(r'(?:cpu-load:|CPU utilization\s*:?|CPU usage[: ])\s*(\d+%)',text),version=first(r'version\s*[: ]\s*(\S+)',text) or text[:85],environment=raw.get('env','') or raw.get('health',''),raw=text[:2000])
    if v=='MikroTik':
        def units(tag):
            m=re.search(tag+r'-memory:\s*([\d.]+)\s*([KMG]?)',text,re.I)
            return float(m[1])*1024**(' KMG'.index(m[2].upper() or ' ')) if m else 0
        if units('total'):sn['ram']=str(round(100*(1-units('free')/units('total'))))+'%'
    for row in raw.get('ports','').splitlines():
        if v=='MikroTik':
            name=first(r'\bname="?([^"\s]+)',row)
            if not name:continue
            state='up' if 'R' in row.split('name=')[0] else 'down'
        else:
            parts=row.split()
            if len(parts)<2 or not re.match(r'^(?:\d+/|(?:GE|XGE|BAGG|Ten-GigabitEthernet|GigabitEthernet)\d)',parts[0],re.I):continue
            name=parts[0];state='up' if 'up' in row.lower().split() else 'down'
        sn['ports'].append(dict(name=name,label='',state=state,vlan='—',duplex='—',speed='—'))
    return sn
def collect(x,s):
    vendor=x.get('vendor','Cisco IOS')
    if vendor in brands:
        raw={k:execute(s,c,allow=True) for k,c in brands[vendor].items() if k not in ('config','rates')}
        sn=connect4.enrich(vendor,raw,foreign(vendor,raw))
    else:
        raw={k:execute(s,'show '+cmd,allow=True) for k,cmd in SHOW.items()}
        sn=moredata(parse(raw),raw)
    if not any(raw.values()):raise Stop('خروجی قابل استفاده دریافت نشد.')
    return sn
def worker():
    while not DONE.wait(3):
        with LOCK:
            ids=list(DB['dev'])
            daily_report()
            enterprise.tick(sys.modules[__name__])
        for id in ids:
            if DONE.is_set():return
            with LOCK:
                x=DB['dev'].get(id)
                if id in ACTIVE_TRANSFERS or not x or 'cred' not in x or time.time()<x.get('retry',0):continue
                due=x.get('period') and time.time()-x.get('lastBackup',0)>=86400*x['period']
                monitor=x.get('watch') and time.time()-x.get('checked',0)>=90
                if not(monitor or due):continue
                task={**x,**x['cred']}
            s=None
            try:
                s=connect(task)
                if monitor:sn=collect(task,s)
                with LOCK:
                    if id in ACTIVE_TRANSFERS or DB['dev'].get(id) is not x or not x.get('cred') or x.get('fp')!=task['fp']:continue
                    if monitor:
                        examine(x,sn);dropped(x,sn['ports']);metric(x,sn);x.update(snap=sn,at=sn['at'],checked=time.time())
                    if due:backup(x,s)
                    if x.get('health')!='ok':record(id,'پایش','اتصال برقرار شد.',x.get('health')=='fault')
                    x.update(lastCheck=stamp(),health='ok',retry=0,failures=0);persist()
            except Exception as exc:
                with LOCK:
                    if id in ACTIVE_TRANSFERS or DB['dev'].get(id) is not x or x.get('cred')!=task.get('cred') or x.get('fp')!=task['fp']:continue
                    retry_policy(x,exc)
                    if monitor:metric(x,{},0)
                    x['cause']='خطای ورود SSH' if isinstance(exc,paramiko.AuthenticationException) else 'پاسخ یا هویت دستگاه تأیید نشد' if isinstance(exc,Stop) else 'مهلت پاسخ تمام شد' if isinstance(exc,TimeoutError) else 'ارتباط یا دریافت داده ناموفق بود'
                    if x.get('health')!='fault':record(id,'هشدار',x['cause'],True)
                    x.update(health='fault',lastCheck=stamp());persist()
            finally:
                if s:s['tr'].close()

def sender():
    while not DONE.is_set():
        try:msg=ALERTS.get(timeout=2)
        except queue.Empty:continue
        with LOCK:cfg=DB['alerts'].copy()
        for kind in ('mail','telegram'):
            if not cfg.get(kind):continue
            try:
                if kind=='mail':
                    m=EmailMessage();m['From']=cfg['sender'];m['To']=cfg['to'];m['Subject']='NetManager Pro • هشدار';m.set_content(msg)
                    with smtplib.SMTP_SSL(cfg['smtp'],int(cfg['port']),context=ssl.create_default_context(),timeout=12) as client:
                        client.login(cfg['sender'],cfg['pass']);client.send_message(m)
                else:
                    if not re.fullmatch(r'[\d]+:[\w-]+',cfg['bot']):raise ValueError()
                    body=urllib.parse.urlencode(dict(chat_id=cfg['chat'],text=msg)).encode()
                    with urllib.request.urlopen('https://api.telegram.org/bot'+cfg['bot']+'/sendMessage',body,timeout=12) as r:r.read(4096)
                audit('alert-'+kind,{},'sent')
            except Exception:audit('alert-'+kind,{},'failed')
def logger():
    while not DONE.wait(2):
        cfg=DB['syslog'].copy()
        if not cfg.get('enabled'):continue
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.bind((cfg['bind'],int(cfg['port'])));sock.settimeout(1)
                while DB['syslog']==cfg and not DONE.is_set():
                    try:b,addr=sock.recvfrom(4096)
                    except socket.timeout:continue
                    if addr[0] not in cfg['allow']:continue
                    text=hide(b.decode('utf8','replace'))[:1200]
                    with SQL_LOCK,VAULT:
                        VAULT.execute('insert into messages values(?,?,?)',(int(time.time()),addr[0],text))
                        VAULT.execute('delete from messages where rowid<=(select max(rowid) from messages)-5000')
        except OSError:
            with LOCK:
                DB['syslog']['enabled']=False;record('syslog','خطا','امکان اتصال گیرنده به آدرس و پورت انتخابی وجود ندارد.',True)
def document(d):
    doc=docx.Document()
    def para(t,heading=False):
        p=doc.add_heading(t,level=1) if heading else doc.add_paragraph(t)
        p._p.get_or_add_pPr().append(OxmlElement('w:bidi'))
    para('NetManager Pro 4.0 Enterprise',True)
    para('گزارش تجهیزات شبکه   •   '+stamp())
    for item in d['tables'][:20]:
        para(item['name'],True)
        rows=item['rows'][:1001]
        if not rows:continue
        tab=doc.add_table(rows=0,cols=len(rows[0]));tab.style='Table Grid'
        tab._tbl.tblPr.append(OxmlElement('w:bidiVisual'))
        for i,row in enumerate(rows):
            cells=tab.add_row().cells
            for cell,val in zip(cells,row):
                cell.text=re.sub(r'[\x00-\x08\x0b-\x1f]','',str(val))[:2000]
                p=cell.paragraphs[0];p._p.get_or_add_pPr().append(OxmlElement('w:bidi'))
                for r in p.runs:
                    r.font.name='Tahoma';r.font.size=Pt(9);r.bold=not i
    out=io.BytesIO();doc.save(out)
    return dict(file=base64.b64encode(out.getvalue()).decode())
def diagnostics(a,d):
    host=target({'host':d['target'],'port':22})[0]
    if a=='dns':
        try:return dict(text='\n'.join(sorted({r[4][0] for r in socket.getaddrinfo(host,None)})))
        except OSError:raise Stop('نام میزبان حل نشد.')
    program='ping.exe' if a=='ping' else 'tracert.exe'
    args=['-n','4','-w','1200'] if a=='ping' else ['-d','-h','15','-w','500']
    try:out=subprocess.run([str(Path(os.environ['SystemRoot'])/'System32'/program),*args,host],capture_output=True,timeout=32,creationflags=subprocess.CREATE_NO_WINDOW).stdout
    except subprocess.TimeoutExpired as e:out=e.stdout or b''
    return dict(text=out.decode('oem','replace'))
def analysis(text):
    findings=[];explained=[]
    for rule in DB['policies'].get('rules',[]):
        if not rule or rule[0] not in '+-':continue
        found=any(line.strip().startswith(rule[1:].strip()) for line in text.splitlines())
        if found!=(rule[0]=='+'):findings.append('عدم تطابق با سیاست  '+rule)
    for rx,msg in [
        (r'(?mi)^ip http server\s*$','مدیریت HTTP بدون رمزگذاری فعال است. پس از بررسی وابستگی‌ها HTTPS یا SSH را انتخاب کن.'),
        (r'(?mi)^\s*transport input (?:.*telnet|all)','ورود ناامن ممکن است مجاز باشد. پس از آزمون دسترسی از SSH استفاده کن.'),
        (r'(?mi)^.*(?:duplex.mismatch|half-duplex).*','تنظیمات سرعت و Duplex دو طرف را با هم مقایسه کن.'),
        (r'(?mi)native.vlan.mismatch','شناسهٔ شبکهٔ بدون برچسب در دو انتهای ترانک یکسان نیست.'),
        (r'(?mi)err-disabled','پورت به‌دلیل یک رخداد حفاظتی بسته شده است. دلیل رخداد را پیش از بازکردن پورت برطرف کن.'),
        (r'(?mi)administratively down','رابط از طریق پیکربندی غیرفعال شده است.'),
        (r'(?mi)^.*(?:invalid input|incomplete command).*','مود فعلی، پارامترها و پشتیبانی نسخه را بررسی کن.'),
        (r'(?mi)^.*(?:power.denied|pwr_deny).*','نیاز مصرف‌کننده را با بودجهٔ برق باقی‌مانده مقایسه کن.'),
        (r'(?mi)request timed out|unreachable|success rate is 0','پاسخ نرسیده است. دروازه، مسیر برگشت و ACL را به ترتیب بررسی کن.'),
        (r'(?mi)^.*\bpassword 0\b','یک رمز بدون حفاظت در پیکربندی دیده می‌شود. تعویض و حفاظت آن را برنامه‌ریزی کن.')]:
        if re.search(rx,text):findings.append(msg)
    patterns=[('interface ','انتخاب رابط'),('switchport access vlan','عضویت پورت در شبکهٔ داده'),('switchport mode trunk','حمل چند شبکه روی لینک'),('ip route','مسیر ایستا'),('ip address','آدرس و ماسک رابط'),('no shutdown','فعال کردن اداری رابط'),('shutdown','غیرفعال کردن رابط'),('router ospf','ورود به مسیریابی پویا'),('hostname','نام دستگاه'),('vlan ','ساخت یا انتخاب شبکه'),('ip access-list','فهرست کنترل دسترسی'),('line vty','خطوط مدیریت راه دور'),('connected','اتصال فعال است'),('notconnect','لینک فیزیکی برقرار نیست'),('down down','لینک و پروتکل پایین‌اند'),('up up','لینک و پروتکل فعال‌اند'),('via ','گام بعدی مسیر'),('full/','همسایگی کامل OSPF')]
    for l in hide(text).splitlines()[:1200]:
        low=' '.join(l.lower().split())
        meaning=next((msg for tag,msg in patterns if low.startswith(tag) or ' '+tag in low),'')
        if meaning:explained.append([l[:160],meaning])
    return dict(findings=findings,lines=explained[:150])
def info2(d,key):
    a=d['action']
    result=care_api(d)
    if result is not None:return result
    if a=='registry':
        return dict(dual=DB.get('dual',False),preferred=DB.get('preferred',{}),data=DB['registry'],positions=DB['positions'],rules=DB['policies'].get('rules',[]),dash=DB['dash'].get(PERSON.user,[]),syslog=DB['syslog'],alerts={k:v for k,v in DB['alerts'].items() if k not in ('pass','bot')},images=list(DB['images'].values()))
    if a=='dash':
        DB['dash'][PERSON.user]=d['selection'];persist();return {}
    if a=='topology':
        return dict(nodes=[dict(id=x['id'],name=x['name'],health=x.get('health'),site=x.get('site',''),rates=x.get('snap',{}).get('rates',{}),ports=[[p['name'],p['state']] for p in x.get('snap',{}).get('ports',[])],nodes=x.get('snap',{}).get('nodes',[])) for x in DB['dev'].values()])
    if a=='mapSave':
        if not isinstance(d['pos'],dict) or not all(isinstance(v,list) and len(v)==2 and all(isinstance(n,(float,int)) and 0<=n<=100 for n in v) for v in d['pos'].values()):raise Stop('مختصات نامعتبر است.')
        DB['positions']=d['pos'];persist();return {}
    if a=='newitem' or a=='delitem':
        group=d['group']
        if group not in ('asset','cable','rack','ip','subnet'):raise Stop('نوع معتبر نیست.')
        ls=DB['registry'].setdefault(group,{})
        uid=d.get('uid') or secrets.token_hex(8)
        if a=='delitem':ls.pop(uid,None)
        else:
            values=[str(v).strip()[:140] for v in d['values']]
            if not values[0]:raise Stop('کادر اول لازم است.')
            if group=='ip':values[0]=str(ipaddress.IPv4Address(values[0]))
            if group=='subnet':values[0]=str(ipaddress.IPv4Network(values[0],strict=False))
            if group in ('ip','subnet','asset') and any(v[0]==values[0] and k!=uid for k,v in ls.items()):raise Stop('این شناسه تکراری است.')
            if group=='rack':
                start,height=int(values[1]),int(values[2])
                if start<1 or height<1 or start+height>43:raise Stop('محل یا ارتفاع خارج از محدودهٔ ۴۲ یونیت است.')
                for k,v in ls.items():
                    if v[0]==values[0] and uid!=k and max(start,int(v[1]))<min(start+height,int(v[1])+int(v[2])):raise Stop('این محل رک اشغال است.')
            ls[uid]=values
        persist();return {}
    if a=='metrics':return metrics(d['id'])
    if a=='tabs':return dict(tabs=[dict(sid=t['sid'],id=t['id'],prompt=t['prompt']) for t in SESS.values() if t['owner']==key])
    if a=='word':return document(d)
    if a in ('dns','trace','ping'):return diagnostics(a,d)
    if a=='policySave':
        DB['policies']['rules']=[l.strip() for l in d['rules'].splitlines()[:100] if l.strip()]
        persist();return {}
    if a=='analyze':return analysis(d['text'][:250000])
    if a=='messages':
        with SQL_LOCK:
            return dict(lines=VAULT.execute('select * from messages order by rowid desc limit 200').fetchall(),audit=VAULT.execute('select * from log order by rowid desc limit 500').fetchall() if DB['people'][PERSON.user]['role']=='Admin' else [])
    if a=='syslogSave':
        cfg=d['cfg']
        if cfg['enabled']:
            cfg['bind']=str(ipaddress.IPv4Address(cfg['bind']))
            if not 1<=int(cfg['port'])<=65535 or not cfg['allow']:raise Stop('آدرس فرستنده و پورت را وارد کن.')
            cfg['allow']=[str(ipaddress.IPv4Address(ip)) for ip in cfg['allow']]
        DB['syslog']=cfg;persist();return {}
    if a=='notify':
        cfg=d['cfg']
        for k in ('pass','bot'):
            if not cfg.get(k):cfg[k]=DB['alerts'].get(k,'')
        if cfg['mail'] and (not cfg['pass'] or not cfg['sender'] or not cfg['to'] or not cfg['smtp']):raise Stop('تنظیمات ایمیل را کامل کن.')
        if cfg['telegram'] and (not cfg['chat'] or not cfg['bot']):raise Stop('توکن و مقصد تلگرام لازم است.')
        DB['alerts']=cfg;persist();return {}
    if a=='iosProgress':
        job=ACTIVE_TRANSFERS.get(d.get('id'))
        return job.get('report',{}) if job and job['owner']==key else {}
    if a=='imageCheck':
        uid=d['uid']
        u=DB['images'].get(uid)
        if not u:raise Stop('فایل یافت نشد.')
        path=HOME/(uid+'.img')
        if not path.is_file() or path.stat().st_size!=u['size']:raise Stop('فایل موجود نیست یا حجم تغییر کرده است.')
        with path.open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=u['sha']:raise Stop('هش ثبت‌شده با محتوای فایل متفاوت است.')
        return {}
    if a in ('imageEdit','purgeImage') and any(d.get('uid') in (v.get('iosPending',{}).get('uid'),v.get('window',{}).get('uid')) for v in DB['dev'].values()):raise Stop('فایل در انتظار بررسی ارتقا است.')
    if a in ('imageSave','imageEdit'):
        version=d.get('version','').strip()
        models=', '.join(dict.fromkeys(v.strip() for v in re.split('[,،]',d.get('models','')) if v.strip()))
        if not version or not models or len(version)>100 or len(models)>2000:raise Stop('مدل و نسخهٔ دقیق لازم است.')
        if a=='imageEdit':
            u=DB['images'].get(d['uid'])
            if not u:raise Stop('فایل یافت نشد.')
            u.update(models=models,version=version);persist();return {}
    if a=='imageSave':
        if any(b['sha']==d['digest'].lower() for b in DB['images'].values()):raise Stop('این فایل قبلاً ثبت شده است. فهرست مدل‌ها را ویرایش کن.')
        name=Path(d['file']).name
        if not name or Path(name).suffix.lower() not in ('.bin','.swi','.tar','.ipe','.npk') or not 1<=int(d['size'])<=3200000000 or not re.fullmatch('[a-fA-F0-9]{64}',d['digest']):raise Stop('پسوند، حجم یا هش پرونده معتبر نیست.')
        if int(d['size'])+200000000>shutil.disk_usage(HOME).free:raise Stop('فضای کافی نیست.')
        uid=secrets.token_hex(14)
        old=LOGINS[key].pop('transfer',None)
        if old:(HOME/(old['uid']+'.part')).unlink(missing_ok=True)
        LOGINS[key]['transfer']=dict(uid=uid,name=name,sha=d['digest'].lower(),size=int(d['size']),version=version,models=models,date=stamp())
        (HOME/(uid+'.part')).touch(exist_ok=False)
        return dict(uid=uid)
    if a in ('imageEnd','imageChunk'):
        u=LOGINS[key].get('transfer')
        if not u or d['uid']!=u['uid']:raise Stop('نشست انتقال پایان یافته است.')
        path=HOME/(u['uid']+'.part')
        if a=='imageChunk':
            b=base64.b64decode(d['data'],validate=True)
            if path.stat().st_size!=d['offset'] or d['offset']+len(b)>u['size']:raise Stop('ترتیب یا اندازه صحیح نیست.')
            with path.open('ab') as out:out.write(b)
            return {}
        with path.open('rb') as f:val=hashlib.file_digest(f,'sha256').hexdigest()
        del LOGINS[key]['transfer']
        if val!=u['sha'] or path.stat().st_size!=u['size']:
            path.unlink();raise Stop('هش رسمی با فایل یکسان نیست. فایل ثبت نشد.')
        if any(b['sha']==val for b in DB['images'].values()):
            path.unlink();raise Stop('فایل تکراری است.')
        path.replace(path.with_suffix('.img'));DB['images'][u['uid']]=u;persist();return {}
    if a in ('imageRead','purgeImage'):
        uid=d['uid']
        if uid not in DB['images']:raise Stop('فایل یافت نشد.')
        path=HOME/(uid+'.img')
        if a=='imageRead':
            with path.open('rb') as f:
                f.seek(int(d['offset']))
                return dict(data=base64.b64encode(f.read(1048576)).decode())
        path.unlink(missing_ok=True);del DB['images'][uid];persist();return {}
    return None

def save_pair(x,live,saved):
    backups=[]
    for kind,cfg in [('startup',saved),('running',live)]:
        k=secrets.token_hex(10)
        file=HOME/(k+'.bin')
        file.write_bytes(protect(cfg.encode()))
        if protect(file.read_bytes(),True)!=cfg.encode():raise Stop('بررسی بکاپ شکست خورد.')
        backups.insert(0,dict(uid=k,date=stamp()+' · '+kind,size=len(cfg.encode())))
    x.setdefault('copies',[])[:0]=backups
    record(x['id'],'پشتیبان پیش از ارتقا','نسخه‌های فعال و شروع به کار ذخیره و بازخوانی شدند.')

def upgrade_request(d,key):
    a=d['action']
    x=devinfo(d)
    s=shell(d)
    if x.get('vendor','Cisco IOS')!='Cisco IOS' or not s.get('fp') or x.get('fp')!=s['fp']:
        raise Stop('هویت یا نوع سیستم‌عامل دستگاه تأیید نشد.')
    if any(t is not s and t['id']==x['id'] for t in SESS.values()):
        raise Stop('ابتدا نشست‌های دیگر همین دستگاه را ببند.')
    uid=d['uid']
    b=DB['images'].get(uid)
    if not b:raise Stop('فایل مخزن پیدا نشد.')
    path=HOME/(uid+'.img')
    def unlocked(fn):
        global SESSION
        SESSION=None
        LOCK.release()
        try:value=fn()
        finally:
            LOCK.acquire()
            SESSION=s
        if key not in LOGINS or SESS.get(s['sid']) is not s or DB['people'].get(PERSON.user,{}).get('role')!='Admin' or DONE.is_set():
            raise Stop('نشست مدیریت پایان یافت. ادامه متوقف شد.')
        return value
    def run(cmd):
        if cmd.startswith('verify ') and a=='iosStage':
            ACTIVE_TRANSFERS[x['id']]['report']=dict(step='verify')
            return unlocked(lambda:execute(s,cmd,240))
        return execute(s,cmd,240 if cmd.startswith('verify ') else 45)
    def save(live,saved):save_pair(x,live,saved)
    try:
        if a in ('xePlan','xeCommit'):
            with path.open('rb') as stream:
                if hashlib.file_digest(stream,'sha256').hexdigest()!=b['sha']:raise Stop('هش مخزن معتبر نیست.')
            return xe4.handle(sys.modules[__name__],x,s,b,d,run)
        if a=='iosStatus':
            model,current,active=upgrade2960.identity(run)
            ok=(model==x.get('iosPending',{}).get('model') and active==b['name'] and
                upgrade2960.version(current)==upgrade2960.version(b['version']) and
                x.get('iosPending',{}).get('sha')==b['sha'])
            if ok:
                before=x['iosPending'].get('before',{})
                x.pop('iosPending',None)
                try:grab(x,s);after=enterprise.health(x)
                except Exception:after={'version':current,'at':stamp(),'issues':'پایش کامل نشد'}
                x.setdefault('upgradeLog',[]).insert(0,dict(at=stamp(),before=before,after=after,file=b['name'],user=PERSON.user))
                x.pop('window',None)
                record(x['id'],'تأیید IOS',model+' · '+current)
            return dict(model=model,current=current,active=active,ok=ok)
        info2(dict(action='imageCheck',uid=uid),key)
        if a=='iosPlan':
            plan=upgrade2960.preflight(run,b)
            upgrade2960.pair(run)
            ticket=secrets.token_urlsafe(24)
            s['upgrade']=(ticket,uid,plan,time.monotonic())
            return dict(ticket=ticket,plan=plan)
        if d.get('confirm')!=x['host']:raise Stop('آدرس مقصد یکسان نیست.')
        if a=='iosStage':
            item=s.pop('upgrade',None)
            if not item or item[0]!=d.get('ticket') or item[1]!=uid or time.monotonic()-item[3]>240:
                raise Stop('بررسی اولیه را دوباره اجرا کن.')
            plan=item[2]
            if x.get('window') and (x['window']['uid']!=uid or time.time()<x['window']['time']):raise Stop('زمان یا بستهٔ رزرو با درخواست متفاوت است.')
            record(x['id'],'آغاز ارتقای IOS',b['name'])
            job=dict(owner=key,uid=uid,report=dict(step='backup'))
            ACTIVE_TRANSFERS[x['id']]=job
            def upload(session,file,name,size):
                started=time.monotonic()
                def progress(filename,total,sent):
                    rate=sent/max(.01,time.monotonic()-started)
                    job['report']=dict(step='upload',percent=int(100*sent/max(1,total)),speed=int(rate),eta=round((total-sent)/rate) if rate else None)
                s['progress']=progress
                try:unlocked(lambda:upgrade2960.transfer(session,file,name,size))
                finally:s.pop('progress',None)
            try:upgrade2960.stage(run,s,path,b,plan,save,upload=upload)
            finally:ACTIVE_TRANSFERS.pop(x['id'],None)
            x['iosPending']=dict(before=enterprise.health(x),model=plan['model'],sha=b['sha'],name=b['name'],active=plan['active'],fp=s['fp'],uid=uid)
            record(x['id'],'بوت آماده است',b['name']+' · مسیر قبلی '+plan['active'])
            return dict(ready=True)
        if a=='iosReload':
            pending=x.get('iosPending',{})
            if pending.get('uid')!=uid or pending.get('fp')!=s['fp'] or pending.get('sha')!=b['sha'] or d.get('phrase')!='RELOAD '+x['host']:
                raise Stop('تأیید جداگانهٔ راه‌اندازی مجدد لازم است.')
            plan=upgrade2960.preflight(run,b,True)
            if pending['model']!=plan['model'] or pending['active']!=plan['active']:raise Stop('هویت دستگاه یا مسیر قبلی تغییر کرده است.')
            upgrade2960.pair(run)
            upgrade2960.verify(run,path,b)
            record(x['id'],'درخواست راه‌اندازی مجدد',b['name'])
            upgrade2960.reboot(s['ch'])
            close()
            return dict(closed=True,requested=True)
        raise Stop('عملیات ارتقا معتبر نیست.')
    except Exception as exc:
        msg=str(exc) if isinstance(exc,(Stop,upgrade2960.Refused)) else 'ارتباط، انتقال SCP یا ذخیرهٔ فایل کامل نشد.'
        if a in ('iosStage','iosReload'):
            msg+=' وضعیت فلش و show boot را بررسی کن. موفقیت ارتقا تأیید نشده است.'
            record(x['id'],'توقف ارتقا',msg)
        close()
        return dict(error=msg,closed=True)
    finally:s['last']=time.monotonic()

def process(d,key):
    global SESSION,CURRENT_COM
    expire_all();PERSON.user='guest'
    a=d['action']
    result='ok'
    try:
        answer=auth(d,key)
        if answer is not None:
            if answer.get('challenge'):result='تأیید دوم لازم است'
            return answer
        if a.startswith('serial'):
            if CURRENT_COM and CURRENT_COM!=key:raise Stop('کنسول در اختیار یک نشست دیگر است.')
            CURRENT_COM=key
        if ACTIVE_TRANSFERS:
            if a in ('imageEdit','purgeImage') and any(v['uid']==d.get('uid') for v in ACTIVE_TRANSFERS.values()):
                raise Stop('بسته در حال انتقال است.')
            if a in ('login','saveDev') and devkey(d) in ACTIVE_TRANSFERS:raise Stop('انتقال دستگاه تمام نشده است.')
            if a in ('inventoryCheck','window','run','close','checkpoint','rollback','refresh','backup','forget','schedule','unsave','iosStage','iosReload','iosPlan','iosStatus','xePlan','xeCommit') and (d.get('id') in ACTIVE_TRANSFERS or SESS.get(d.get('sid'),{}).get('id') in ACTIVE_TRANSFERS):
                raise Stop('تا پایان انتقال روی این دستگاه صبر کن.')
        if a=='bridge4':return dict(connect4.status)
        answer=ops4.request(sys.modules[__name__],d)
        if answer is not None:return answer
        answer=enterprise.request(sys.modules[__name__],d,key)
        if answer is not None:return answer
        answer=info2(d,key)
        if answer is not None:return answer
        session=SESS.get(d.get('sid'))
        if session and session['owner']!=key:raise Stop('شناسهٔ نشست معتبر نیست.')
        SESSION=None if a in ('login','probe') else session
        if a=='inventoryCheck':
            return enterprise.inventory(sys.modules[__name__],d)
        if a in ('xePlan','xeCommit','iosPlan','iosStage','iosReload','iosStatus'):return upgrade_request(d,key)
        if a=='saveDev':
            tag=d.get('vendor','Cisco IOS')
            if tag not in ipver:raise Stop('نوع دستگاه معتبر نیست.')
            x=DB['dev'].get(devkey(d))
            if x and x.get('vendor','Cisco IOS')!=tag:
                if any(c['id']==x['id'] for c in SESS.values()):raise Stop('پیش از تغییر برند، نشست دستگاه را ببند.')
                x.pop('cred',None);x.update(period=0,watch=False);x.pop('snap',None)
        if a=='login' and sum(1 for c in SESS.values() if c['owner']==key)>=8:raise Stop('حداکثر هشت نشست هم‌زمان.')
        if a=='forget' and any(c['id']==d.get('id') for c in SESS.values()):raise Stop('ابتدا همهٔ نشست‌های دستگاه را ببند.')
        if a=='login' and DB['people'][PERSON.user]['role']!='Admin':
            known=DB['dev'].get(devkey(d))
            if not known or not known.get('fp') or known['fp']!=d['fp'] or known.get('user')!=d['user'].strip():raise Stop('اپراتور باید دستگاه و حساب تأییدشدهٔ مدیر را انتخاب کند.')
        if a=='login':d['vendor']=DB['dev'].get(devkey(d),{}).get('vendor','Cisco IOS')
        if a in ('checkpoint','rollback') and devinfo(d).get('vendor','Cisco IOS')!='Cisco IOS':raise Stop('بازگشت خودکار مخصوص سیسکو است.')
        reply=pro(d)
        if a=='demo':
            reply.update(temperature='39 C',environment='System Temperature: 39 C\nFan 1: OK\nPower Supply A: OK',rates={'Gi1/0/1':[65000,124000]})
            reply['ports'][5]['blocked']=True;reply['ports'][6]['bundle']=True
        if a=='saveDev':
            DB['dev'][reply['id']]['vendor']=tag;persist()
        if a=='login':
            SESSION['owner']=key;SESS[SESSION['sid']]=SESSION
        if reply.get('error'):result='error'
        return reply
    except Exception as e:
        result=type(e).__name__
        raise
    finally:
        if 'session' in locals() and session and SESSION is None and a not in ('login','probe'):SESS.pop(session['sid'],None)
        SESSION=None
        if not COM:CURRENT_COM=''
        if a not in ('noc4','state','localResult','iosProgress','welcome','heartbeat','idle','serialRead','metrics','messages','tabs','snapshot','topology','registry'):audit(a,d,result)

class Agent(win32serviceutil.ServiceFramework):
    _svc_name_='NetManagerPro2'
    _svc_display_name_='NetManager Pro 4.0 Enterprise'
    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        DONE.set()
    def SvcDoRun(self):
        try:serve(Path(os.environ['ProgramData'])/'NetManagerPro2')
        except Exception as e:
            servicemanager.LogErrorMsg('NetManager Pro: '+str(e)[:180])
            raise
def serve(root):
    global srv
    setup_store(root/'Private')
    connect4.start(sys.modules[__name__])
    with Server(('127.0.0.1',0),Handler) as srv:
        srv.addr='127.0.0.1:'+str(srv.server_port)
        srv.timeout=.5
        (root/'Public'/'port.txt').write_text(str(srv.server_port),encoding='ascii')
        for action in (worker,sender,logger):threading.Thread(target=action,daemon=True).start()
        while not DONE.is_set():
            srv.handle_request()
            if LOCK.acquire(False):
                try:expire_all()
                finally:LOCK.release()
        for k in list(LOGINS):release(k)
        (root/'Public'/'port.txt').unlink(missing_ok=True)
        if COM:COM.close()
async def check_snmp_runtime():
    from pysnmp.hlapi.v3arch.asyncio import SnmpEngine,UsmUserData,USM_AUTH_HMAC192_SHA256,USM_PRIV_CFB128_AES
    engine=SnmpEngine()
    try:
        UsmUserData('lab','demoAuthOnly','demoPrivacyOnly',authProtocol=USM_AUTH_HMAC192_SHA256,privProtocol=USM_PRIV_CFB128_AES)
    finally:engine.close_dispatcher()

def selftest():
    asyncio.run(check_snmp_runtime())
    with tempfile.TemporaryDirectory() as tmp:
        setup_store(Path(tmp))
        assert protect(protect(b'test'),True)==b'test'
        (HOME/'first.txt').write_text('123456')
        ans=process(dict(action='register',account='test',pw='test+LAB-Account',pin='123456'),'')
        key=ans['token']
        assert len(process(dict(action='demo'),key)['ports'])==24
        assert 'NetManager Pro 4.0 Enterprise' in (ROOT/'Assistant.html').read_text(encoding='utf8')
        assert len(process(dict(action='otpStart'),key)['qr'])>100
        assert process(dict(action='word',tables=[dict(name='test',rows=[['OK']])]),key)['file']
        assert process(dict(action='excel',tables=[dict(name='test',rows=[['OK']])]),key)['file']
        assert process(dict(action='logout'),key)['closed']
        VAULT.close()
if __name__=='__main__':
    if '--self-test' in sys.argv:selftest()
    else:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(Agent)
        servicemanager.StartServiceCtrlDispatcher()
