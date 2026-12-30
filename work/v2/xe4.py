import re,json,time,secrets
import upgrade2960 as u

def plan(run,b,stop):
    def need(ok):
        if not ok:raise stop('شرایط C9300، نسخه، وضعیت اعضا، بوت، فایل یا فضای فلش تأیید نشد.')
    name=b['name']
    m=re.fullmatch(r'cat9k_iosxe\.(17\.\d\d\.\d\d)\.SPA\.bin',name)
    need(m and b['version']==m[1] and b['size']>100000000 and re.fullmatch('[a-f0-9]{64}',b['sha']))
    sw=run('show switch')
    members=re.findall(r'(?mi)^\s*(\*?)\s*(\d+)\s+(Active|Standby|Member)\s+.+?\s+Ready\s*$',sw)
    need(1<=len(members)<=8 and len(members)==len(re.findall(r'(?m)^\s*\*?\s*\d+\s+',sw)))
    need(sum(r=='Active' for _,_,r in members)==1 and sum(r=='Standby' for _,_,r in members)==int(len(members)>1))
    ids={i for _,i,_ in members}
    need(len(ids)==len(members) and ids<=set('12345678'))
    v=run('show version')
    rows=re.findall(r'(?m)^[ \t]*\*?[ \t]*(\d+)[ \t]+\d+[ \t]+(C9300-\S+)[ \t]+(17\.\d+\.\d+)[ \t]+CAT9K_IOSXE[ \t]+INSTALL[ \t]*$',v)
    need(len(rows)==len(ids) and {i for i,_,_ in rows}==ids and len(set(r[1:] for r in rows))==1)
    _,model,old=rows[0]
    need(model in [t.strip().upper() for t in re.split('[,،]',b['models'])])
    prev=list(map(int,old.split('.')));target=list(map(int,m[1].split('.')))
    need(prev[:2]==target[:2] and prev[2]<target[2])
    boot=run('show boot')
    paths=re.findall(r'(?im)^[ \t]*BOOT (?:variable|path-list)[ \t]*[:=][ \t]*(.+)$',boot)
    need(len(paths)>=len(ids) and all(re.fullmatch(r'flash:/?packages\.conf;?',p.strip()) for p in paths))
    need(not re.search(r'(?i)manual boot\s*[:=]\s*yes',boot))
    summary=run('show install summary')
    states=re.findall(r'(?m)^\s*IMG\s+(\S+)\s+',summary)
    need(states and all(z=='C' for z in states))
    for i in sorted(ids):
        flash='flash-'+i+':' if len(ids)>1 else 'flash:'
        files=run('dir '+flash)
        space=re.search(r'(\d+) bytes free',files)
        need(space and int(space[1])>=2*b['size'] and re.search(r'(?m)\s'+re.escape(name)+r'\s*$',files))
        output=run('verify /sha256 '+flash+name)
        need(re.findall(r'(?i)\b[a-f0-9]{64}\b',output.lower())==[b['sha']])
    return dict(model=model,members=sorted(ids),old=old,target=b['version'],name=name,sha=b['sha'],roles=members)

def handle(a,x,s,b,d,run):
    if x.get('iosPending') or x.get('window',{} ) and x['window'].get('auto'):raise a.Stop('ابتدا عملیات قبلی را بررسی کن.')
    if d['action']=='xePlan':
        p=plan(run,b,a.Stop)
        token=secrets.token_hex(16)
        s['xe']=(token,time.monotonic(),p)
        return dict(ticket=token,plan=p)
    ticket,at,p=s.pop('xe',('',0,{}))
    if not ticket or ticket!=d.get('ticket') or time.monotonic()-at>600 or d.get('confirm')!='RELOAD '+x['name']:
        raise a.Stop('تأیید یا زمان طرح معتبر نیست.')
    permit=a.HOME/'xe-approved.json'
    if not permit.exists() or json.loads(permit.read_text('utf-8-sig'))!={'device':x['id'],'sha':p['sha'],'members':p['members'],'model':p['model']}:
        raise a.Stop('مجوز محلی یک‌بارمصرف این تجهیز و هش وجود ندارد.')
    if p!=plan(run,b,a.Stop):raise a.Stop('وضعیت تغییر کرده است.')
    live,saved=u.pair(run)
    a.save_pair(x,live,saved)
    if s['ch'].recv_ready():raise a.Stop('نشست خروجی معوق دارد.')
    permit.unlink()
    a.record(x['id'],'IOS XE',p['name']+' · درخواست نصب و راه‌اندازی مجدد، نتیجه نیازمند بررسی است.')
    try:a.send(s['ch'],'install add file flash:'+p['name']+' activate commit prompt-level none')
    finally:
        a.SESS.pop(s['sid'],None)
        a.close()
    return dict(submitted=True,closed=True)
