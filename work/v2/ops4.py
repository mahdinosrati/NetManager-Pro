"""Bounded device history and auditable change requests."""
import ipaddress,io,base64
from collections import defaultdict
import qrcode

def capture(x,s):
    ports={p['name']:[p.get(k,'') for k in ('state','vlan','speed','label')] for p in s.get('ports',[])}
    row=dict(ports=ports,mac=[list(m[:4]) for m in s.get('mac',[])[:256]])
    hist=x.setdefault('timeline',[])
    if hist and all(hist[0][k]==v for k,v in row.items()):return
    hist.insert(0,dict(row,at=s['at']))
    del hist[16:]

def conflicts(dev):
    found=defaultdict(lambda:defaultdict(set))
    for x in dev.values():
        for mac,port,vlan,ips in x.get('snap',{}).get('mac',[]):
            for ip in ips.split(','):
                try:addr=ipaddress.ip_address(ip.strip())
                except ValueError:continue
                name=mac.lower().replace('.','').replace('-','').replace(':','')
                if len(name)!=12:continue
                found[x.get('site',''),str(vlan),str(addr)][name].add(x['name']+' '+port)
    return [[*k,', '.join(m),', '.join(sorted(set.union(*m.values())))] for k,m in found.items() if len(m)>1][:200]

def request(a,d):
    op=d['action']
    db=a.DB
    if op=='noc4':
        rows=a.health_board()
        for row in rows:
            x=db['dev'][row['id']]
            row['status']=x.get('health','')
            row['model']=x.get('model','')
        return dict(rows=rows,conflicts=conflicts(db['dev']))
    if op=='changes4':return dict(items=db.get('changes4',[]))
    if op=='decide4':
        item=next((v for v in db.get('changes4',[]) if v['code']==d['code']),None)
        if not item or item['state']!='pending' or item['owner']==a.PERSON.user:raise a.Stop('بررسی فقط توسط مدیر دیگر مجاز است.')
        if d['decision'] not in ('approved','rejected'):raise a.Stop('تصمیم نامعتبر')
        item.update(state=d['decision'],reviewer=a.PERSON.user,reviewed=a.stamp())
        a.record(item['device'],'بررسی درخواست',str(item['code'])+' '+item['state'])
        return {}
    if op not in ('timeline4','ticket4','qr4','asset4','saveAsset4'):return None
    x=db['dev'].get(d.get('id'))
    if not x:raise a.Stop('تجهیز را انتخاب کن.')
    if op in ('asset4','saveAsset4'):return asset(a,d,x)
    if op=='timeline4':return dict(rows=x.get('timeline',[]))
    if op=='qr4':
        out=io.BytesIO()
        qrcode.make(x['name'][:100]+' | '+x.get('model','')[:100]+' | '+x['id']).save(out,format='PNG')
        return dict(image=base64.b64encode(out.getvalue()).decode())
    reason=a.hide(d['reason'].strip())
    if not 5<=len(reason)<=500:raise a.Stop('شرح تغییر باید ۵ تا ۵۰۰ نویسه داشته باشد.')
    items=db.setdefault('changes4',[])
    if len(items)>=500:
        done=[i for i in items if i['state']!='pending']
        if not done:raise a.Stop('صف درخواست‌ها پر است.')
        items.remove(done[-1])
    db['serial4']=db.get('serial4',0)+1
    items.insert(0,dict(code=db['serial4'],owner=a.PERSON.user,device=x['id'],name=x['name'],reason=reason,state='pending',at=a.stamp()))
    a.record(x['id'],'درخواست تغییر',str(db['serial4']))
    return {}

def asset(a,d,x):
    import datetime
    current=x.setdefault('lifecycle',{})
    if d['action']=='asset4':return dict(data=current)
    changes={}
    for k in ('serial','buy','warranty','support','cost','stock'):
        v=d.get(k,'').strip()
        if len(v)>100:raise a.Stop('مقدار طولانی است.')
        if k in ('buy','warranty','support') and v:
            try:v=datetime.date.fromisoformat(v).isoformat()
            except ValueError:raise a.Stop('تاریخ نامعتبر است.')
        changes[k]=v
    if changes['buy'] and changes['warranty'] and changes['buy']>changes['warranty']:raise a.Stop('تاریخ گارانتی را بررسی کن.')
    if changes['cost'] and not changes['cost'].isdecimal():raise a.Stop('هزینه باید عدد صحیح باشد.')
    if current.get('revision',0)!=d['revision']:raise a.Stop('اطلاعات تغییر کرده است. دوباره باز کن.')
    current.update(changes,revision=d['revision']+1)
    note=a.hide(d.get('repair','').strip()[:500])
    if note:
        logs=current.setdefault('repairs',[])
        logs.insert(0,[a.stamp(),a.PERSON.user,note])
        del logs[50:]
    a.record(x['id'],'به‌روزرسانی دارایی',x['name'])
    return {}

def new_hosts(x,s):
    def hosts(snapshot):
        ports={p['name'] for p in snapshot.get('ports',[]) if str(p.get('vlan','')).isdigit()}
        return {(m.lower(),p) for m,p,v,ip in snapshot.get('mac',[]) if p in ports}
    if not x.get('snap',{}).get('mac'):return []
    return sorted(hosts(s)-hosts(x['snap']))
