"""Optional services configured only by the Windows host administrator."""
import os,ssl,json,time,hashlib,secrets,threading,http.server,html,ipaddress,base64,re,io
from pathlib import Path
import paramiko
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from contextlib import closing

status={}
def key(password,salt):
    if len(password)<20:raise ValueError('short password')
    return hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000,32)
def seal(password,raw):
    salt=os.urandom(16);iv=os.urandom(12)
    return b'NMP4'+salt+iv+AESGCM(key(password,salt)).encrypt(iv,raw,b'NMP4')
def unseal(password,data):
    if data[:4]!=b'NMP4':raise ValueError()
    return AESGCM(key(password,data[4:20])).decrypt(data[20:32],data[32:],b'NMP4')

def send(cfg,name,data):
    temp=name+'.'+secrets.token_hex(6)+'.part'
    if 'folder' in cfg:
        root=Path(cfg['folder'])
        if not root.is_absolute():raise ValueError()
        p=root/temp
        with p.open('xb') as f:f.write(data)
        if p.read_bytes()!=data:raise IOError()
        p.replace(root/name)
    else:
        with closing(paramiko.SSHClient()) as client:
            client.load_host_keys(cfg['knownHosts'])
            client.connect(cfg['host'],port=int(cfg.get('port',22)),username=cfg['user'],key_filename=cfg['key'],allow_agent=False,look_for_keys=False,timeout=10,auth_timeout=12,banner_timeout=12)
            with client.open_sftp() as s:
                s.get_channel().settimeout(30)
                s.chdir(cfg['directory'])
                s.putfo(io.BytesIO(data),temp,confirm=True)
                with s.open(temp,'rb') as f:
                    if f.read(len(data)+1)!=data:raise IOError()
                s.rename(temp,name)

def sync(a,cfg):
    dest=hashlib.sha256(json.dumps(cfg,sort_keys=True).encode()).hexdigest()[:24]
    with a.LOCK:
        todo=[(x['id'],b['uid']) for x in a.DB['dev'].values() for b in x.get('copies',[]) if dest not in b.get('mirrors',[])]
    for id,uid in todo[:12]:
        with a.LOCK:
            x=a.DB['dev'][id]
            raw=json.dumps(dict(device=x['name'],uid=uid,config=a.readcopy(x,uid)),ensure_ascii=False).encode()
        data=seal(cfg['password'],raw)
        if unseal(cfg['password'],data)!=raw:raise IOError()
        send(cfg,uid+'-'+secrets.token_hex(4)+'.nmp4',data)
        with a.LOCK:
            for b in x['copies']:
                if b['uid']==uid:b.setdefault('mirrors',[]).append(dest)
            a.persist()

def rows(a):
    with a.LOCK:
        return [[x['name'],x.get('site',''),x.get('health','unknown'),x.get('lastCheck',''),*[str(x.get('snap',{}).get(k,'—')) for k in ('cpu','ram','temperature')]] for x in a.DB['dev'].values()]

def report(a,c):
    import pg8000.dbapi
    values=rows(a)
    tls=ssl.create_default_context(cafile=c.get('ca'))
    with closing(pg8000.dbapi.connect(user=c['user'],password=c['password'],host=c['host'],port=int(c.get('port',5432)),database=c['database'],timeout=12,ssl_context=tls)) as db:
        cur=db.cursor()
        cur.execute('CREATE TABLE IF NOT EXISTS nmp_health (sample_time timestamptz DEFAULT now(),device text,site text,state text,last_check text,cpu text,ram text,temperature text)')
        for v in values:cur.execute('INSERT INTO nmp_health (device,site,state,last_check,cpu,ram,temperature) VALUES (%s,%s,%s,%s,%s,%s,%s)',v)
        db.commit()

def screen(a,font):
    cells=''.join('<article><h2>'+html.escape(str(n))+'</h2>'+html.escape(str(site))+' · '+html.escape(str(st))+'<p>'+html.escape(str(at))+'</p><bdi>'+html.escape(f'CPU {cpu} · RAM {ram} · T {temp}')+'</bdi></article>' for n,site,st,at,cpu,ram,temp in rows(a))
    return ('<!doctype html><html dir=rtl lang=fa><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta http-equiv=refresh content=60><title>NetManager Pro 4.0</title><style>@font-face{font-family:Dastkhat;src:url('+font+')}body{font:18px Dastkhat,Tahoma;background:#0b2037;color:white;margin:5%}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(280px,100%),1fr));gap:18px}article{padding:20px;background:#15354e;border-radius:18px;overflow-wrap:anywhere}h2{color:#51ddc4}</style><h1>پایش شبکه · ۴.۰</h1><p>آخرین وضعیت ثبت‌شده · فقط خواندنی</p><main>'+cells+'</main></html>').encode()


def mobile(a,c):
    addr=ipaddress.IPv4Address(c['bind'])
    if not any(addr in ipaddress.ip_network(v) for v in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8')):raise ValueError()
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(c['cert'],c['key'])
    ctx.load_verify_locations(cafile=c['clientCA'])
    ctx.verify_mode=ssl.CERT_REQUIRED
    font=re.search(r'data:font/woff2;base64,[\w+/=]+',(a.ROOT/'Assistant.html').read_text('utf8'))[0]
    class View(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            if self.path!='/':return self.send_error(404)
            body=screen(a,font)
            self.send_response(200)
            self.send_header('Content-Type','text/html; charset=utf-8')
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Security-Policy',"default-src 'none'; font-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'")
            self.send_header('Content-Length',str(len(body)))
            self.end_headers();self.wfile.write(body)
    class Server(http.server.HTTPServer):
        def get_request(self):
            s,peer=super().get_request()
            s.settimeout(5)
            try:return ctx.wrap_socket(s,server_side=True),peer
            except Exception:s.close();raise
    with Server((str(addr),int(c.get('port',8443))),View) as srv:
        status['mobile']='HTTPS · mTLS'
        srv.timeout=1
        while not a.DONE.is_set():srv.handle_request()

def run(a,name,fn,c):
    while not a.DONE.is_set():
        try:
            fn(a,c)
            status[name]='✓ '+a.stamp()
        except Exception as e:status[name]=type(e).__name__+' · '+a.stamp()
        if a.DONE.wait(300):break

def start(a):
    p=a.HOME/'connections.json'
    if not p.is_file():return
    try:
        opts=json.loads(p.read_text('utf-8-sig'))
        for k,f in [('mobile',mobile),('postgres',report),('nas',sync),('sftp',sync)]:
            if opts.get(k):threading.Thread(target=run,args=(a,k,f,opts[k]),daemon=True).start()
    except Exception:status['connections']='Invalid configuration'


def enrich(v,raw,sn):
    import re
    def field(text,name):
        m=re.search(r'(?:^|\s)'+name+r'=(?:"([^"]*)"|(\S+))',text)
        return (m[1] or m[2]) if m else ''
    def mac(value):return re.sub('[.:-]','',value).lower()
    addr={}
    for line in raw.get('addresses','').splitlines():
        h=re.search(r'(?i)\b(?:[\da-f]{2}[:-]){5}[\da-f]{2}\b|\b[\da-f]{4}(?:-[\da-f]{4}){2}\b',line)
        ip=re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',line)
        if h and ip:addr[mac(h[0])]=ip[0]
    seen=set()
    for line in raw.get('hosts','').splitlines():
        if v=='MikroTik':
            if re.match(r'^\s*\d+\s+\w*L',line):continue
            m=field(line,'mac-address');port=field(line,'on-interface');vid=field(line,'vid')
        elif v=='Aruba CX':
            match=re.search(r'(?i)^\s*((?:[\da-f]{2}:){5}[\da-f]{2})\s+(\d+)\s+dynamic\s+(\S+)',line)
            if not match:continue
            m,vid,port=match.groups()
        else:
            match=re.search(r'(?i)^\s*([\da-f]{4}-[\da-f]{4}-[\da-f]{4})\s+(\d+)\s+(?:learned|dynamic)\s+(\S+)',line)
            if not match:continue
            m,vid,port=match.groups()
        if port and re.fullmatch('[a-f0-9]{12}',mac(m)) and (m,port) not in seen:
            seen.add((m,port));sn['mac'].append([m,port,vid or '—',addr.get(mac(m),'')])
    if v=='MikroTik':
        for line in raw.get('peers','').splitlines():
            n=field(line,'identity')
            if n:sn['nodes'].append([n,field(line,'interface'),field(line,'interface-name'),'Neighbor'])
    else:
        for block in re.split(r'(?im)(?=^ *(?:Port\s+[\d/]+\s+Neighbor|LLDP neighbor-information of port))',raw.get('peers','')):
            n=re.search(r'(?im)^\s*System(?:\s+)?Name\s*:\s*(\S+)',block)
            p=re.search(r'(?i)(?:Port\s+|of port\s+\d+\[)([\w/.-]+)',block)
            q=re.search(r'(?im)^\s*Port\s*ID\s*:\s*(\S+)',block)
            if n and p:sn['nodes'].append([n[1],p[1],q[1] if q else '','LLDP'])
    return sn
