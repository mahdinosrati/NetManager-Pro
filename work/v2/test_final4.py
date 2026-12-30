import tempfile,threading,json,ssl,socket,time,datetime,urllib.request
from pathlib import Path
from unittest.mock import Mock,patch
from types import SimpleNamespace as NS
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization,hashes
from cryptography import x509
from cryptography.exceptions import InvalidTag
import connect4 as c,xe4,ipaddress,pg8000.dbapi

def reject(fn,err=ValueError):
    try:fn()
    except err:return
    raise AssertionError('expected rejection')

def certs(p):
    now=datetime.datetime.now(datetime.timezone.utc)
    for label in ['ca','srv','client']:
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,label)])
        if label=='ca':issuer=name;sign=k
        builder=x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(hours=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=label=='ca',path_length=None),critical=True)
        builder=builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(sign.public_key()),False)
        if label=='ca':builder=builder.add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True)
        if label=='srv':builder=builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False)
        (p/label).write_bytes(builder.sign(sign,hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        (p/(label+'.key')).write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))

def mobile(a,p):
    certs(p)
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    worker=threading.Thread(target=c.mobile,args=(a,dict(cert=p/'srv',key=p/'srv.key',clientCA=p/'ca',port=port,bind='127.0.0.1')),daemon=True)
    worker.start()
    for _ in range(100):
        if c.status.get('mobile'):break
        time.sleep(.05)
    ctx=ssl.create_default_context(cafile=p/'ca')
    def fetch():
        with urllib.request.urlopen('https://127.0.0.1:'+str(port),context=ctx,timeout=5) as r:return r.read()
    reject(fetch,OSError)
    ctx.load_cert_chain(p/'client',p/'client.key')
    body=fetch()
    assert b'&lt;test&gt;' in body and b'woff2' in body
    a.DONE.set();worker.join(6)

def xe(a,x,p):
    b=dict(name='cat9k_iosxe.17.12.05.SPA.bin',size=500000000,version='17.12.05',sha='a'*64,models='C9300-48P')
    output={'show switch':'*1 Active abcd 1 Ready\n 2 Standby dcba 1 Ready',
    'show version':'*1 52 C9300-48P 17.12.04 CAT9K_IOSXE INSTALL\n2 52 C9300-48P 17.12.04 CAT9K_IOSXE INSTALL',
    'show boot':'BOOT variable = flash:packages.conf;\n'*2,
    'show install summary':'IMG C 17.12.04',
    'show running-config':'version 17.12\nhostname TEST\nend',
    'show startup-config':'version 17.12\nhostname TEST\nend'}
    for i in ('1','2'):
        f='flash-'+i+':'
        output['dir '+f]='  '+b['name']+'\n(2000000000 bytes free)'
        output['verify /sha256 '+f+b['name']]=b['sha']
    run=output.__getitem__
    for k,word in [('show switch','Ready'),('show version','INSTALL'),('dir flash-2:','2000000000'),('show install summary','IMG C')]:
        bad=dict(output);bad[k]=bad[k].replace(word,'0')
        reject(lambda:xe4.plan(bad.__getitem__,b,ValueError))
    s=dict(sid='1',ch=Mock());s['ch'].recv_ready.return_value=False
    def call():
        ticket=xe4.handle(a,x,s,b,dict(action='xePlan'),run)['ticket']
        xe4.handle(a,x,s,b,dict(action='xeCommit',ticket=ticket,confirm='RELOAD '+x['name']),run)
    reject(call)
    a.send.assert_not_called()
    (p/'xe-approved.json').write_text(json.dumps(dict(device='1',members=['1','2'],model=b['models'],sha=b['sha'])))
    a.save_pair.side_effect=ValueError
    reject(call)
    a.send.assert_not_called()
    a.save_pair.side_effect=None
    call()
    a.send.assert_called_once()
    assert not (p/'xe-approved.json').exists()

with tempfile.TemporaryDirectory() as tmp:
    p=Path(tmp)
    x=dict(id='1',name='<test>',copies=[dict(uid='a1')])
    a=NS(ROOT=Path(__file__).parent,DB={'dev':{'1':x}},LOCK=threading.RLock(),DONE=threading.Event(),Stop=ValueError,HOME=p,SESS={},record=Mock(),readcopy=lambda x,k:'config',send=Mock(),save_pair=Mock(),close=Mock(),persist=Mock())
    mobile(a,p)
    xe(a,x,p)
    cfg=dict(folder=str(p),password='test-only-secret-for-local-archive')
    c.sync(a,cfg);c.sync(a,cfg)
    files=list(p.glob('*.nmp4'));assert len(files)==1
    data=files[0].read_bytes()
    assert json.loads(c.unseal(cfg['password'],data))['config']=='config'
    reject(lambda:c.unseal(cfg['password'],data+b'x'),InvalidTag)
    with patch.object(pg8000.dbapi,'connect') as connect:
        c.report(a,dict(host='localhost',user='test',password='',database='test'))
        connect.return_value.commit.assert_called_once()
    for v,row in [('Aruba CX','aa:bb:cc:dd:ee:ff 10 dynamic 1/1/2'),('HP Comware','aabb-ccdd-eeff 10 Learned GE1/0/1'),('MikroTik','1 D mac-address=AA:BB:CC:DD:EE:FF vid=10 on-interface=ether1')]:
        assert c.enrich(v,dict(hosts=row),dict(mac=[],nodes=[]))['mac'][0][2]=='10'
print('PASS local mTLS, XE simulated stack and backup gates, archive integrity, PostgreSQL mock and multi-vendor fixtures')
