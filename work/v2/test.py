import sys,socket,threading,os,json,urllib.request,urllib.error,subprocess
from pathlib import Path
sys.path.insert(0,'work/v2')
import agent as s
p=s.paramiko
key=p.RSAKey.generate(2048)
sock=socket.socket()
sock.bind(('127.0.0.1',0))
sock.listen(8)
seen=[]
class Fake(p.ServerInterface):
 def check_auth_password(self,user,pw):return p.AUTH_SUCCESSFUL if user=='lab' and pw=='test' else p.AUTH_FAILED
 def check_channel_request(self,k,i):return p.OPEN_SUCCEEDED
 def check_channel_pty_request(self,*args):return True
 def check_channel_shell_request(self,*args):return True
def fake():
 while True:
  c,_=sock.accept()
  t=p.Transport(c)
  try:
   t.add_server_key(key);t.start_server(server=Fake());ch=t.accept(5)
   if not ch:continue
   prompt='SW1>'
   ch.sendall('Cisco IOS lab\r\n'+prompt)
   for b in ch.makefile('rb'):
    cmd=b.decode().strip()
    seen.append(cmd)
    if cmd=='enable':ch.sendall('Password: ');continue
    if cmd=='testenable':prompt='SW1#'
    if cmd=='configure terminal':prompt='SW1(config)#'
    if cmd=='end':prompt='SW1#'
    out={'show version':'IOS mock','bad':'% Invalid input detected'}.get(cmd,'')
    if cmd=='show interfaces status':out='Gi1/0/1 Test notconnect 10 auto auto copper'
    if cmd=='show running-config':out='Building configuration...\nhostname SW1\nend'
    if cmd.startswith('copy running-config flash:'):
        ch.sendall('Destination filename ['+cmd.split(':')[1]+']?')
        continue
    if cmd=='':out='[OK]'
    if cmd.startswith('configure replace'):out='successful'
    ch.sendall(cmd+'\r\n'+out+'\r\n'+prompt)
  except Exception:pass
  finally:t.close()
threading.Thread(target=fake,daemon=True).start()
srv=s.Server(('127.0.0.1',0),s.Handler)
srv.addr='127.0.0.1:'+str(srv.server_port)
url='http://'+srv.addr
threading.Thread(target=srv.serve_forever,daemon=True).start()
def req(action,**d):
 body=dict(action=action,host='127.0.0.1',port=sock.getsockname()[1],user='lab',**d)
 a=urllib.request.Request(url+'/ssh',json.dumps(body).encode(),{'Origin':url,'X-Session':s.TOKEN,'Content-Type':'application/json'})
 return json.load(urllib.request.urlopen(a))
import tempfile,io,zipfile
tmp=tempfile.TemporaryDirectory()
s.setup_store(Path(tmp.name))
s.TOKEN='guest'
assert req('state')['locked']
(s.HOME/'first.txt').write_text('123456')
admin='sample-secure-local-2026'
assert req('welcome')['fresh']
s.TOKEN=req('register',account='owner',pin='123456',pw=admin)['token']
assert not req('welcome')['fresh'] and not (s.HOME/'first.txt').exists()
assert 'error' in req('register',account='duplicate',pin='123456',pw=admin)
assert req('userSave',name='reader',role='Read Only',newpw=admin)['challenge']
assert req('userSave',name='reader',role='Read Only',newpw=admin,authpw=admin)=={}
old=s.TOKEN
s.TOKEN=req('signin',account='reader',pw=admin)['token']
assert 'error' in req('probe')
assert 'error' in req('userDel',name='owner',authpw=admin)
assert req('who')['role']=='Read Only'
import time
if time.time()%30>26:time.sleep(4)
secret=req('otpStart')['secret']
assert req('otpConfirm',authpw=admin,code=s.pyotp.TOTP(secret).now())=={}
assert req('logout')['closed']
assert 'error' in req('signin',account='reader',pw=admin)
s.TOKEN=old
assert req('newitem',group='rack',values=['A','2','5','a','b'])=={}
assert 'error' in req('newitem',group='rack',values=['A','3','1','b','b'])
assert req('newitem',group='ip',values=['192.0.2.1','used'])=={}
assert 'error' in req('newitem',group='ip',values=['192.0.2.1','free'])
u=req('imageSave',file='demo.bin',digest=s.hashlib.sha256(b'test').hexdigest(),models='Demo',version='0',size=4,authpw=admin)['uid']
req('imageChunk',uid=u,offset=0,data=s.base64.b64encode(b'test').decode())
assert req('imageEnd',uid=u)=={}
assert req('imageRead',uid=u,offset=0)['data']=='dGVzdA=='
assert req('imageCheck',uid=u)=={}
assert 'error' in req('imageSave',file='dup.bin',digest=s.hashlib.sha256(b'test').hexdigest(),models='Demo',version='0',size=4,authpw=admin)
assert req('imageEdit',uid=u,models='SW1, SW2',version='17.9.4',authpw=admin)=={}
assert req('registry')['images'][0]['version']=='17.9.4'
(s.HOME/(u+'.img')).write_bytes(b'fail')
assert 'error' in req('imageCheck',uid=u)
assert req('purgeImage',uid=u,authpw=admin)=={}
print('Accounts, role isolation, 2FA, duplicate IP, rack overlap, image store OK')

s.srv=srv
fp=req('probe')['fp']
assert 'error' in req('login',fp='other',password='test')
r=req('login',fp=fp,password='test',enable='testenable',remember=True)
print('login',r.get('prompt'),r.get('error'))
sid=r['sid']
device=r['id']
def act(action,**d):
 r=req(action,sid=sid,id=device,authpw=admin,**d)
 assert 'error' not in r,r
 return r
assert act('state')['dev'][0]['saved']
assert 'password' not in str(act('state'))
assert 'IOS mock' in act('run',lines=['show version'],prompt='SW1#')['output']
assert len(act('demo')['ports'])==24
act('refresh')
assert act('snapshot')['at']
act('backup')
act('backup')
copies=act('state')['dev'][0]['copies']
assert len(copies)==2
assert 'hostname' in act('exportConfig',uid=copies[0]['uid'])['text']
assert act('diff',old=copies[0]['uid'],new=copies[1]['uid'])['text']
act('checkpoint')
name=act('state')['dev'][0]['points'][0]['name']
assert 'successful' in act('rollback',name=name,confirm='127.0.0.1')['text']
assert len(act('tabs')['tabs'])==1
assert act('close')['closed']
act('schedule',period=1,watch=True)
import time
s.DB['dev'][device]['lastBackup']=0
s.DB['dev'][device]['up']=['Gi1/0/1']
threading.Thread(target=s.worker,daemon=True).start()
time.sleep(11)
s.DONE.set()
print('Worker metrics',act('metrics')['count'])
sid=req('login',fp=fp,password='test',enable='testenable')['sid']
assert len(act('state')['dev'][0]['copies'])==4
assert any(a[2]=='قطع پورت' for a in act('state')['events'])
print('Scheduler, backup and alert passed')
act('unsave')
assert not act('state')['dev'][0]['saved']
book=act('excel',tables=[dict(name='VLAN',rows=[['test'],['VLAN 10']])])
assert zipfile.ZipFile(io.BytesIO(s.base64.b64decode(book['file']))).testzip()==None
full=act('excel',tables=[dict(name='tab'+str(n),rows=[['test']]) for n in range(14)])
with zipfile.ZipFile(io.BytesIO(s.base64.b64decode(full['file']))) as wb:
 assert 'xl/worksheets/sheet14.xml' in wb.namelist()
print('PASS all 14 Excel sheets')
s.CURRENT_COM=s.TOKEN
s.COM=s.serial.serial_for_url('loop://',timeout=.05)
assert 'show' in act('serialWrite',line='show')['output']
act('serialClose')
assert act('run',lines=['configure terminal','end'],prompt='SW1#')['prompt']=='SW1#'
device_row=act('state')['dev'][0]
change=device_row['changes'][0]
assert change['before']!=change['after'] and change['after']==device_row['copies'][0]['uid']
assert act('diff',old=change['before'],new=change['after'])['text']
prior=len(seen)
assert req('run',sid=sid,recover=device,lines=['bad','show ip route'],prompt='SW1#',authpw=admin)['closed']
assert 'show ip route' not in seen
assert seen[prior]=='show running-config',seen[prior:]
assert seen[-1].startswith('configure replace flash:nmp-'),seen[prior:]
assert req('healthBoard')['rows']
assert req('doctor',id=device,log='Success rate is 70 percent')['issues']
assert req('notice',start=23,end=6,hour=8,daily=False,authpw=admin)=={}
assert s.doctor.quiet(s.DB['notice'],1) and not s.doctor.quiet(s.DB['notice'],6)
assert s.doctor.changed('hostname a','hostname b')
assert not s.doctor.changed('! Last configuration change at 1','! Last configuration change at 2')
fixture={'mac':[['aa','Gi1','1','192.0.2.1'],['bb','Gi2','1','192.0.2.1']]}
s.doctor.enrich(fixture,{'rate':'Gi1 is up, line protocol is up\n 12 input errors, 4 CRC','logs':'DUPLEX_MISMATCH MACFLAP'})
assert fixture['crc']['Gi1']==4 and len(fixture['issues'])>=4
print('Doctor, health, backup before write and explicit failure recovery passed')
print('PASS: SSH, DB, backup, diff, checkpoint, rollback, Excel, serial loopback, stop on error')
dev={'cred':{'user':'fixture'},'watch':True,'period':1}
for i in range(10):s.retry_policy(dev,s.Stop('temporary'))
assert dev['watch'] and dev['cred'] and 895<dev['retry']-time.time()<=900
s.retry_policy(dev,s.IdentityFailure('changed key'))
assert not dev['watch'] and 'cred' not in dev
dev={}
for i in range(4):
    sample={'ports':[{'name':'Gi1','state':'up' if i%2 else 'down'}]}
    finding=s.doctor.trends(dev,sample,1000+i*90)
    dev['snap']=sample
assert len(finding)==1 and s.doctor.rating(finding,True)==85
assert s.doctor.rating([],False) is None
assert len(s.doctor.inspect({},'DNS timeout DHCP timeout BROADCAST_STORM TDR short'))==4
print('PASS retry policy, health score, flapping, doctor and SSH change tracking')
srv.shutdown()


s.VAULT.close();tmp.cleanup()
