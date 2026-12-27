"""Offline 2960 transcript tests. No switch access."""
import tempfile,hashlib
from pathlib import Path
import upgrade2960 as u
import agent as a

model='WS-C2960X-48FPS-L'
old='c2960x-universalk9-mz.152-7.E9.bin'
new='c2960x-universalk9-mz.152-7.E10.bin'
data=b'fixture'
asset=dict(name=new,size=len(data),version='15.2(7)E10',models=model,sha=hashlib.sha256(data).hexdigest(),uid='test')
class Channel:
    closed=False
    def __init__(self):self.sent=[]
    def sendall(self,b):self.sent.append(b)
    def recv_ready(self):return True
    def recv(self,n):return b'Proceed with reload? [confirm]'
class Switch:
    def __init__(self):
        self.commands=[]
        self.boot='flash:/'+old
        self.copied=False
        self.active=old
        self.override={}
    def run(self,cmd):
        self.commands.append(cmd)
        if cmd in self.override:return self.override[cmd]
        if cmd=='show version':return 'Cisco IOS Software, C2960X Software, Version 15.2(7)E'+('9' if self.active==old else '10')+', RELEASE SOFTWARE\nModel number                    : '+model+'\nSystem image file is "flash:/'+self.active+'"'
        if cmd=='show switch':return '*1 Master aabb.ccdd.eeff 1 4 Ready'
        if cmd=='show boot':return 'BOOT path-list : '+self.boot+'\nManual Boot : no'
        if cmd=='dir flash:':return old+'\n'+(new if self.copied else '')+'\n(16000000 bytes free)'
        if cmd=='dir flash:/'+old:return old
        if cmd in ('show running-config','show startup-config'):return 'version 15.2\nhostname TEST\nend'
        if cmd.startswith('verify /md5'):return 'verify /md5 ('+new+') = '+hashlib.md5(data).hexdigest()
        if cmd.startswith('boot system '):self.boot=cmd[12:];return ''
        if cmd in ('configure terminal','end'):return ''
        if cmd=='write memory':return '[OK]'
        raise AssertionError(cmd)
    def upload(self,*args):self.commands.append('upload');self.copied=True
def refused(fn):
    try:fn()
    except u.Refused:return
    raise AssertionError('unsafe plan accepted')
def test():
    sw=Switch()
    for b in [dict(asset,version='15.2(7)E8'),dict(asset,models='WS-C2960S-24TS-L'),dict(asset,name='../'+new),dict(asset,name=new.replace('2960x','2960s')),dict(asset,name=old,version='15.2(7)E9')]:
        refused(lambda:u.preflight(sw.run,b))
    for k,v in [('show switch','*1 Master Ready\n 2 Member Ready'),('dir flash:','(99 bytes free)'),('show boot','Manual Boot : yes')]:
        sw.override={k:v}
        refused(lambda:u.preflight(sw.run,asset))
    sw.override={}
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'test.img'
        path.write_bytes(data)
        plan=u.preflight(sw.run,asset)
        def fail(*args):raise u.Refused('backup')
        refused(lambda:u.stage(sw.run,{},path,asset,plan,fail,sw.upload))
        assert not sw.copied
        sw.override['verify /md5 flash:/'+new]='= '+'0'*32
        refused(lambda:u.stage(sw.run,{},path,asset,plan,lambda *_:None,sw.upload))
        assert 'configure terminal' not in sw.commands
        sw=Switch()
        a.setup_store(Path(tmp))
        x=dict(id='lab',host='lab',fp='key',name='LAB')
        a.DB['dev']['lab']=x
        a.DB['images']['test']=asset
        a.LOGINS['test']={'user':'admin','at':a.time.monotonic()}
        a.DB['people']['admin']={'role':'Admin'}
        ch=Channel()
        s=dict(id='lab',sid='test',fp='key',prompt='SW#',owner='test',last=a.time.monotonic(),ch=ch)
        a.SESS['test']=s
        a.execute=lambda s,c,*args:sw.run(c)
        a.close=lambda:None
        a.match=lambda *args:None
        real_transfer=u.transfer
        def simulation(session,path,name,size):
            assert not a.LOCK.locked()
            session['progress'](name,100,50)
            with a.LOCK:
                assert a.process(dict(action='iosProgress',id='lab'),'test')['percent']==50
                try:a.process(dict(action='close',sid='test'),'test')
                except a.Stop:pass
                else:raise AssertionError('session busy')
            sw.upload()
        u.transfer=simulation
        def api(action,**kw):return a.process(dict(action=action,id='lab',sid='test',uid='test',confirm='lab',**kw),'test')
        a.DB['people']['admin']['role']='Operator'
        try:api('iosPlan')
        except a.Stop:pass
        else:raise AssertionError('operator')
        a.DB['people']['admin']['role']='Admin'
        assert api('iosStage')['challenge']
        ticket=api('iosPlan')['ticket']
        with a.LOCK:assert api('iosStage',ticket=ticket,authpw='fixture')['ready']
        u.transfer=real_transfer
        assert not a.ACTIVE_TRANSFERS
        assert len(x['copies'])==2 and all('hostname TEST' in a.readcopy(x,c['uid']) for c in x['copies'])
        assert sw.boot=='flash:'+new+';flash:'+old and not ch.sent
        assert api('iosReload',phrase='RELOAD lab',authpw='fixture')['requested']
        assert ch.sent==[b'reload\n',b'\n']
        sw.active=new
        assert api('iosStatus')['ok']
        a.VAULT.close()
    print('PASS 2960 preflight, role guard, backup gate, transfer check, next boot, separate reload, post-check')
def local_scp():
    import socket,threading,paramiko
    payload=b'netmanager-test'*9000
    received=[]
    class Server(paramiko.ServerInterface):
        def check_auth_password(self,user,password):
            return paramiko.AUTH_SUCCESSFUL if (user,password)==('test','fixture') else paramiko.AUTH_FAILED
        def check_channel_request(self,kind,id):return paramiko.OPEN_SUCCEEDED
        def check_channel_exec_request(self,ch,cmd):
            if cmd!=('scp -t flash:/'+new).encode():return False
            def sink():
                ch.settimeout(8)
                with ch.makefile('rb') as f:
                    ch.sendall(b'\0')
                    header=f.readline()
                    if header!=('C0644 %d %s\n'%(len(payload),new)).encode():return
                    ch.sendall(b'\0')
                    received.append(f.read(len(payload)))
                    if f.read(1)==b'\0':ch.sendall(b'\0')
            threading.Thread(target=sink,daemon=True).start()
            return True
    with socket.socket() as sock,tempfile.TemporaryDirectory() as tmp:
        sock.bind(('127.0.0.1',0));sock.listen(1)
        key=a.paramiko.RSAKey.generate(2048)
        done=threading.Event()
        def accept():
            with paramiko.Transport(sock.accept()[0]) as transport:
                transport.add_server_key(key)
                transport.start_server(server=Server())
                channel=transport.accept(8)
                done.wait(10)
        th=threading.Thread(target=accept,daemon=True);th.start()
        p=Path(tmp)/'image.img';p.write_bytes(payload)
        try:
            with paramiko.Transport(socket.create_connection(sock.getsockname(),timeout=8)) as tr:
                tr.connect(hostkey=key,username='test',password='fixture')
                u.transfer({'tr':tr},p,new,len(payload))
                assert received==[payload]
        finally:done.set();th.join(5)
    print('PASS local SCP transfer')

if __name__=='__main__':local_scp();test()
