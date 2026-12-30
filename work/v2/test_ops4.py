from types import SimpleNamespace as NS
import ops4 as o,base64
from unittest.mock import Mock
def reject(fn):
    try:fn()
    except ValueError:return
    raise AssertionError()
x=dict(name='SW',id='1',site='A')
a=NS(DB=dict(dev={'1':x}),PERSON=NS(user='admin'),record=Mock(),stamp=lambda:'now',hide=str,Stop=ValueError)
def api(action,**args):return o.request(a,dict(action=action,id='1',**args))
for i in range(20):
    snap=dict(at=str(i),ports=[dict(name='Gi1/1',vlan='3',label=str(i))],mac=[['112233445566','Gi1/1','3','192.0.2.1']])
    o.capture(x,snap)
    o.capture(x,snap)
x['snap']=snap
assert len(api('timeline4')['rows'])==16
assert not o.new_hosts(x,snap)
snap=dict(snap,mac=snap['mac']+[['112233445577','Gi1/1','3','192.0.2.1']])
assert len(o.new_hosts(x,snap))==1
x['snap']=snap
assert len(o.conflicts(a.DB['dev']))==1
assert base64.b64decode(api('qr4')['image'])[1:4]==b'PNG'
api('ticket4',reason='test ticket')
approve=lambda:api('decide4',code=1,decision='approved')
reject(approve)
a.PERSON.user='second'
approve()
reject(approve)
assert api('changes4')['items'][0]['reviewer']=='second'
reject(lambda:api('saveAsset4',revision=0,warranty='bad'))
api('saveAsset4',revision=0,repair='fan',cost='100')
reject(lambda:api('saveAsset4',revision=0))
assert api('asset4')['data']['repairs'][0][-1]=='fan'
print('PASS timeline, MAC changes, conflicts, QR, independent approval and asset revision checks')
