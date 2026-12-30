from unittest.mock import Mock,patch
import enterprise as e

def fake(path,payload=None):
    if path=='/api/tags':
        return dict(models=[dict(name='local'),dict(name='cloud'),dict(name='x',remote_host='remote')])
    assert path=='/api/chat' and payload['stream']==False
    return dict(message=dict(content='ok'))

with patch.object(e,'ollama',fake):
    assert e.local_models()==['local']
    job={}
    e.answer(job,'local','VLAN')
    assert job['done'] and job['text']=='ok'
    e.answer(job,'cloud','VLAN')
    assert job['error']

x=dict(id='1',name='SW1',snap=dict(mac=[['aabb.ccdd.eeff','Gi1','10','']],ports=[dict(name='Gi1',speed='1000')]))
other=dict(id='2',name='R1',snap=dict(mac=[['aa:bb:cc:dd:ee:ff','Gi2','10','10.0.0.1']]))
db=dict(registry=dict(ip={'1':['10.0.0.1','','PC']},rack={'1':['RackA','','','SW1']},cable={'1':['','SW1 Gi1','P1','P2','']}),dev={'1':x,'2':other})
row=e.endpoint_rows(db,str)[0]
assert row[1:3]==['PC','10.0.0.1'] and row[10:13]==['RackA','P1','P2'] and row[7]=='1000'
a=Mock(DB=db)
x['window']=dict(time=1,version='test')
with patch.object(e,'scheduled') as schedule:
    e.tick(a)
    e.tick(a)
    a.record.assert_called_once()
    schedule.assert_not_called()
print('PASS inventory joins, local chat, remote model rejection, reminder deduplication')
