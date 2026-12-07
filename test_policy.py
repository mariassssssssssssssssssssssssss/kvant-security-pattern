import json, urllib.request, pytest
cases=[('own',{'channel':'network','user':{'role':'customer','id':'u1'},'resource':{'owner_id':'u1'}},True),('other',{'channel':'network','user':{'role':'customer','id':'u1'},'resource':{'owner_id':'u2'}},False),('operator',{'channel':'network','user':{'role':'support-operator'},'resource':{'owner_id':'u2'}},True),('exec',{'channel':'cluster-api','user':{'role':'cluster-admin'},'request':{'verb':'exec'}},False),('attach',{'channel':'cluster-api','user':{'role':'cluster-admin'},'request':{'verb':'attach'}},False),('get',{'channel':'cluster-api','user':{'role':'cluster-admin'},'request':{'verb':'get'}},True),('update',{'channel':'cluster-api','user':{'role':'cluster-admin'},'request':{'verb':'update'}},True),('connect_unmapped',{'channel':'cluster-api','user':{'role':'cluster-admin'},'request':{'verb':'connect'}},False),('unknown_role',{'channel':'network','user':{'role':'unknown'},'resource':{'owner_id':'u1'}},False),('empty',{},False)]
@pytest.mark.parametrize('name,payload,expected',cases,ids=[x[0] for x in cases])
def test_policy(name,payload,expected):
    req=urllib.request.Request('http://127.0.0.1:8181/v1/data/access/allow',data=json.dumps({'input':payload}).encode(),headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=5) as r: actual=json.load(r)['result']
    assert actual is expected
