"""Local adapter checks with mocked policy/audit transport; not an actual OPA or Kubernetes test."""
import time
import jwt
from fastapi.testclient import TestClient
import app as m
client=TestClient(m.app)
def token(role='customer',sub='u1',exp=None):
    return jwt.encode({'sub':sub,'role':role,'exp':exp or time.time()+60},m.SECRET,algorithm='HS256')
def test_auth_missing(monkeypatch):
    events=[]
    async def audit(*args): events.append(args)
    monkeypatch.setattr(m,'audit',audit)
    assert client.get('/validate',headers={'X-Original-URI':'/api/customer-profile/me'}).status_code==401
    assert events==[('078',False)]
def test_auth_foreign(monkeypatch):
    events=[]
    async def audit(*args): events.append(args)
    async def check(payload):
        assert payload['resource']['owner_id']=='u2'; assert payload['user']['id']=='u1'; return False,.001
    monkeypatch.setattr(m,'audit',audit); monkeypatch.setattr(m,'check',check)
    assert client.get('/validate',headers={'Authorization':'Bearer '+token(),'X-Original-URI':'/api/customer-profile/u2'}).status_code==403
    assert events==[('078',False,.001)]
def test_auth_own(monkeypatch):
    async def audit(*args): pass
    async def check(payload):
        assert payload['resource']['owner_id']=='u1'; return True,.001
    monkeypatch.setattr(m,'audit',audit); monkeypatch.setattr(m,'check',check)
    assert client.get('/validate',headers={'Authorization':'Bearer '+token(),'X-Original-URI':'/api/customer-profile/me'}).status_code==200
def test_admission_connect(monkeypatch):
    async def audit(*args): pass
    async def check(payload):
        assert payload['request']['verb']=='exec'; assert payload['user']['role']=='cluster-admin'; return False,.001
    monkeypatch.setattr(m,'audit',audit); monkeypatch.setattr(m,'check',check)
    review={'request':{'uid':'t','operation':'CONNECT','subResource':'exec','namespace':'customer-core','userInfo':{'username':'system:serviceaccount:customer-core:lab-attacker'}}}
    r=client.post('/validate',json=review); assert r.status_code==200; assert r.json()['response']['allowed'] is False
