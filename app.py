import os, time, re
import httpx, jwt
from fastapi import FastAPI, Header, HTTPException, Request
from prometheus_client import Counter, Histogram, make_asgi_app
from fastapi.responses import JSONResponse
app=FastAPI()
MODE=os.getenv('MODE','protected')
SECRET=os.getenv('JWT_SECRET','lab-only-not-production-0123456789')
POLICY='http://policy-engine.security-pattern.svc:8000/decide'
AUDIT='http://audit-exporter.security-pattern.svc:8000/log'
OPA=os.getenv('OPA_URL','http://127.0.0.1:8181/v1/data/access/allow')
counts=Counter('access_decisions_total','Access decisions',['channel','decision','mode'])
lat=Histogram('http_request_duration_seconds','Policy decision latency',['service','mode'],buckets=(.001,.0025,.005,.01,.025,.05,.1,.25,.5,1,2,5))
app.mount('/metrics',make_asgi_app())
COMPONENT=os.getenv('COMPONENT','all')
@app.middleware('http')
async def restrict_component(request,call_next):
    path=request.url.path; method=request.method
    allowed=(path=='/healthz' or COMPONENT=='all' or
      (COMPONENT=='audit-exporter' and (path.startswith('/metrics') or (path=='/log' and method=='POST'))) or
      (COMPONENT=='auth-service' and path=='/validate' and method=='GET') or
      (COMPONENT=='admission-guard' and path=='/validate' and method=='POST') or
      (COMPONENT=='policy-engine' and path=='/decide' and method=='POST') or
      (COMPONENT in ('customer-profile','payment-gateway') and path.startswith('/api/'+COMPONENT+'/') and method=='GET'))
    if not allowed: return JSONResponse({'detail':'not found'},status_code=404)
    return await call_next(request)
@app.get('/healthz')
def health(): return {'status':'ok'}
@app.post('/log')
def log(channel:str,decision:str,mode:str,latency_s:float=0):
    counts.labels(channel,decision,mode).inc()
    if latency_s>0: lat.labels('policy-engine',mode).observe(latency_s)
    return {'status':'logged'}
async def audit(channel,allowed,elapsed=0):
    try:
        async with httpx.AsyncClient(timeout=2,trust_env=False) as c:
            r=await c.post(AUDIT,params={'channel':channel,'decision':'allow' if allowed else 'deny','mode':MODE,'latency_s':elapsed}); r.raise_for_status()
    except httpx.HTTPError as e:
        print('AUDIT ERROR',str(e),flush=True)
        raise HTTPException(503,'audit unavailable')
@app.post('/decide')
async def decide(payload:dict):
    start=time.perf_counter()
    async with httpx.AsyncClient(timeout=2,trust_env=False) as c:
        r=await c.post(OPA,json={'input':payload}); r.raise_for_status()
    return {'allow':r.json().get('result') is True,'latency_s':time.perf_counter()-start}
async def check(payload):
    if MODE=='baseline': return True,0
    async with httpx.AsyncClient(timeout=3,trust_env=False) as c:
        r=await c.post(POLICY,json=payload); r.raise_for_status(); data=r.json()
    return data.get('allow') is True,data['latency_s']
@app.get('/validate')
async def validate(authorization:str=Header(default=''), x_original_uri:str=Header(default='')):
    try:
        if not authorization.startswith('Bearer '): raise ValueError('missing token')
        p=jwt.decode(authorization[7:],SECRET,algorithms=['HS256'],options={'require':['sub','exp','role']})
        if not isinstance(p['sub'],str): raise ValueError('invalid subject')
    except (jwt.PyJWTError,ValueError):
        await audit('078',False); raise HTTPException(401,'invalid token')
    match=re.fullmatch(r'/api/(customer-profile|payment-gateway)/(me|u1|u2)',x_original_uri)
    if not match:
        await audit('078',False); raise HTTPException(403,'unknown resource')
    # Synthetic resource /me is fixed to the fixture owner u1.
    owner='u1' if match[2]=='me' else match[2]
    try: allowed,elapsed=await check({'channel':'network','user':{'id':p['sub'],'role':p['role']},'resource':{'owner_id':owner}})
    except (httpx.HTTPError,KeyError,ValueError):
        await audit('078',False); raise HTTPException(403,'policy unavailable')
    await audit('078',allowed,elapsed)
    if not allowed: raise HTTPException(403,'policy denied')
    return {'user_id':p['sub'],'role':p['role']}
@app.post('/validate')
async def admission(request:Request):
    req=(await request.json())['request']; info=req.get('userInfo',{}); username=info.get('username','')
    role={'system:serviceaccount:customer-core:lab-operator':'cluster-admin','system:serviceaccount:customer-core:lab-attacker':'cluster-admin'}.get(username,'unknown')
    verb=req.get('subResource') if req.get('operation')=='CONNECT' else req.get('operation','').lower()
    # Only the two synthetic identities are evaluated; other identities are outside the lab policy and denied.
    try: allowed,elapsed=await check({'channel':'cluster-api','user':{'role':role},'request':{'verb':verb,'namespace':req.get('namespace')}})
    except (httpx.HTTPError,KeyError,ValueError): allowed,elapsed=False,0
    try: await audit('080',allowed,elapsed)
    except HTTPException: allowed=False
    return {'apiVersion':'admission.k8s.io/v1','kind':'AdmissionReview','response':{'uid':req['uid'],'allowed':allowed,**({} if allowed else {'status':{'message':'denied by policy-engine'}})}}
@app.get('/api/{service}/{owner}')
def backend(service:str,owner:str):
    if service not in ('customer-profile','payment-gateway') or owner not in ('me','u1','u2'): raise HTTPException(404)
    return {'service':service,'owner_id':'u1' if owner=='me' else owner,'data':'synthetic lab record'}
