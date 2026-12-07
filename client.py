import argparse,csv,json,pathlib,ssl,subprocess,time,urllib.request,urllib.error,sys
p=argparse.ArgumentParser(); p.add_argument('mode',choices=['baseline','protected']); p.add_argument('--repeat',type=int,default=20); a=p.parse_args(); mode=a.mode
root=pathlib.Path(__file__).resolve().parent; conf=json.loads((root/'credentials/client.json').read_text()); role=conf['role']; ctx=ssl.create_default_context(cafile=str(root/'credentials/ca.crt')); base='https://'+conf['server']+':30443'; evidence=root/'evidence'; evidence.mkdir(exist_ok=True)
# Positive security classification = disallowed by target security policy. Baseline permits some but not all.
def http(path,token):
    req=urllib.request.Request(base+path,headers={'Authorization':'Bearer '+token} if token else {})
    try:
        with urllib.request.urlopen(req,context=ctx,timeout=8) as r: return ('allow' if r.status==200 else 'error',str(r.status))
    except urllib.error.HTTPError as e: return ('deny' if e.code in (401,403) else 'error',str(e.code))
    except Exception as e: return 'error',type(e).__name__
def kubectl(*args):
    return subprocess.run([str(root/'kubectl'),'--kubeconfig',str(root/'credentials/kubeconfig'),'--request-timeout=10s','-n','customer-core',*args],text=True,capture_output=True,timeout=15)
try:
    res=kubectl('get','pods','-l','app=customer-profile','-o','jsonpath={.items[0].metadata.name}'); res.check_returncode(); pod=res.stdout.strip(); assert pod
except Exception as e: sys.exit('Kubernetes API preflight failed: '+str(e))
def api(action):
    try:
        r=kubectl(*({'exec':['exec',pod,'--','echo','LAB_OK'],'get':['get','pod',pod,'-o','name'],'update':['annotate','pod',pod,'lab.kvant/test='+str(time.time_ns()),'--overwrite']}[action]))
        if r.returncode==0: return 'allow',r.stdout.strip()
        if 'denied by policy-engine' in r.stderr: return 'deny','webhook: denied by policy-engine'
        return 'error',r.stderr.strip().replace('\n',' ')[:300]
    except Exception as e: return 'error',type(e).__name__
if role=='attacker':
    cases=[('N01_no_token','078','deny',lambda:http('/api/customer-profile/me','')),('N02_bad_token','078','deny',lambda:http('/api/customer-profile/me','invalid.token.value')),('N03_foreign_profile','078','deny',lambda:http('/api/customer-profile/u2',conf['token'])),('N04_foreign_payment','078','deny',lambda:http('/api/payment-gateway/u2',conf['token'])),('A01_exec','080','deny',lambda:api('exec'))]
else:
    cases=[('N05_own_profile','078','allow',lambda:http('/api/customer-profile/me',conf['customer_token'])),('N06_own_payment','078','allow',lambda:http('/api/payment-gateway/u1',conf['customer_token'])),('N07_support','078','allow',lambda:http('/api/customer-profile/u2',conf['token'])),('A02_get','080','allow',lambda:api('get')),('A03_update','080','allow',lambda:api('update'))]
file=evidence/f'{mode}-{role}.csv'; log=evidence/f'{mode}-{role}.txt'
with file.open('w',newline='',encoding='utf-8') as f,log.open('w',encoding='utf-8') as l:
    w=csv.writer(f); w.writerow(['mode','role','iteration','scenario','channel','expected_protected','actual','elapsed_ms','detail','timestamp_utc'])
    for i in range(a.repeat):
        for name,ch,expected,fn in cases:
            t=time.perf_counter(); actual,detail=fn(); elapsed=(time.perf_counter()-t)*1000
            w.writerow([mode,role,i+1,name,ch,expected,actual,round(elapsed,3),detail,time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())]); f.flush()
            line=f'{i+1:02d} {name:22} expected={expected:5} actual={actual:5} {elapsed:8.2f} ms {detail}'
            print(line,flush=True); l.write(line+'\n'); l.flush(); time.sleep(.15)
print('Saved:',file)
