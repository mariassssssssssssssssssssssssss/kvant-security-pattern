import json, sys, pathlib
P=pathlib.Path(__file__).parent
objs=[]
def add(kind,name,ns=None,api='v1',**kw):
    obj={'apiVersion':api,'kind':kind,'metadata':{'name':name,**({'namespace':ns} if ns else {})},**kw}; objs.append(obj); return obj
def cm(name,ns,data): return add('ConfigMap',name,ns,data=data)
def deploy(name,ns,containers,volumes=None):
    return add('Deployment',name,ns,'apps/v1',spec={'replicas':1,'selector':{'matchLabels':{'app':name}},'template':{'metadata':{'labels':{'app':name}},'spec':{'containers':containers,**({'volumes':volumes} if volumes else {})}}})
def service(name,ns,port=8000,target=None,node=None):
    return add('Service',name,ns,spec={'selector':{'app':name},'ports':[{'port':port,'targetPort':target or port,**({'nodePort':node} if node else {})}],**({'type':'NodePort'} if node else {})})
def container(name,image,port=None,**kw):
    return {'name':name,'image':image,**({'ports':[{'containerPort':port}]} if port else {}),**kw}
def vol(name,kind,source): return {'name':name,kind:{'name' if kind=='configMap' else 'secretName':source}}
def mount(name,path): return {'name':name,'mountPath':path,'readOnly':True}
S='security-pattern'; C='customer-core'; M='monitoring'
for ns in (S,C,M): add('Namespace',ns)
cm('access-policy',S,{'access.rego':(P/'access.rego').read_text()})
cm('nginx',S,{'nginx.conf':(P/'nginx.conf').read_text()})
for name in ('audit-exporter','auth-service','policy-engine','admission-guard','customer-profile','payment-gateway'):
    ns=C if name in ('customer-profile','payment-gateway') else S
    env=[{'name':'MODE','value':'protected'},{'name':'COMPONENT','value':name}]
    if name=='auth-service': env.append({'name':'JWT_SECRET','valueFrom':{'secretKeyRef':{'name':'jwt','key':'secret'}}})
    main=container(name,'kvant-lab:1.0',8000,imagePullPolicy='Never',env=env,readinessProbe={'httpGet':{'path':'/healthz','port':8000,'scheme':'HTTPS' if name=='admission-guard' else 'HTTP'},'initialDelaySeconds':2,'periodSeconds':3})
    extra=[]; volumes=[]
    if name=='policy-engine':
        extra=[container('opa','openpolicyagent/opa:1.4.2',8181,args=['run','--server','--addr=0.0.0.0:8181','/policies/access.rego'],volumeMounts=[mount('policy','/policies')],readinessProbe={'httpGet':{'path':'/health','port':8181},'periodSeconds':3})]; volumes=[vol('policy','configMap','access-policy')]
    if name=='admission-guard':
        main['args']=['uvicorn','app:app','--host','0.0.0.0','--port','8000','--ssl-keyfile','/tls/tls.key','--ssl-certfile','/tls/tls.crt']; main['command']=['/usr/local/bin/python','-m']; main['volumeMounts']=[mount('tls','/tls')]; volumes=[vol('tls','secret','admission-tls')]
    deploy(name,ns,[main]+extra,volumes); service(name,ns,443 if name=='admission-guard' else 8000,8000)
deploy('edge-proxy',S,[container('nginx','nginx:1.27-alpine',8443,volumeMounts=[mount('tls','/tls'),{'name':'nginx','mountPath':'/etc/nginx/nginx.conf','subPath':'nginx.conf','readOnly':True}],readinessProbe={'tcpSocket':{'port':8443},'periodSeconds':3})],[vol('tls','secret','edge-tls'),vol('nginx','configMap','nginx')]); service('edge-proxy',S,8443,8443,30443)
# Probe is a harmless synthetic workload with no permissions to Kubernetes API.
deploy('probe',S,[container('probe','kvant-lab:1.0',imagePullPolicy='Never',command=['python','-c','import time; time.sleep(86400)'])])
for name in ('lab-attacker','lab-operator'): add('ServiceAccount',name,C)
add('Role','lab-operations',C,'rbac.authorization.k8s.io/v1',rules=[{'apiGroups':[''],'resources':['pods'],'verbs':['get','list','patch']},{'apiGroups':[''],'resources':['pods/exec'],'verbs':['create','get']}])
add('RoleBinding','lab-operations',C,'rbac.authorization.k8s.io/v1',subjects=[{'kind':'ServiceAccount','name':n,'namespace':C} for n in ('lab-attacker','lab-operator')],roleRef={'apiGroup':'rbac.authorization.k8s.io','kind':'Role','name':'lab-operations'})
cm('prometheus',M,{'prometheus.yml':'''global:
  scrape_interval: 5s
scrape_configs:
  - job_name: audit-exporter
    metrics_path: /metrics/
    static_configs:
      - targets: ['audit-exporter.security-pattern.svc:8000']
'''})
deploy('prometheus',M,[container('prometheus','prom/prometheus:v3.3.0',9090,args=['--config.file=/etc/prometheus/prometheus.yml','--storage.tsdb.path=/prometheus','--storage.tsdb.retention.time=1d'],volumeMounts=[mount('config','/etc/prometheus')])],[vol('config','configMap','prometheus')]); service('prometheus',M,9090,9090,30900)
queries=[('Решения по каналам, запросов/с','sum by (channel,decision,mode) (rate(access_decisions_total[1m]))','timeseries','reqps'),('Всего решений с момента запуска','sum by (channel,decision,mode) (access_decisions_total)','table','short'),('p95 задержки OPA, мс','1000 * histogram_quantile(0.95, sum by (le,mode) (rate(http_request_duration_seconds_bucket[1m])))','timeseries','ms'),('Доступность сборщика метрик','up{job="audit-exporter"}','stat','short')]
panels=[]
for i,(title,q,typ,unit) in enumerate(queries):
    panels.append({'id':i+1,'title':title,'type':typ,'gridPos':{'x':12*(i%2),'y':9*(i//2),'w':12,'h':9},'datasource':{'type':'prometheus','uid':'prometheus'},'targets':[{'refId':'A','expr':q,'instant':typ in ('table','stat'),'range':typ=='timeseries','format':'table' if typ=='table' else 'time_series'}],'fieldConfig':{'defaults':{'unit':unit},'overrides':[]}})
cm('grafana-datasource',M,{'datasource.yaml':'''apiVersion: 1
datasources:
  - name: Prometheus
    uid: prometheus
    type: prometheus
    access: proxy
    url: http://prometheus.monitoring.svc:9090
    isDefault: true
    jsonData:
      timeInterval: 5s
'''})
cm('grafana-provider',M,{'provider.yaml':'''apiVersion: 1
providers:
  - name: kvant
    type: file
    options:
      path: /var/lib/grafana/dashboards
'''})
cm('grafana-dashboard',M,{'kvant.json':json.dumps({'title':'КВАНТ — мониторинг паттерна безопасности','uid':'kvant-lab','schemaVersion':39,'version':1,'refresh':'5s','time':{'from':'now-15m','to':'now'},'panels':panels},ensure_ascii=False)})
deploy('grafana',M,[container('grafana','grafana/grafana:11.6.0',3000,env=[{'name':'GF_SECURITY_ADMIN_PASSWORD','valueFrom':{'secretKeyRef':{'name':'grafana-admin','key':'password'}}}],volumeMounts=[mount('ds','/etc/grafana/provisioning/datasources'),mount('provider','/etc/grafana/provisioning/dashboards'),mount('dash','/var/lib/grafana/dashboards')])],[vol('ds','configMap','grafana-datasource'),vol('provider','configMap','grafana-provider'),vol('dash','configMap','grafana-dashboard')]); service('grafana',M,3000,3000,30300)
(P/'cluster.json').write_text(json.dumps({'apiVersion':'v1','kind':'List','items':objs},ensure_ascii=False,indent=2))
