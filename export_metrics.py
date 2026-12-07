import json,pathlib,urllib.parse,urllib.request,datetime,sys
out=pathlib.Path('evidence');out.mkdir(exist_ok=True)
base='http://'+sys.argv[1]+':30900/api/v1/'
queries={'decisions':'sum by (channel,decision,mode) (access_decisions_total)','p95':'histogram_quantile(0.95, sum by (le,mode) (rate(http_request_duration_seconds_bucket[1m])))','scrape':'up{job="audit-exporter"}'}
for name,q in queries.items():
    with urllib.request.urlopen(base+'query?'+urllib.parse.urlencode({'query':q}),timeout=10) as r: data=json.load(r)
    (out/f'prom-{name}.json').write_text(json.dumps(data,indent=2));print(name, json.dumps(data['data']['result'],ensure_ascii=False))
# Save the last two hours of raw counter and histogram series, not just instant queries.
end=datetime.datetime.now(datetime.timezone.utc).timestamp()
for name,q in {'counters':'access_decisions_total','buckets':'http_request_duration_seconds_bucket','scrape':'up{job="audit-exporter"}'}.items():
    url=base+'query_range?'+urllib.parse.urlencode({'query':q,'start':end-7200,'end':end,'step':'5s'})
    with urllib.request.urlopen(url,timeout=20) as r: data=json.load(r)
    (out/f'prom-range-{name}.json').write_text(json.dumps(data,indent=2))
