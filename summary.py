import csv,glob,collections,math,sys,pathlib
files=glob.glob('evidence/baseline-*.csv')+glob.glob('evidence/protected-*.csv')
if not files: sys.exit('No client CSV files in evidence/')
rows=[r for f in files for r in csv.DictReader(open(f,encoding='utf-8'))]
def p95(vals): return sorted(vals)[math.ceil(.95*len(vals))-1] if vals else None
for mode in ('baseline','protected'):
    print('\nMODE:',mode)
    for ch in ('078','080','all'):
        rr=[r for r in rows if r['mode']==mode and (ch=='all' or r['channel']==ch)]
        if not rr: continue
        c=collections.Counter((r['expected_protected'],r['actual']) for r in rr)
        tp=c['deny','deny'];fn=c['deny','allow']; fp=c['allow','deny'];tn=c['allow','allow'];err=sum(v for (e,a),v in c.items() if a=='error')
        print(ch,'N=',len(rr),'TP=',tp,'FN=',fn,'FP=',fp,'TN=',tn,'ERROR=',err,'TPR=',f'{tp/(tp+fn):.2%}' if tp+fn else 'N/A','FPR=',f'{fp/(fp+tn):.2%}' if fp+tn else 'N/A')
    for name in sorted(set(r['scenario'] for r in rows if r['mode']==mode)):
        rr=[r for r in rows if r['mode']==mode and r['scenario']==name and r['actual']!='error']; vals=[float(r['elapsed_ms']) for r in rr]
        print(name, 'valid=',len(vals),'p95_ms=',round(p95(vals),3) if vals else 'N/A', 'outcomes=',dict(collections.Counter(r['actual'] for r in rr)))
if any(r['actual']=='error' for r in rows): print('\nWARNING: errors excluded from TP/FP/FN/TN; investigate before drawing conclusions.')
