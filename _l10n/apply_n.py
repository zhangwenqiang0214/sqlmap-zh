# usage: apply_n.py <suffix>
import json, os, sys
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sfx=sys.argv[1]
def pylit(s): return '"'+s.replace("\\","\\\\").replace('"','\\"').replace("\n","\\n").replace("\t","\\t").replace("\r","\\r")+'"'
ids=json.load(open("%s/_l10n/ids%s.json"%(ROOT,sfx),encoding="utf-8"))["id2en"]
data=json.load(open("%s/_l10n/trans%s.json"%(ROOT,sfx),encoding="utf-8"))
en2zh={}
for k,zh in data.items():
    if zh in (None,""): continue
    if zh=="∅": zh=""
    en=ids[int(k)]
    if zh!=en: en2zh[en]=zh
recs=json.load(open("%s/_l10n/records%s.json"%(ROOT,sfx),encoding="utf-8"))
def idx(t,ln,c):
    L=t.split("\n"); i=0
    for k in range(ln-1): i+=len(L[k].encode("utf-8"))+1
    return i+c
byf={}
for r in recs: byf.setdefault(r["file"],[]).append(r)
spans=0
for rel,rs in byf.items():
    f=ROOT+"/"+rel; b=open(f,"rb").read(); t=b.decode("utf-8"); sp=[]
    for r in rs:
        zh=en2zh.get(r["value"])
        if zh is None: continue
        s=idx(t,r["lineno"],r["col"]); e=idx(t,r["end_lineno"],r["end_col"])
        if b[s:e].decode("utf-8")!=r["raw"]: print("SKIP",rel,r["lineno"]); continue
        sp.append((s,e,pylit(zh).encode("utf-8")))
    sp.sort(key=lambda x:x[0],reverse=True); out=b; last=None
    for s,e,nl in sp:
        if last is not None and e>last: continue
        out=out[:s]+nl+out[e:]; last=s; spans+=1
    open(f,"wb").write(out)
print("suffix",sfx,"spans:",spans,"translations:",len(en2zh))
