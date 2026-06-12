import json, re
SPEC=re.compile(r"%[#0-9.\-+ ]*[a-zA-Z%]")
def specs(s): return SPEC.findall(s)
def check(ids_file, trans_file, tag):
    ids=json.load(open(ids_file,encoding="utf-8"))["id2en"]
    tr=json.load(open(trans_file,encoding="utf-8"))
    bad=[]
    for k,zh in tr.items():
        if zh in ("∅",None,""): continue
        i=int(k)
        if i>=len(ids):
            print("WARN OOR key",tag,k,"len",len(ids)); continue
        en=ids[i]
        se,sz=specs(en),specs(zh)
        if se!=sz:
            bad.append((tag,k,se,sz,en,zh))
    return bad
allbad=check("_l10n/ids.json","_l10n/trans.json","main")+check("_l10n/ids4.json","_l10n/trans4.json","msg")
print("占位符不一致条目数:",len(allbad))
for tag,k,se,sz,en,zh in allbad:
    print("\n[%s id=%s] EN%s -> ZH%s"%(tag,k,se,sz))
    print("  EN:",en.replace("\n","\\n"))
    print("  ZH:",zh.replace("\n","\\n"))
