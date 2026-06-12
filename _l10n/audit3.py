import json, re
SPEC=re.compile(r"%[#0-9.\-+ ]*[a-zA-Z%]")
def specs(s): return SPEC.findall(s)
def load(idf,trf):
    ids=json.load(open(idf,encoding="utf-8"))["id2en"]
    tr=json.load(open(trf,encoding="utf-8"))
    return ids,tr
sets=[("main","_l10n/ids.json","_l10n/trans.json"),("msg","_l10n/ids4_orig.json","_l10n/trans4.json")]
print("########## A. 占位符序列不一致（崩溃风险）##########")
for tag,idf,trf in sets:
    ids,tr=load(idf,trf)
    for k,zh in tr.items():
        if zh in ("∅",None,""): continue
        i=int(k)
        if i>=len(ids): continue
        if specs(ids[i])!=specs(zh):
            print("[%s %s] EN=%s ZH=%s"%(tag,k,specs(ids[i]),specs(zh)))
            print("   EN:",ids[i].replace("\n","\\n")); print("   ZH:",zh.replace("\n","\\n"))
print("\n########## B. 含≥2 占位符的译文（核对是否语序互换）##########")
for tag,idf,trf in sets:
    ids,tr=load(idf,trf)
    for k,zh in tr.items():
        if zh in ("∅",None,""): continue
        i=int(k)
        if i>=len(ids): continue
        if len(specs(ids[i]))>=2:
            print("[%s %s] EN: %s"%(tag,k,ids[i].replace("\n","\\n")))
            print("        ZH: %s"%zh.replace("\n","\\n"))
