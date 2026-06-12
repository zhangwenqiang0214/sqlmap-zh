import json, sys, os
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
p=os.path.join(ROOT,"_l10n","trans.json")
data=json.load(open(p,encoding="utf-8")) if os.path.exists(p) else {}
new=json.load(sys.stdin)
for k,v in new.items():
    data[str(k)]=v
json.dump(data, open(p,"w",encoding="utf-8"), ensure_ascii=False, indent=0)
print("trans.json now has", len(data), "entries")
