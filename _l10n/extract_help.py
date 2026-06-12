# -*- coding: utf-8 -*-
import ast, os, json
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F=os.path.join(ROOT,"lib","parse","cmdline.py")
src=open(F,encoding="utf-8").read()
recs=[]
class V(ast.NodeVisitor):
    def visit_Call(s,n):
        for kw in n.keywords:
            if kw.arg=="help" and isinstance(kw.value,ast.Constant) and isinstance(kw.value.value,str):
                nd=kw.value
                recs.append({"file":"lib/parse/cmdline.py","lineno":nd.lineno,"col":nd.col_offset,"end_lineno":nd.end_lineno,"end_col":nd.end_col_offset,"raw":ast.get_source_segment(src,nd),"value":nd.value})
        s.generic_visit(n)
V().visit(ast.parse(src))
json.dump(recs,open(ROOT+"/_l10n/records3.json","w",encoding="utf-8"),ensure_ascii=False,indent=1)
vals=[]; seen=set()
for r in recs:
    if r["value"] not in seen: seen.add(r["value"]); vals.append(r["value"])
json.dump({"id2en":vals},open(ROOT+"/_l10n/ids3.json","w",encoding="utf-8"),ensure_ascii=False)
for i,v in enumerate(vals): print("%d| %s"%(i,v))
print("### unique:",len(vals),"records:",len(recs))
