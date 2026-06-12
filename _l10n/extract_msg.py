# -*- coding: utf-8 -*-
import ast, os, json, re
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MSG_VARS={"msg","message","question","choice","_msg"}
def cjk(s): return any('一'<=c<='鿿' for c in s)
def leftmost(n):
    if isinstance(n,ast.Constant) and isinstance(n.value,str): return n
    if isinstance(n,ast.BinOp) and isinstance(n.op,ast.Mod) and isinstance(n.left,ast.Constant) and isinstance(n.left.value,str): return n.left
    return None
recs=[]
class V(ast.NodeVisitor):
    def __init__(s,f,src): s.f=f; s.src=src
    def rec(s,node):
        if not isinstance(node,ast.Constant) or not isinstance(node.value,str): return
        v=node.value
        if not v.strip() or not re.search(r"[A-Za-z]{2,}",v) or cjk(v): return
        seg=ast.get_source_segment(s.src,node)
        if seg is None: return
        recs.append({"file":os.path.relpath(s.f,ROOT),"lineno":node.lineno,"col":node.col_offset,"end_lineno":node.end_lineno,"end_col":node.end_col_offset,"raw":seg,"value":v})
    def visit_Assign(s,n):
        if any(isinstance(t,ast.Name) and t.id in MSG_VARS for t in n.targets): s.rec(leftmost(n.value))
        s.generic_visit(n)
    def visit_AugAssign(s,n):
        if isinstance(n.target,ast.Name) and n.target.id in MSG_VARS: s.rec(leftmost(n.value))
        s.generic_visit(n)
files=["sqlmap.py","sqlmapapi.py"]
for d in ("lib","plugins"):
    for dp,_,fns in os.walk(os.path.join(ROOT,d)):
        if "thirdparty" in dp: continue
        for fn in fns:
            if fn.endswith(".py"): files.append(os.path.relpath(os.path.join(dp,fn),ROOT))
for rel in files:
    f=os.path.join(ROOT,rel); src=open(f,encoding="utf-8").read()
    try: V(f,src).visit(ast.parse(src))
    except Exception as e: print("ERR",rel,e)
json.dump(recs,open(ROOT+"/_l10n/records4.json","w",encoding="utf-8"),ensure_ascii=False,indent=1)
vals=[]; seen=set()
for r in recs:
    if r["value"] not in seen: seen.add(r["value"]); vals.append(r["value"])
json.dump({"id2en":vals},open(ROOT+"/_l10n/ids4.json","w",encoding="utf-8"),ensure_ascii=False)
for i,v in enumerate(vals): print("%d| %s"%(i, v.replace("\n","\\n")))
print("### unique:",len(vals),"records:",len(recs))
