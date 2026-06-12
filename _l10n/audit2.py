import ast, os, json, re, subprocess
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MSG_VARS={"msg","message","question","choice","_msg"}
def cjk(s): return any('一'<=c<='鿿' for c in s)
def leftmost(n):
    if isinstance(n,ast.Constant) and isinstance(n.value,str): return n
    if isinstance(n,ast.BinOp) and isinstance(n.op,ast.Mod) and isinstance(n.left,ast.Constant) and isinstance(n.left.value,str): return n.left
    return None
def gitshow(rel):
    return subprocess.run(["git","show","HEAD:%s"%rel],cwd=ROOT,capture_output=True,text=True).stdout
vals=[]; seen=set()
class V(ast.NodeVisitor):
    def __init__(s,src): s.src=src
    def rec(s,node):
        if not isinstance(node,ast.Constant) or not isinstance(node.value,str): return
        v=node.value
        if not v.strip() or not re.search(r"[A-Za-z]{2,}",v) or cjk(v): return
        if v not in seen: seen.add(v); vals.append(v)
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
    src=gitshow(rel)
    if not src: continue
    try: V(src).visit(ast.parse(src))
    except Exception as e: pass
json.dump({"id2en":vals},open(ROOT+"/_l10n/ids4_orig.json","w",encoding="utf-8"),ensure_ascii=False)
print("reconstructed ids4_orig:",len(vals))
