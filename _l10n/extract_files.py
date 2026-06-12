# -*- coding: utf-8 -*-
import ast, os, json, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MSG_VARS = {"infoMsg","warnMsg","errMsg","debugMsg","logMsg"}
LOGGER_METHODS = {"info","warn","warning","error","debug","critical"}
MSG_FUNCS = {"singleTimeWarnMessage","singleTimeLogMessage","singleTimeDebugMessage","readInput","dataToStdout"}
records = []
def leftmost(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str): return node
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) and isinstance(node.left.value,str): return node.left
    return None
class V(ast.NodeVisitor):
    def __init__(s,f,src): s.f=f; s.src=src
    def rec(s,node):
        if not isinstance(node,ast.Constant) or not isinstance(node.value,str) or not node.value.strip(): return
        seg=ast.get_source_segment(s.src,node)
        if seg is None: return
        records.append({"file":os.path.relpath(s.f,ROOT),"lineno":node.lineno,"col":node.col_offset,"end_lineno":node.end_lineno,"end_col":node.end_col_offset,"raw":seg,"value":node.value})
    def visit_Assign(s,n):
        if any(isinstance(t,ast.Name) and t.id in MSG_VARS for t in n.targets): s.rec(leftmost(n.value))
        s.generic_visit(n)
    def visit_AugAssign(s,n):
        if isinstance(n.target,ast.Name) and n.target.id in MSG_VARS: s.rec(leftmost(n.value))
        s.generic_visit(n)
    def visit_Call(s,n):
        f=n.func; name=f.attr if isinstance(f,ast.Attribute) else (f.id if isinstance(f,ast.Name) else None)
        if name in LOGGER_METHODS and isinstance(f,ast.Attribute) and n.args: s.rec(leftmost(n.args[0]))
        elif name in MSG_FUNCS and n.args: s.rec(leftmost(n.args[0]))
        s.generic_visit(n)
for rel in sys.argv[1:]:
    f=os.path.join(ROOT,rel); src=open(f,encoding="utf-8").read()
    V(f,src).visit(ast.parse(src))
json.dump(records, open(os.path.join(ROOT,"_l10n","records2.json"),"w",encoding="utf-8"),ensure_ascii=False,indent=1)
vals=[]; seen=set()
for r in records:
    if r["value"] not in seen: seen.add(r["value"]); vals.append(r["value"])
json.dump({"id2en":vals}, open(os.path.join(ROOT,"_l10n","ids2.json"),"w",encoding="utf-8"),ensure_ascii=False)
for i,v in enumerate(vals): print("%d| %s"%(i, v.replace("\n","\\n")))
print("### total unique:", len(vals), "records:", len(records))
