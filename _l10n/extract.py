# -*- coding: utf-8 -*-
import ast, os, json, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET_DIRS = ["lib", "plugins"]

MSG_VARS = {"infoMsg","warnMsg","errMsg","debugMsg","logMsg"}
LOGGER_METHODS = {"info","warn","warning","error","debug","critical"}
MSG_FUNCS = {"singleTimeWarnMessage","singleTimeLogMessage","singleTimeDebugMessage",
             "readInput","dataToStdout"}

# records: list of dicts {file, lineno, col, end_lineno, end_col, raw, value}
records = []

def get_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l = get_str(node.left); r = get_str(node.right)
        if l is not None and r is not None:
            return l + r
    return None

def leftmost_str_node(node):
    """For 'tmpl' % (...) or 'a'+'b', return the string literal node to translate (single Constant), else None.
    We only translate when the whole literal part is a single ast.Constant string (so raw segment maps cleanly)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        # template % args  -> translate the template if it's a single Constant
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            return node.left
    return None

class V(ast.NodeVisitor):
    def __init__(self, file, src):
        self.file = file
        self.src = src
    def record(self, node):
        if node is None: return
        if not isinstance(node, ast.Constant): return
        val = node.value
        if not isinstance(val, str): return
        if not val.strip(): return
        seg = ast.get_source_segment(self.src, node)
        if seg is None: return
        records.append({
            "file": os.path.relpath(self.file, ROOT),
            "lineno": node.lineno, "col": node.col_offset,
            "end_lineno": node.end_lineno, "end_col": node.end_col_offset,
            "raw": seg, "value": val,
        })
    def visit_Assign(self, node):
        if any(isinstance(t, ast.Name) and t.id in MSG_VARS for t in node.targets):
            self.record(leftmost_str_node(node.value))
        self.generic_visit(node)
    def visit_AugAssign(self, node):
        if isinstance(node.target, ast.Name) and node.target.id in MSG_VARS:
            self.record(leftmost_str_node(node.value))
        self.generic_visit(node)
    def visit_Call(self, node):
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else None)
        if name in LOGGER_METHODS and isinstance(f, ast.Attribute) and node.args:
            self.record(leftmost_str_node(node.args[0]))
        elif name in MSG_FUNCS and node.args:
            self.record(leftmost_str_node(node.args[0]))
        self.generic_visit(node)

files = []
for d in TARGET_DIRS:
    for dp, _, fns in os.walk(os.path.join(ROOT, d)):
        if "thirdparty" in dp: continue
        for fn in fns:
            if fn.endswith(".py"):
                files.append(os.path.join(dp, fn))

for f in files:
    try:
        src = open(f, encoding="utf-8").read()
        V(f, src).visit(ast.parse(src))
    except Exception as e:
        print("ERR", f, e, file=sys.stderr)

json.dump(records, open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"records.json"),"w",encoding="utf-8"), ensure_ascii=False, indent=1)
uniq = {}
for r in records:
    uniq.setdefault(r["value"], 0); uniq[r["value"]] += 1
print("records:", len(records), "unique values:", len(uniq))
