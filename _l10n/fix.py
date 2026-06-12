# -*- coding: utf-8 -*-
import ast, os, json
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# buggy python-value -> corrected (占位符顺序与英文参数一致)
FIX={
 "在 %.2f 秒内执行了 %d 个查询%s":"执行了 %d 个查询%s，耗时 %.2f 秒",
 "在 '%s' 处找不到 anti-CSRF 令牌 '%s'":"anti-CSRF 令牌 '%s' 无法在 '%s' 处找到",
 "表 '%s' 的列 '%s' 将不会 ":"列 '%s'（位于表 '%s'）将不会 ",
 "正在从调试脚本 %s 生成分块文件 %s\\%s":"正在生成分块文件 %s\\%s，来自调试脚本 %s",
 "正在恢复哈希 '%s' 的口令 '%s'":"正在恢复口令 '%s'（哈希 '%s'）",
 "已获取列 '%s' 的注释 '%s'":"已获取注释 '%s'，针对列 '%s'",
 "已获取表 '%s' 的注释 '%s'":"已获取注释 '%s'，针对表 '%s'",
 "无法在 '%s' 处找到 anti-CSRF 令牌 '%s'":"无法找到 anti-CSRF 令牌 '%s'，于 '%s'",
 "SQL 文件 '%s' 中存在未解析的变量%s '%s'":"未解析的变量%s '%s'，位于 SQL 文件 '%s' 中",
}
def pylit(s):
    return '"'+s.replace("\\","\\\\").replace('"','\\"').replace("\n","\\n").replace("\t","\\t").replace("\r","\\r")+'"'
def pos(text,ln,col):
    lines=text.split("\n"); idx=0
    for i in range(ln-1): idx+=len(lines[i].encode("utf-8"))+1
    return idx+col
files=["sqlmap.py","sqlmapapi.py"]
for d in ("lib","plugins"):
    for dp,_,fns in os.walk(os.path.join(ROOT,d)):
        if "thirdparty" in dp: continue
        for fn in fns:
            if fn.endswith(".py"): files.append(os.path.relpath(os.path.join(dp,fn),ROOT))
total=0
for rel in files:
    f=os.path.join(ROOT,rel); b=open(f,"rb").read(); text=b.decode("utf-8")
    try: tree=ast.parse(text)
    except: continue
    spl=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.Constant) and isinstance(node.value,str) and node.value in FIX:
            s=pos(text,node.lineno,node.col_offset); e=pos(text,node.end_lineno,node.end_col_offset)
            spl.append((s,e,pylit(FIX[node.value]).encode("utf-8")))
    if not spl: continue
    spl.sort(key=lambda x:x[0],reverse=True)
    out=b
    for s,e,nl in spl: out=out[:s]+nl+out[e:]; total+=1
    open(f,"wb").write(out); print("fixed",total,"in",rel)
print("total spans fixed:",total)
