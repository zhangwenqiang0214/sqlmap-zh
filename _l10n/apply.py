# -*- coding: utf-8 -*-
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def pyliteral(s):
    out = s.replace("\\","\\\\").replace('"','\\"').replace("\n","\\n").replace("\t","\\t").replace("\r","\\r")
    return '"' + out + '"'

def load_trans():
    ids = json.load(open(os.path.join(ROOT,"_l10n","ids.json"),encoding="utf-8"))["id2en"]
    en2zh = {}
    path = os.path.join(ROOT,"_l10n","trans.json")
    if os.path.exists(path):
        data = json.load(open(path,encoding="utf-8"))
        for k, zh in data.items():
            try: i = int(k)
            except: continue
            if zh is None or zh == "": continue
            if zh == "∅": zh = ""   # sentinel: translate to empty string
            en = ids[i]
            if zh == en: continue
            en2zh[en] = zh
    return en2zh

def line_offsets(src):
    offs = [0]
    for ch in src:
        offs.append(offs[-1]+1)
    return offs

def pos_to_idx(src, lineno, col):
    # lineno 1-based, col 0-based (byte? ast uses utf-8 byte offsets for col!)
    # We work on text; ast col_offset is a UTF-8 byte offset. Convert.
    lines = src.split("\n")
    idx = 0
    for i in range(lineno-1):
        idx += len(lines[i].encode("utf-8")) + 1  # +1 for \n
    idx += col
    return idx  # this is a BYTE index

def main():
    en2zh = load_trans()
    recs = json.load(open(os.path.join(ROOT,"_l10n","records.json"),encoding="utf-8"))
    byfile = {}
    for r in recs:
        byfile.setdefault(r["file"], []).append(r)
    changed_files = 0; changed_spans = 0
    for relf, rs in byfile.items():
        f = os.path.join(ROOT, relf)
        raw = open(f,"rb").read()
        text = raw.decode("utf-8")
        # work in bytes for position accuracy
        b = raw
        # build splices
        splices = []
        for r in rs:
            zh = en2zh.get(r["value"])
            if zh is None: continue
            start = pos_to_idx(text, r["lineno"], r["col"])
            end = pos_to_idx(text, r["end_lineno"], r["end_col"])
            seg = b[start:end].decode("utf-8")
            if seg != r["raw"]:
                # mismatch -> skip for safety
                print("SKIP mismatch %s:%d expected %r got %r" % (relf, r["lineno"], r["raw"][:40], seg[:40]), file=sys.stderr)
                continue
            newlit = pyliteral(zh).encode("utf-8")
            splices.append((start, end, newlit))
        if not splices: continue
        # apply descending
        splices.sort(key=lambda x:(x[0], x[1]), reverse=True)
        # dedupe overlapping identical starts
        out = b
        last_start = None
        for start,end,newlit in splices:
            if last_start is not None and end > last_start:
                continue
            out = out[:start] + newlit + out[end:]
            last_start = start
            changed_spans += 1
        open(f,"wb").write(out)
        changed_files += 1
    print("changed files:", changed_files, "spans:", changed_spans, "translations available:", len(en2zh))

if __name__ == "__main__":
    main()
