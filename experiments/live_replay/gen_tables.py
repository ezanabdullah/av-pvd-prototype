"""Generate LaTeX tables/macros for the paper from the frozen result JSONs."""
import json, re, os, sys
sys.path.insert(0, ".")
OUT = sys.argv[1]; os.makedirs(OUT, exist_ok=True)
titles = {}
for y in (2021, 2022, 2023, 2024, 2025):
    for sec in re.split(r"\n(?=### 20\d{6})", open(f"/tmp/dhl_{y}.md").read()):
        m = re.match(r"### (\d{8})\s*-?\s*(.*)", sec)
        if m: titles.setdefault(m.group(1), []).append(m.group(2).strip())
def vtype(date, name):
    head = re.sub(r"\s*\(\d{4}.*\)$", "", name).split(" - ")[0].strip().lower()
    for t in titles.get(date, []):
        if t.lower().startswith(head[:12]):
            return t.split(" - ", 1)[1] if " - " in t else t
    return ""
def klass(v):
    s = v.lower()
    if "reentran" in s: return "Reentrancy"
    if any(k in s for k in ("private key", "rug", "compromis")): return "Key / rug pull"
    if any(k in s for k in ("flash", "price", "oracle", "round", "precision", "donate", "inflation", "manipul", "slippage", "liquidity", "dao")): return "Economic / price"
    return "Access / logic"
def esc(s): return s.replace("&", r"\&").replace("_", r"\_").replace("$", r"\$").replace("%", r"\%")
inc = {}
for f in ("incidents.json", "incidents_test2.json", "incidents_test3.json"):
    for x in json.load(open(f)): inc[x["name"]] = x
r1 = json.load(open("final_eval_results.json"))["per_incident"]; r2 = json.load(open("final_eval3_results.json"))
v2 = r2["v2_structure+freshness+flow"]["per_incident"]; v1 = r2["v1_structure+freshness"]["per_incident"]
rows = []; cls = {}
for n, x in inc.items():
    if x["split"] == "test2": r = r1[n]; res = (r["det@0.01"], r["det@0.02"], r["det@0.05"]); rnd = 1
    elif x["split"] == "test3": r = v2[n]; res = (r["det@0.01"], r["det@0.02"], r["det@0.05"]); rnd = 2
    else: continue
    v = vtype(x["date"], n); k = klass(v); cls[n] = (k, res, rnd)
    rows.append((rnd, x["date"], re.sub(r"\s*\(\d{4}[^)]*\)$", "", n), v, k, x["block"], res))
rows.sort(key=lambda r: (r[0], r[1]))
mark = lambda b: r"\checkmark" if b else "--"
with open(f"{OUT}/incident_table.tex", "w") as f:
    f.write("\\begin{table}[htbp]\\centering\\footnotesize\\caption{Held-out incidents and tx-level detector outcome. Round~1: model v1 (test set 1); Round~2: model v2 (test set 2). Columns give detection at the nominal 1\\%, 2\\% and 5\\% block-alert operating points. Vulnerability labels are DeFiHackLabs titles; class is assigned by keyword rules (Section~\\ref{sec:setup}).}\\label{tab:incidents}\n\\resizebox{\\columnwidth}{!}{\\begin{tabular}{clp{4.6cm}lrccc}\\toprule\nR & Incident & Vulnerability (DeFiHackLabs) & Class & Block & 1\\% & 2\\% & 5\\% \\\\\\midrule\n")
    for rnd, d, n, v, k, b, res in rows:
        f.write(f"{rnd} & {esc(n)} {d[:4]} & {esc(v[:48])} & {k} & {b} & {mark(res[0])} & {mark(res[1])} & {mark(res[2])} \\\\\n")
    f.write("\\bottomrule\\end{tabular}}\\end{table}\n")
from collections import defaultdict
agg = defaultdict(lambda: [0, 0, 0, 0])   # class -> [n, d1, d2, d5]
for n, (k, res, rnd) in cls.items():
    a = agg[k]; a[0] += 1; a[1] += res[0]; a[2] += res[1]; a[3] += res[2]
with open(f"{OUT}/class_table.tex", "w") as f:
    f.write("\\begin{table}[htbp]\\centering\\footnotesize\\caption{Detection by exploit class, pooling both rounds (35 held-out incidents; Round~1 uses v1, Round~2 uses v2).}\\label{tab:class}\n\\begin{tabular}{lcccc}\\toprule\nClass & Incidents & @1\\% & @2\\% & @5\\% \\\\\\midrule\n")
    tot = [0, 0, 0, 0]
    for k in ("Reentrancy", "Economic / price", "Access / logic", "Key / rug pull"):
        a = agg[k]; tot = [t + x for t, x in zip(tot, a)]
        f.write(f"{k} & {a[0]} & {a[1]} & {a[2]} & {a[3]} \\\\\n")
    f.write("\\midrule All & %d & %d & %d & %d \\\\\n\\bottomrule\\end{tabular}\\end{table}\n" % tuple(tot))
print(dict(agg), tot)
# detector comparison tables
b1 = json.load(open("baselines_test2_results.json")); b2 = r2["block_level_baselines"]
s1 = json.load(open("final_eval_results.json"))["summary"]; s2v2 = r2["v2_structure+freshness+flow"]["summary"]; s2v1 = r2["v1_structure+freshness"]["summary"]
def line(name, d, fprs=("0.01", "0.02", "0.05"), n=None):
    return name + " & " + " & ".join(f"{d[f]['detected']}/{n} ({d[f]['fp_block_rate']*100:.1f}\\%)" for f in fprs) + " \\\\\n"
for tag, b, n, txrows in (("round1", b1, 15, [("Tx-level detector v1 (this work)", {f: {"detected": s1[f]["detected"], "fp_block_rate": s1[f]["fp_block_rate"]} for f in s1})]),
                          ("round2", b2, 20, [("Tx-level detector v2, + money flow (this work)", {f: {"detected": s2v2[f]["detected"], "fp_block_rate": s2v2[f]["fp_block_rate"]} for f in s2v2}), ("Tx-level detector v1", {f: {"detected": s2v1[f]["detected"], "fp_block_rate": s2v1[f]["fp_block_rate"]} for f in s2v1})])):
    with open(f"{OUT}/cmp_{tag}.tex", "w") as f:
        f.write(f"\\begin{{table}}[htbp]\\centering\\footnotesize\\caption{{Round~{tag[-1]}: exploit-block detections out of {n} held-out incidents at three operating points (observed false-alert block rate in brackets). Thresholds are fixed from development incidents only.}}\\label{{tab:cmp_{tag}}}\n\\begin{{tabular}}{{lccc}}\\toprule\nDetector & @1\\% & @2\\% & @5\\% \\\\\\midrule\n")
        for nm, d in txrows: f.write(line(nm, d, n=n))
        f.write("\\midrule\n")
        for nm, d in b.items(): f.write(line(esc(nm), d, n=n))
        f.write("\\bottomrule\\end{tabular}\\end{table}\n")
print("done")
