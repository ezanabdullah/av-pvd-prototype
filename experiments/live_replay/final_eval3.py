"""FINAL held-out evaluation on the 20 frozen test3 incidents (run ONCE). Model v2 (20 features, logistic regression C=1) and
thresholds are fixed from the 31 labelled dev incidents (former dev + test2). Block-level baselines use dev-quantile thresholds."""
import sys, json, math, os, numpy as np; sys.path.insert(0, ".")
from tx_model2 import build2, block_max, LogisticRegression
from txfeat import INCIDENTS, PRE
dev = [n for n, i in INCIDENTS.items() if i["split"] in ("test", "test2")]; t3 = [n for n, i in INCIDENTS.items() if i["split"] == "test3"]
Dd, Dt = build2(dev), build2(t3); FPRS = (0.01, 0.02, 0.05)
def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)); return (round((c - r) / d, 2), round((c + r) / d, 2))
def run(cols, label):
    def fit(names):
        X = np.vstack([Dd[n][0][:, cols] for n in names]); y = np.concatenate([Dd[n][1] for n in names]); mu, sd = X.mean(0), X.std(0) + 1e-9
        return LogisticRegression(C=1.0, class_weight="balanced", max_iter=3000).fit((X - mu) / sd, y), mu, sd
    oof = []
    for hold in dev:
        clf, mu, sd = fit([n for n in dev if n != hold]); bm = block_max(clf.decision_function((Dd[hold][0][:, cols] - mu) / sd), Dd[hold][2]); oof += [bm[b] for b in range(20, PRE) if b in bm]
    tau = {f: float(np.quantile(oof, 1 - f)) for f in FPRS}; clf, mu, sd = fit(dev); per = {}
    for n in t3:
        X, y, b = Dt[n]; s = clf.decision_function((X[:, cols] - mu) / sd); bm = block_max(s, b); ex = float(s[y == 1][0]); bgs = [bm[k] for k in range(20, PRE) if k in bm]
        per[n] = {"rank": 1 + sum(1 for v in bgs if v >= ex), **{f"det@{f}": bool(ex > tau[f]) for f in FPRS}, **{f"fp@{f}": sum(1 for v in bgs if v > tau[f]) for f in FPRS}, "bg": len(bgs)}
    summ = {}
    for f in FPRS:
        k = sum(r[f"det@{f}"] for r in per.values()); fp = sum(r[f"fp@{f}"] for r in per.values()); nb = sum(r["bg"] for r in per.values())
        summ[str(f)] = {"detected": k, "of": len(t3), "ci95": wilson(k, len(t3)), "fp_block_rate": fp / nb}
        print(f"{label:28s} @{f*100:.0f}%: detected {k}/{len(t3)} CI{wilson(k, len(t3))}  observed FP block rate {fp/nb*100:.1f}%")
    return {"tau": tau, "per_incident": per, "summary": summ}
res = {"v2_structure+freshness+flow": run(list(range(20)), "v2 (with money flow)"), "v1_structure+freshness": run(list(range(14)), "v1 (no money flow)")}
for n, r in res["v2_structure+freshness+flow"]["per_incident"].items(): print(f"  {n:30s} rank={r['rank']:4d} " + " ".join(f"{f}:{'X' if r[f'det@{f}'] else '.'}" for f in FPRS))
# block-level baselines at matched operating points
from live_replay import run as brun
cache = "series_all.json"
if os.path.exists(cache): S = json.load(open(cache))
else:
    S = {n: {d: [float(x) for x in s] for d, s in brun(n, INCIDENTS[n])["series"].items()} for n in INCIDENTS if INCIDENTS[n]["split"] in ("dev", "test", "test2", "test3")}
    json.dump(S, open(cache, "w"))
devall = [n for n, i in INCIDENTS.items() if i["split"] in ("dev", "test", "test2")]; base = {}
for d in S[devall[0]]:
    base[d] = {}
    for f in FPRS:
        tau = float(np.quantile([x for n in devall for x in S[n][d][20:PRE]], 1 - f)); k = sum(S[n][d][PRE] > tau for n in t3); fp = sum(1 for n in t3 for x in S[n][d][20:PRE] if x > tau)
        base[d][str(f)] = {"detected": int(k), "fp_block_rate": fp / (len(t3) * 80)}
    print(f"{d:40s} " + "  ".join(f"@{f*100:.0f}%: {base[d][str(f)]['detected']:2d}/{len(t3)} fp={base[d][str(f)]['fp_block_rate']*100:4.1f}%" for f in FPRS))
res["block_level_baselines"] = base
json.dump(res, open("final_eval3_results.json", "w"), indent=1)
