"""FINAL held-out evaluation on the 15 frozen test2 incidents (run once). Model + thresholds fixed from the 16 dev incidents."""
import sys, json, math, numpy as np; sys.path.insert(0, ".")
from tx_model import build, block_max, LogisticRegression
from txfeat import INCIDENTS, PRE
dev = [n for n, i in INCIDENTS.items() if i["split"] == "test"]; t2 = [n for n, i in INCIDENTS.items() if i["split"] == "test2"]
Dd, Dt = build(dev), build(t2)
FPRS = (0.01, 0.02, 0.05)
def fit(names, D):
    X = np.vstack([D[n][0] for n in names]); y = np.concatenate([D[n][1] for n in names]); mu, sd = X.mean(0), X.std(0) + 1e-9
    return LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000).fit((X - mu) / sd, y), mu, sd
oof = []
for hold in dev:                                    # out-of-fold background block-max scores -> thresholds
    clf, mu, sd = fit([n for n in dev if n != hold], Dd); bm = block_max(clf.decision_function((Dd[hold][0] - mu) / sd), Dd[hold][2])
    oof += [bm[b] for b in range(20, PRE) if b in bm]
tau = {f: float(np.quantile(oof, 1 - f)) for f in FPRS}
clf, mu, sd = fit(dev, Dd)
def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)); return (c - r) / d, (c + r) / d
res = {"tau": tau, "per_incident": {}, "summary": {}}
for n in t2:
    X, y, b = Dt[n]; s = clf.decision_function((X - mu) / sd); bm = block_max(s, b)
    ex = float(s[y == 1][0]) if y.sum() else None
    bgs = [bm[k] for k in range(20, PRE) if k in bm]
    res["per_incident"][n] = {"exploit_score": ex, "rank_among_bg_blocks": 1 + sum(1 for v in bgs if v >= ex) if ex is not None else None,
        **{f"det@{f}": bool(ex is not None and ex > tau[f]) for f in FPRS}, **{f"fp_blocks@{f}": sum(1 for v in bgs if v > tau[f]) for f in FPRS}, "bg_blocks": len(bgs)}
for f in FPRS:
    k = sum(r[f"det@{f}"] for r in res["per_incident"].values()); fp = sum(r[f"fp_blocks@{f}"] for r in res["per_incident"].values()); nb = sum(r["bg_blocks"] for r in res["per_incident"].values())
    lo, hi = wilson(k, len(t2)); res["summary"][f"{f}"] = {"detected": k, "of": len(t2), "ci95": [lo, hi], "fp_block_rate": fp / nb, "fp_blocks": fp, "bg_blocks": nb}
    print(f"tx-model @ nominal {f*100:.0f}% : detected {k}/{len(t2)} (95% CI {lo:.2f}-{hi:.2f}), observed FP block rate {fp/nb*100:.1f}% ({fp}/{nb})")
for n, r in res["per_incident"].items(): print(f"  {n:28s} rank={r['rank_among_bg_blocks']} " + " ".join(f"{f}:{'X' if r[f'det@{f}'] else '.'}" for f in FPRS))
json.dump(res, open("final_eval_results.json", "w"), indent=1)
