"""Model v2 = v1 features + money-flow features. LOIO over labelled incidents (dev 16 + test2 15), with ablation."""
import sys, numpy as np; sys.path.insert(0, ".")
from txfeat import *
from rules_explore import prep
from flowfeat import flows
from tx_model import vec, block_max, LogisticRegression
def build2(names):
    D = {}
    for n in names:
        P = prep(n); n0 = INCIDENTS[n]["block"]; ex = INCIDENTS[n]["tx"].lower()
        X, y, blk = [], [], []
        for i, rows in enumerate(P):
            fl = flows(n0 - PRE + i, rows)
            for r in rows:
                X.append(vec(r) + fl[r["hash"]]); y.append(int(i == PRE and r["hash"] == ex)); blk.append(i)
        D[n] = (np.array(X), np.array(y), np.array(blk))
    return D
def loio(D, names, cols, fprs=(0.01, 0.02, 0.05), C=1.0):
    det = {f: [] for f in fprs}
    for hold in names:
        tr = [n for n in names if n != hold]
        X = np.vstack([D[n][0][:, cols] for n in tr]); y = np.concatenate([D[n][1] for n in tr]); mu, sd = X.mean(0), X.std(0) + 1e-9
        clf = LogisticRegression(C=C, class_weight="balanced", max_iter=3000).fit((X - mu) / sd, y)
        bg = []
        for n in tr:
            bm = block_max(clf.decision_function((D[n][0][:, cols] - mu) / sd), D[n][2]); bg += [bm[b] for b in range(20, PRE) if b in bm]
        s = clf.decision_function((D[hold][0][:, cols] - mu) / sd); e = s[D[hold][1] == 1][0]
        for f in fprs: det[f].append(bool(e > np.quantile(bg, 1 - f)))
    return det
if __name__ == "__main__":
    names = [n for n, i in INCIDENTS.items() if i["split"] in ("test", "test2")]
    D = build2(names); V1 = list(range(14)); ALL = list(range(20))
    for lab, cols in (("v1 (structure+freshness)", V1), ("v2 (+money flow)", ALL), ("flow only", list(range(14, 20)))):
        d = loio(D, names, cols)
        print(f"{lab:26s} " + "  ".join(f"@{f*100:.0f}%: {sum(v)}/{len(names)}" for f, v in d.items()))
