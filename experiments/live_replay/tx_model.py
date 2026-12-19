"""Tx-level detector: logistic regression on cheap per-tx features (structure + sender/target freshness).
Dev = 16 labelled incidents (leave-one-incident-out). Operating threshold = block-max-score quantile of the TRAINING
incidents' background so that ~FPR of blocks raise an alert. No test2 data is touched here."""
import sys, json, numpy as np; sys.path.insert(0, ".")
from txfeat import *
from rules_explore import prep
from sklearn.linear_model import LogisticRegression
FEATS = ["lc", "lg", "depth", "lu", "reent", "lre", "lnonce", "create", "lns", "novel", "cpct", "fnew", "lval", "lin"]
def vec(r):
    return [np.log1p(r["calls"]), np.log1p(r["gas"]), r["depth"], np.log1p(r["uniq"]), float(r["reent"] > 0), np.log1p(r["reent"]),
            np.log1p(r["nonce"]), float(r["create"]), np.log1p(r["to_nsend"]), float(r["to_novel"]), r["calls_pct"],
            float(r["from_new"]), np.log1p(r["value"]), np.log1p(r["inlen"])]
def build(names):
    D = {}
    for n in names:
        P = prep(n); ex = INCIDENTS[n]["tx"].lower() if INCIDENTS[n].get("tx") else None
        X, y, blk = [], [], []
        for i, rows in enumerate(P):
            for r in rows:
                X.append(vec(r)); y.append(int(i == PRE and r["hash"] == ex)); blk.append(i)
        D[n] = (np.array(X), np.array(y), np.array(blk))
    return D
def block_max(s, blk):
    m = {}
    for v, b in zip(s, blk): m[b] = max(m.get(b, -1e9), v)
    return m
if __name__ == "__main__":
    names = [n for n, i in INCIDENTS.items() if i["split"] == "test"]
    D = build(names)
    for fpr in (0.01, 0.02, 0.05):
        det = []
        for hold in names:
            tr = [n for n in names if n != hold]
            X = np.vstack([D[n][0] for n in tr]); y = np.concatenate([D[n][1] for n in tr])
            mu, sd = X.mean(0), X.std(0) + 1e-9
            clf = LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000).fit((X - mu) / sd, y)
            bg = []
            for n in tr:
                s = clf.decision_function((D[n][0] - mu) / sd); bm = block_max(s, D[n][2]); bg += [bm[b] for b in range(20, PRE) if b in bm]
            tau = np.quantile(bg, 1 - fpr)
            Xh, yh, bh = D[hold]; s = clf.decision_function((Xh - mu) / sd)
            det.append(bool(s[yh == 1][0] > tau))
        print(f"LOIO @ {fpr*100:.0f}% block alert rate: detected {sum(det)}/16  {''.join('X' if d else '.' for d in det)}")
