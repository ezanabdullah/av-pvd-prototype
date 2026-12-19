"""Block-level detectors (AV-PVD original/adaptive, rules, IsoForest, ECF-style) on the frozen test2 incidents, at the same
operating points as the tx-model: tau = (1-f) quantile of the dev incidents' background block scores (idx 20-99)."""
import json, os, sys, numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from live_replay import run, PRE
from live_fetch import INCIDENTS
dev = [n for n, i in INCIDENTS.items() if i["split"] in ("dev", "test")]; t2 = [n for n, i in INCIDENTS.items() if i["split"] == "test2"]
Sd = json.load(open(os.path.join(HERE, "live_eval_series.json")))
St = {n: {d: [float(x) for x in s] for d, s in run(n, INCIDENTS[n])["series"].items()} for n in t2}
out = {}
for d in Sd[dev[0]]:
    row = {}
    for f in (0.01, 0.02, 0.05):
        tau = float(np.quantile([x for n in dev for x in Sd[n][d][20:PRE]], 1 - f))
        det = sum(St[n][d][PRE] > tau for n in t2); fp = sum(1 for n in t2 for x in St[n][d][20:PRE] if x > tau)
        row[str(f)] = {"detected": int(det), "fp_block_rate": fp / (len(t2) * 80)}
    out[d] = row
    print(f"{d:42s} " + "  ".join(f"@{f}: {row[f]['detected']:2d}/15 fp={row[f]['fp_block_rate']*100:4.1f}%" for f in row))
json.dump(out, open(os.path.join(HERE, "baselines_test2_results.json"), "w"), indent=1)
