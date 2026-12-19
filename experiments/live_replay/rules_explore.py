"""DEV-only exploration of a small pre-listed rule family (no test2 data touched)."""
import sys, bisect; sys.path.insert(0, ".")
from txfeat import *
def prep(nm):
    F = incident_feats(nm); seen_to = {}; seen_from = set(); hist_calls = []; out = []
    for i, blk in enumerate(F):
        rows = []
        for r in blk:
            r = dict(r); r["to_novel"] = (r["to"] not in seen_to) if r["to"] else True
            r["to_nsend"] = len(seen_to.get(r["to"], ())); r["from_new"] = r["from"] not in seen_from
            hc = hist_calls; r["calls_pct"] = (bisect.bisect_left(hc, r["calls"]) / len(hc)) if len(hc) > 500 else 0.0
            rows.append(r)
        for r in blk:
            seen_to.setdefault(r["to"], set()).add(r["from"]); seen_from.add(r["from"]); bisect.insort(hist_calls, r["calls"])
        out.append(rows)
    return out
RULES = {
 "R1 calls pct>=99.9": lambda r: r["calls_pct"] >= 0.999,
 "R2 fresh&novel-target": lambda r: r["nonce"] <= 5 and r["to_novel"] and not r["create"],
 "R3 fresh&(create|novel)&calls>=3": lambda r: r["nonce"] <= 5 and (r["create"] or r["to_novel"]) and r["calls"] >= 3,
 "R4 fresh&calls pct>=99": lambda r: r["nonce"] <= 5 and r["calls_pct"] >= 0.99,
 "R5 R1 or R3": lambda r: r["calls_pct"] >= 0.999 or (r["nonce"] <= 5 and (r["create"] or r["to_novel"]) and r["calls"] >= 3),
 "R6 fresh&nsend<=1&calls>=2": lambda r: r["nonce"] <= 5 and r["to_nsend"] <= 1 and r["calls"] >= 2,
 "R7 R1 or R6": lambda r: r["calls_pct"] >= 0.999 or (r["nonce"] <= 5 and r["to_nsend"] <= 1 and r["calls"] >= 2),
}
if __name__ == "__main__":
    names = [n for n, i in INCIDENTS.items() if i["split"] == "test"]   # 'test' here = the 16 former test incidents, now DEV
    P = {n: prep(n) for n in names}
    print(f"{'rule':36s} detected  alert-blocks per 100 (mean, in idx 20-99)")
    for rn, rf in RULES.items():
        det = []; fp = []
        for n in names:
            ex = INCIDENTS[n]["tx"].lower()
            det.append(any(rf(r) for r in P[n][PRE] if r["hash"] == ex))
            fp.append(sum(1 for blk in P[n][20:PRE] if any(rf(r) for r in blk)) / 80 * 100)
        print(f"{rn:36s} {sum(det):2d}/16   {sum(fp)/len(fp):5.1f}%   per-incident det: {''.join('X' if d else '.' for d in det)}")
