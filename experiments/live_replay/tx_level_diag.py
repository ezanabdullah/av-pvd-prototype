"""Diagnostic (descriptive, no tuning): where does the known exploit transaction sit among ordinary transactions?
For each test incident, per-tx features from the call trace; percentile of the exploit tx vs ALL txs in the 100 blocks before it."""
import json, os, sys, bisect
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from live_fetch import INCIDENTS, PRE, get
h = lambda x: int(x, 16) if isinstance(x, str) else 0

def walk(f, st=()):
    to = (f.get("to") or "").lower(); n, addrs, d, re_ = 1, {to}, 1, 0
    r = 1 if (f.get("type") in ("CALL", "CALLCODE") and to in st[:-1] and st and st[-1] != to) else 0
    val = h(f.get("value", "0x0")); re_ += r
    for c in f.get("calls", []) or []:
        a, b, cd, cr, cv = walk(c, st + (to,)); n += a; addrs |= b; d = max(d, 1 + cd); re_ += cr; val += cv
    return n, addrs, d, re_, val

def feats(t):
    n, a, d, r, v = walk(t)
    return {"calls": n, "unique_contracts": len(a), "depth": d, "reentrant_calls": r, "gas_used": h(t.get("gasUsed", "0x0"))}

res = {}
for name, inc in INCIDENTS.items():
    if inc["split"] != "test": continue
    n0 = inc["block"]; bg = {}; ex = None
    for n in range(n0 - PRE, n0 + 1):
        d = get(n)
        for t in d["trace"]:
            if "result" not in t: continue
            f = feats(t["result"])
            if n == n0 and t["txHash"].lower() == inc["tx"].lower(): ex = f
            elif n < n0:
                for k, v in f.items(): bg.setdefault(k, []).append(v)
    if ex is None: print("exploit tx not traced:", name); continue
    pct = {}
    for k, vals in bg.items():
        vals.sort(); pct[k] = 100.0 * bisect.bisect_left(vals, ex[k]) / len(vals)
    res[name] = {"features": ex, "percentile": pct, "bg_txs": len(bg["calls"])}
    print(f"{name:30s} bg_txs={len(bg['calls']):6d} " + " ".join(f"{k}={ex[k]}({pct[k]:.1f}%)" for k in ex))
ks = ["calls", "unique_contracts", "depth", "reentrant_calls", "gas_used"]
print("\nincidents where exploit tx is above the 99.9th percentile of all prior txs:")
for k in ks: print(f"  {k:18s} {sum(1 for r in res.values() if r['percentile'][k] >= 99.9)}/{len(res)}")
json.dump(res, open(os.path.join(HERE, "tx_level_diag.json"), "w"), indent=1)
