"""Per-transaction features from cached block + call trace (shared by dev exploration and final detector)."""
import os, sys, pickle
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from live_fetch import INCIDENTS, PRE, POST, get
h = lambda x: int(x, 16) if isinstance(x, str) else 0

def walk(f, st=()):
    to = (f.get("to") or "").lower(); n, addrs, d, re_ = 1, {to}, 1, 0
    if f.get("type") in ("CALL", "CALLCODE") and to in st[:-1] and st and st[-1] != to: re_ = 1
    for c in f.get("calls", []) or []:
        a, b, cd, cr = walk(c, st + (to,)); n += a; addrs |= b; d = max(d, 1 + cd); re_ += cr
    return n, addrs, d, re_

def block_feats(n):
    d = get(n); b = d["block"]; tr = {t["txHash"]: t.get("result") for t in d["trace"]}
    rows = []
    for t in b["transactions"]:
        r = tr.get(t["hash"]) or {}
        calls, addrs, depth, re_ = walk(r) if r else (1, set(), 1, 0)
        rows.append({"hash": t["hash"].lower(), "from": t["from"].lower(), "to": (t.get("to") or "").lower(), "nonce": h(t["nonce"]),
                     "create": t.get("to") is None, "value": h(t["value"]) / 1e18, "gas": h(r.get("gasUsed", "0x0")) if r else h(t["gas"]),
                     "calls": calls, "uniq": len(addrs), "depth": depth, "reent": re_, "inlen": (len(t.get("input", "0x")) - 2) // 2})
    return rows

def incident_feats(name):
    p = os.path.join(HERE, "txfeat_cache", name.replace("/", "_").replace(" ", "_") + ".pkl")
    if os.path.exists(p): return pickle.load(open(p, "rb"))
    n0 = INCIDENTS[name]["block"]; out = [block_feats(n) for n in range(n0 - PRE, n0 + POST + 1)]
    os.makedirs(os.path.dirname(p), exist_ok=True); pickle.dump(out, open(p, "wb")); return out

if __name__ == "__main__":
    for nm, inc in INCIDENTS.items():
        if inc["split"] == "dev" or inc["split"] == "test":
            incident_feats(nm); print(nm, flush=True)
