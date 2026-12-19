"""Money-flow features per tx from ERC-20 Transfer logs (receipts). For X in {sender, target}: per token net = in - out."""
import math, os, sys, numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from rcpt_fetch import get_r
a20 = lambda t: "0x" + t[-40:].lower()
def flows(n, rows):
    R = {x["h"].lower(): x["logs"] for x in get_r(n)}; out = {}
    for r in rows:
        L = R.get(r["hash"], []); X = {r["from"], r["to"]} - {""}
        vol = {}; net = {}                                  # token -> total volume ; (X,token) -> net
        for l in L:
            try: amt = int(l["d"], 16) if l["d"] not in ("0x", "") else 0
            except ValueError: amt = 0
            tok, fr, to = l["a"].lower(), a20(l["t"][1]), a20(l["t"][2])
            vol[tok] = vol.get(tok, 0) + amt
            for x in X:
                if to == x: net[(x, tok)] = net.get((x, tok), 0) + amt
                if fr == x: net[(x, tok)] = net.get((x, tok), 0) - amt
        prof = [(v / vol[tok]) for (x, tok), v in net.items() if v > 0 and vol.get(tok)]
        loss = [(-v / vol[tok]) for (x, tok), v in net.items() if v < 0 and vol.get(tok)]
        inn = {(x, t) for (x, t), v in net.items()}; 
        rt = sum(1 for tok in vol if any(sum(1 for l in L if l["a"].lower() == tok and a20(l["t"][2]) == x) and sum(1 for l in L if l["a"].lower() == tok and a20(l["t"][1]) == x) for x in X))
        out[r["hash"]] = [math.log1p(len(L)), math.log1p(len(vol)), math.log1p(len(prof)), max(prof, default=0.0), max(loss, default=0.0), math.log1p(rt)]
    return out
