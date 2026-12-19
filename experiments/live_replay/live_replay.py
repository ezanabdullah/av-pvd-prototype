"""Live-chain replay: run AV-PVD and baselines on REAL Ethereum blocks around three incidents.
Reads the cache written by live_fetch.py. For each incident: 100 history blocks + the first exploit block + 3 more.
Protocol (same as the synthetic study): each detector's threshold is the largest score in the 50 blocks
immediately before the exploit (blocks idx 50-99), i.e. the zero-false-alert operating point; detection means the
first exploit block (idx 100) scores above it. AV-PVD is also reported at the fixed reference threshold 0.40.
Baselines: gas / depth / value-entropy rules, Isolation Forest (fit on idx 0-49), and a call-trace reentrancy rule
that approximates ECFChecker/Sereum at the call-graph level (no storage-level ECF check)."""
import json, math, os, statistics as st, sys
import numpy as np
from sklearn.ensemble import IsolationForest

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.expanduser("~/av-pvd-prototype")
sys.path.insert(0, PROTO); sys.path.insert(0, HERE)
from av_pvd.models import Block, Transaction            # noqa: E402
from av_pvd.monitor import AVPVDMonitor                 # noqa: E402
from av_pvd.risk import RiskComputer                    # noqa: E402
from av_pvd.vscore import VScoreEngine                  # noqa: E402
from live_fetch import INCIDENTS, PRE, POST, get        # noqa: E402

TAU = 0.40
h = lambda x: int(x, 16) if isinstance(x, str) else 0


def depth_and_reentry(frame, stack=()):
    """Return (max call depth, number of re-entrant CALLs) for a callTracer frame tree."""
    to = (frame.get("to") or "").lower()
    ft = frame.get("type", "CALL")
    reent = 1 if (ft in ("CALL", "CALLCODE") and to and to in stack[:-1] and len(stack) > 0 and stack[-1] != to) else 0
    s2 = stack + (to,)
    d, r = 1, reent
    for c in frame.get("calls", []) or []:
        cd, cr = depth_and_reentry(c, s2)
        d, r = max(d, 1 + cd), r + cr
    return d, r


def load(n):
    d = get(n); b = d["block"]; tr = {t["txHash"]: t["result"] for t in d["trace"] if "result" in t}
    txs, reent = [], 0
    for i, t in enumerate(b["transactions"]):
        res = tr.get(t["hash"], {})
        depth, re_n = depth_and_reentry(res, ()) if res else (1, 0)
        reent = max(reent, re_n)
        inp = t.get("input", "0x")
        txs.append(Transaction(tx_hash=t["hash"], from_addr=t["from"], to_addr=t.get("to"), value_wei=h(t["value"]),
                               gas_used=h(res.get("gasUsed", t["gas"])) if res else h(t["gas"]),
                               gas_price=h(t.get("gasPrice", "0x0")), call_depth=depth, input_data=inp,
                               is_contract_call=len(inp) > 2 or bool(res.get("calls")), block_number=n, tx_index=i))
    return Block(number=n, timestamp=h(b["timestamp"]), transactions=txs), reent


def feats(b):
    depths = [t.call_depth for t in b.transactions if t.is_contract_call]
    return [b.mean_gas_used, max(depths) if depths else 0, RiskComputer._block_value_entropy(b),
            len(b.transactions), math.log1p(sum(t.value_wei for t in b.transactions))]


def rolling_z(series, absval=False, w=50, minn=5):
    out = []
    for i, x in enumerate(series):
        hh = series[max(0, i - w):i]
        if len(hh) < minn:
            out.append(0.0); continue
        z = (x - st.mean(hh)) / (st.stdev(hh) or 1e-9)
        out.append(abs(z) if absval else z)
    return out


def run(name, inc):
    n0 = inc["block"]; ns = list(range(n0 - PRE, n0 + POST + 1))
    blocks, reent = zip(*[load(n) for n in ns])
    mon = AVPVDMonitor(threshold=TAU, verbose=False, on_alert=lambda a: None)
    vs = [mon.process_block(b)[0] for b in blocks]
    F = np.array([feats(b) for b in blocks])
    mon2 = AVPVDMonitor(vscore_engine=VScoreEngine(threshold=TAU, risk_computer=RiskComputer(adaptive_depth=True)),
                        verbose=False, on_alert=lambda a: None)
    vs2 = [mon2.process_block(b)[0] for b in blocks]
    sc = {"AV-PVD": vs, "AV-PVD (adaptive depth)": vs2}
    sc["Gas z-score rule"] = rolling_z(list(F[:, 0]))
    sc["Call-depth rule"] = list(F[:, 1])
    sc["Value-entropy z-score rule"] = rolling_z(list(F[:, 2]), absval=True)
    mu, sd = F[:50].mean(0), F[:50].std(0) + 1e-9
    iso = IsolationForest(n_estimators=100, random_state=0).fit((F[:50] - mu) / sd)
    sc["Isolation Forest"] = list(-iso.score_samples((F - mu) / sd))
    sc["Call-trace reentrancy rule (ECF-style)"] = [float(x) for x in reent]
    res = {"incident": name, "first_exploit_block": n0, "tx_in_exploit_block": blocks[PRE].tx_count, "detectors": {}}
    for d, s in sc.items():
        bg = max(s[50:100]); atk = s[PRE]
        rank = 1 + sum(1 for x in s[:PRE] if x >= atk)   # rank of exploit block among the 101 blocks idx 0-100
        res["detectors"][d] = {"bg_max": bg, "exploit_block": atk, "max_exploit_window": max(s[PRE:]),
                               "detected_first_block": bool(atk > bg), "rank_of_exploit_block": rank}
    res["avpvd_adaptive_fp_at_tau"] = sum(1 for x in vs2[:PRE] if x >= TAU)
    res["avpvd_tau"] = {"tau": TAU, "false_alerts_idx0_99": sum(1 for x in vs[:PRE] if x >= TAU),
                        "alert_first_block": bool(vs[PRE] >= TAU), "alert_within_window": bool(max(vs[PRE:]) >= TAU)}
    res["series"] = {k: v for k, v in sc.items()}
    return res


if __name__ == "__main__":
    out = []
    for name, inc in INCIDENTS.items():
        r = run(name, inc); out.append(r)
        print(f"\n== {name} (block {r['first_exploit_block']}, {r['tx_in_exploit_block']} txs in exploit block)")
        for d, x in r["detectors"].items():
            print(f"  {d:40s} bg_max={x['bg_max']:9.3f} exploit_blk={x['exploit_block']:9.3f} "
                  f"detected={x['detected_first_block']!s:5s} rank={x['rank_of_exploit_block']}/101")
        print("  AV-PVD @tau=0.40:", r["avpvd_tau"])
    json.dump(out, open(os.path.join(HERE, "live_replay_results.json"), "w"), indent=1)
