"""Held-out live-chain evaluation. Dev incidents (3, seen while designing the adaptive-depth fix) calibrate the
fixed thresholds (Protocol B); the 16 test incidents are never used for any design or threshold decision.
Protocol A: per-incident zero-false-alert threshold = max score over the 50 blocks before the exploit (idx 50-99).
Protocol B: ONE fixed threshold per detector = max score over the dev incidents' idx 50-99 background; applied to test
incidents; also reports false alerts over test incidents' idx 20-99 (after warm-up).
Detection = exploit block (idx 100) scores strictly above the threshold."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from live_replay import run, PRE                       # noqa: E402
from live_fetch import INCIDENTS                       # noqa: E402

cache = os.path.join(HERE, "live_eval_series.json")
if os.path.exists(cache):
    S = json.load(open(cache))
else:
    S = {n: {d: [float(x) for x in s] for d, s in run(n, inc)["series"].items()} for n, inc in INCIDENTS.items()}
    json.dump(S, open(cache, "w"))
dets = list(next(iter(S.values())).keys())
dev = [n for n, i in INCIDENTS.items() if i["split"] == "dev"]; test = [n for n, i in INCIDENTS.items() if i["split"] == "test"]
out = {"test_incidents": test, "dev_incidents": dev, "detectors": {}}
print(f"{'detector':42s} | A: det/16  rank<=5 | B: tau   det/16  FP/test-bg  | dev A det/3")
for d in dets:
    A = [max(S[n][d][50:100]) < S[n][d][PRE] for n in test]
    R5 = [1 + sum(1 for x in S[n][d][:PRE] if x >= S[n][d][PRE]) <= 5 for n in test]
    tau = max(max(S[n][d][50:100]) for n in dev)
    B = [S[n][d][PRE] > tau for n in test]
    fp = sum(1 for n in test for x in S[n][d][20:100] if x > tau); nb = len(test) * 80
    devA = sum(max(S[n][d][50:100]) < S[n][d][PRE] for n in dev)
    out["detectors"][d] = {"A_detected": sum(A), "A_rank_le_5": sum(R5), "tau_B": tau, "B_detected": sum(B),
                           "B_false_alerts": fp, "B_bg_blocks": nb, "dev_A_detected": devA,
                           "A_per_incident": dict(zip(test, A)), "B_per_incident": dict(zip(test, B))}
    print(f"{d:42s} | {sum(A):3d}/{len(test)}   {sum(R5):3d}/{len(test)} | {tau:8.3f} {sum(B):3d}/{len(test)}  {fp:4d}/{nb} | {devA}/3")
json.dump(out, open(os.path.join(HERE, "live_eval_results.json"), "w"), indent=1)
