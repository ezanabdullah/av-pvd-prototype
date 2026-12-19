# AV-PVD live-chain replay: experiment scripts

Requires python3.11 with numpy, scikit-learn; the AV-PVD prototype at ~/av-pvd-prototype (adaptive_depth option in risk.py).
Public archive RPC (no key): https://eth.drpc.org (override with AVPVD_RPC).

Order:
1. discover_incidents.py / discover_test2.py / discover_test3.py  -> incident lists (incidents*.json; frozen lists included)
2. live_fetch.py   -> block + callTracer traces into live_cache/ (about 3-5 GB)
3. rcpt_fetch.py   -> receipts (ERC-20 Transfer logs)
4. live_replay.py / live_eval.py -> block-level detectors on real blocks (dev)
5. tx_level_diag.py, rules_explore.py, tx_model.py, tx_model2.py -> development analyses
6. final_eval.py (round 1, held-out set 1), final_eval3.py (round 2, held-out set 2), baselines_test2.py
7. gen_tables.py   -> LaTeX tables for the paper
Result files: final_eval_results.json, final_eval3_results.json, baselines_test2_results.json, live_eval_results.json, tx_level_diag.json
Note: discover_*.py and gen_tables.py read DeFiHackLabs READMEs saved under /tmp/dhl_<year>.md (downloaded from the DeFiHackLabs repo).
