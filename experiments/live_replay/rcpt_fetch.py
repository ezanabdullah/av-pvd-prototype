"""Fetch eth_getBlockReceipts for every cached incident block (token Transfer logs -> money-flow features)."""
import json, os, sys, time
from concurrent.futures import ThreadPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from live_fetch import INCIDENTS, PRE, POST, rpc, CACHE
def get_r(n):
    p = os.path.join(CACHE, f"r_{n}.json")
    if os.path.exists(p): return json.load(open(p))
    r = rpc("eth_getBlockReceipts", [hex(n)])
    slim = [{"h": x["transactionHash"], "logs": [{"a": l["address"], "t": l["topics"], "d": l["data"]} for l in x["logs"]
            if l["topics"] and l["topics"][0].startswith("0xddf252ad") and len(l["topics"]) == 3]} for x in r]
    json.dump(slim, open(p, "w")); return slim
if __name__ == "__main__":
    for name, inc in INCIDENTS.items():
        n0 = inc["block"]; t = time.time()
        with ThreadPoolExecutor(4) as ex: list(ex.map(get_r, range(n0 - PRE, n0 + POST + 1)))
        print(name, f"{time.time()-t:.0f}s", flush=True)
