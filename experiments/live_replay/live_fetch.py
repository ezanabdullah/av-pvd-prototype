"""Fetch real Ethereum mainnet blocks + call traces for the live-chain replay.
Uses the public archive endpoint eth.drpc.org (no API key): eth_getBlockByNumber (full txs) and
debug_traceBlockByNumber with callTracer. Responses are cached in live_cache/<block>.json so the
experiment is re-runnable offline. Usage: python3 live_fetch.py [incident-name ...]"""
import json, os, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "live_cache")
os.makedirs(CACHE, exist_ok=True)
RPC = os.environ.get("AVPVD_RPC", "https://eth.drpc.org")

# first block containing the exploit transaction(s); PRE blocks of history before it, POST after
INCIDENTS = {x["name"]: x for f in ("incidents.json", "incidents_test2.json", "incidents_test3.json")
             if os.path.exists(os.path.join(HERE, f)) for x in json.load(open(os.path.join(HERE, f)))}
PRE, POST = 100, 3


def rpc(method, params, tries=6):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for k in range(tries):
        try:
            req = urllib.request.Request(RPC, body, {"content-type": "application/json", "user-agent": "avpvd-replay/1.0"})
            r = json.load(urllib.request.urlopen(req, timeout=120))
            if "error" in r:
                raise RuntimeError(r["error"])
            return r["result"]
        except Exception as e:  # noqa: BLE001
            if k == tries - 1:
                raise
            time.sleep(2 ** k)


def get(n):
    p = os.path.join(CACHE, f"{n}.json")
    if os.path.exists(p):
        return json.load(open(p))
    blk = rpc("eth_getBlockByNumber", [hex(n), True])
    tr = rpc("debug_traceBlockByNumber", [hex(n), {"tracer": "callTracer"}])
    d = {"block": blk, "trace": tr}
    json.dump(d, open(p, "w"))
    return d


if __name__ == "__main__":
    names = sys.argv[1:] or list(INCIDENTS)
    for name in names:
        n0 = INCIDENTS[name]["block"]
        t = time.time()
        with ThreadPoolExecutor(4) as ex:
            list(ex.map(get, range(n0 - PRE, n0 + POST + 1)))
        print(f"{name}: blocks {n0-PRE}..{n0+POST} cached in {time.time()-t:.0f}s", flush=True)
