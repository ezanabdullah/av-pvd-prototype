"""Frozen test3 list (2021-2025, loss>=$200K, not in dev/test2): Ethereum mainnet, DeFiHackLabs attack tx, date-verified.
(exp file forks "mainnet" and links an etherscan/phalcon(eth)/eigenphi attack tx), reported loss >= $500K, tx block date within
[report date - 10 d, report date + 1 d]. Written to incidents_test3.json BEFORE any detector is built."""
import json, re, sys, urllib.request, datetime as dt
sys.path.insert(0, ".")
from live_fetch import rpc
def money(s):
    s = s.replace(",", "")
    m = re.search(r"([\d.]+)\s*(k|m|million|b|billion)?\b", s, re.I)
    if not m or "$" not in s: return 0
    try: v = float(m.group(1))
    except ValueError: return 0
    u = (m.group(2) or "").lower()
    return v * {"k": 1e3, "m": 1e6, "million": 1e6, "b": 1e9, "billion": 1e9}.get(u, 1)
def get(url):
    return urllib.request.urlopen(url, timeout=60).read().decode("utf8", "ignore")
out = []
used = {x["tx"].lower() for f in ("incidents.json","incidents_test2.json") for x in json.load(open(f)) if x.get("tx")}
for y in (2021, 2022, 2023, 2024, 2025):
    t = open(f"/tmp/dhl_{y}.md").read()
    for sec in re.split(r"\n(?=### 20\d{6})", t):
        m = re.match(r"### (\d{8})\s*-?\s*(.*)", sec)
        if not m or m.group(1) < "20210101": continue
        lost = re.search(r"### Lost:\s*(.*)", sec)
        if not lost or money(lost.group(1)) < 2e5: continue
        f = re.search(r"\(\.\./\.\./(src/test/[^)]+\.sol)\)", sec)
        if not f: continue
        try: sol = get("https://raw.githubusercontent.com/SunWeb3Sec/DeFiHackLabs/main/" + f.group(1))
        except Exception as e: continue
        if '"mainnet"' not in sol: continue
        hs = list(dict.fromkeys(re.findall(r"(?:etherscan\.io/tx|explorer/tx/eth|eigenphi\.io/mev/eigentx)/(0x[0-9a-fA-F]{64})", sol + sec)))
        d0 = dt.datetime.strptime(m.group(1), "%Y%m%d")
        for h in hs:
            try:
                tx = rpc("eth_getTransactionByHash", [h]);
                if not tx: continue
                bn = int(tx["blockNumber"], 16); ts = int(rpc("eth_getBlockByNumber", [hex(bn), False])["timestamp"], 16)
            except Exception: continue
            bd = dt.datetime.utcfromtimestamp(ts)
            if h.lower() in used: break
            if d0 - dt.timedelta(days=10) <= bd <= d0 + dt.timedelta(days=1):
                out.append({"name": m.group(2).strip().split(" - ")[0] + f" ({m.group(1)[:4]})", "date": m.group(1), "tx": h,
                            "block": bn, "loss": lost.group(1)[:40], "split": "test3"})
                print(m.group(1), m.group(2)[:45], lost.group(1)[:25], bn); break
json.dump(out, open("incidents_test3.json", "w"), indent=1); print(len(out))
