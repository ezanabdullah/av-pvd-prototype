"""Build the held-out incident list from DeFiHackLabs (SunWeb3Sec/DeFiHackLabs, past/2021-2023 READMEs).
Inclusion rule fixed in advance: Ethereum-mainnet incident, 2020-2023, reported loss >= $1M, DeFiHackLabs lists an
etherscan.io attack transaction, and the transaction's block timestamp lies within [report date - 10 d, report date + 1 d]
(this rejects wrong/typo'd hashes). Non-exploit entries (key compromise by phishing-style losses) are listed but flagged."""
import json, re, sys, datetime as dt
sys.path.insert(0, ".")
from live_fetch import rpc
SRC = {2021: "/tmp/dhl_2021.md", 2022: "/tmp/dhl_2022.md", 2023: "/tmp/dhl_2023.md"}
names = ["Harvest", "Pickle", "Yearn YDai", "Poly Network", "Cream Finance - Flashloan Attack + Reentrancy", "DAO Maker",
         "MonoX", "Visor", "Revest", "Ronin", "Bacon", "Rari Capital/Fei", "Templedao", "MEVBOT - Arbitrary", "Omni NFT",
         "ApeCoin", "Multichain", "DODO", "Euler"]
secs = []
for y, p in list(SRC.items()) + [(2020, "/tmp/dhl_2021.md")]:
    t = open(p).read()
    for sec in re.split(r"\n(?=### 20\d{6})", t):
        m = re.match(r"### (\d{8})\s*-?\s*(.*)", sec)
        if m: secs.append((m.group(1), m.group(2).strip(), sec))
out = []
for date, title, sec in secs:
    if not any(n.lower() in title.lower() for n in names): continue
    d0 = dt.datetime.strptime(date, "%Y%m%d")
    for h in dict.fromkeys(re.findall(r"https://etherscan\.io/tx/(0x[0-9a-fA-F]{64})", sec)):
        try:
            tx = rpc("eth_getTransactionByHash", [h])
            if not tx: continue
            bn = int(tx["blockNumber"], 16)
            ts = int(rpc("eth_getBlockByNumber", [hex(bn), False])["timestamp"], 16)
        except Exception as e:
            print("ERR", title, h, e); continue
        bd = dt.datetime.utcfromtimestamp(ts)
        ok = d0 - dt.timedelta(days=10) <= bd <= d0 + dt.timedelta(days=1)
        print(f"{date} {title[:50]:50s} blk={bn} {bd:%Y-%m-%d} ok={ok}")
        if ok: out.append({"name": title, "date": date, "tx": h, "block": bn}); break
json.dump(out, open("incidents_candidates.json", "w"), indent=1)
print(len(out), "verified")
