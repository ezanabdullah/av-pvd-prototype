import json, sys
OUT = sys.argv[1]
r1 = json.load(open("final_eval_results.json"))["summary"]; b1 = json.load(open("baselines_test2_results.json"))
r2 = json.load(open("final_eval3_results.json")); s2 = r2["v2_structure+freshness+flow"]["summary"]; s2v1 = r2["v1_structure+freshness"]["summary"]; b2 = r2["block_level_baselines"]
F = ("0.01", "0.02", "0.05")
def panel(title, n, tx, base, ymax, leg=False):
    series = [("Tx-level (this work)", [tx[f]["detected"] for f in F], "red!70!black")] + \
             [(nm, [base[k][f]["detected"] for f in F], c) for nm, k, c in (("AV-PVD", "AV-PVD", "gray!60"), ("AV-PVD adaptive", "AV-PVD (adaptive depth)", "blue!50"), ("Gas rule", "Gas z-score rule", "green!50!black"), ("Depth rule", "Call-depth rule", "orange!80"), ("ECF-style", "Call-trace reentrancy rule (ECF-style)", "violet!60"))]
    legopt = 'legend to name=detleg,legend columns=-1,legend style={font=\\tiny},' if leg else ''
    s = f"\\begin{{axis}}[ybar,bar width=3.2pt,width=0.5\\textwidth,height=5.2cm,ymin=0,ymax={ymax},symbolic x coords={{1\\%,2\\%,5\\%}},xtick=data,xlabel={{nominal alert rate (blocks)}},ylabel={{incidents detected (of {n})}},title={{{title}}},enlarge x limits=0.25,{legopt}tick label style={{font=\\footnotesize}},label style={{font=\\footnotesize}},title style={{font=\\footnotesize}}]\n"
    for nm, vals, c in series:
        s += f"\\addplot[fill={c},draw=black!60] coordinates {{" + " ".join(f"({x},{v})" for x, v in zip(("1\\%", "2\\%", "5\\%"), vals)) + "};\n" + (f"\\addlegendentry{{{nm}}}\n" if leg else "")
    return s + "\\end{axis}\n"
p1 = panel("Round 1 (v1)", 15, r1, b1, 13, True); p2 = panel("Round 2 (v2)", 20, s2, b2, 13)
open(OUT, "w").write("\\begin{figure}[htbp]\\centering\n\\begin{tikzpicture}\n" + p1 + "\\end{tikzpicture}\\hfill\n\\begin{tikzpicture}\n" + p2 + "\\end{tikzpicture}\n\\\\[2pt]\\ref{detleg}\n\\caption{Exploit-block detections on the two held-out sets at three nominal alert rates. Thresholds are fixed from development incidents. Bars for round~2 show the v2 transaction-level detector. Observed false-alert rates are in Tables~\\ref{tab:cmp_round1} and~\\ref{tab:cmp_round2}.}\\label{fig:detection}\n\\end{figure}\n")
