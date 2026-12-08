#!/usr/bin/env python3
"""LaTeX macros for the Syft-diff baseline run. usage: syft_macros.py <syft_heldout.json> <syft_dir> <out.tex>"""
import json, statistics, sys
d = json.load(open(sys.argv[1])); sd = sys.argv[2]
rows = [json.loads(l) for l in open(f"{sd}/rows.jsonl")]
clean = [json.loads(l) for l in open(f"{sd}/clean.jsonl")]
b = d["by_state"]
r = lambda k: f'{b[k]["syft-diff strict"]["detected"] / b[k]["n"]:.2f}'
st = [x["syft-diff"]["fp"] for x in rows if x["state"] == "stripped"]
cf = [len(c["clean"]) for c in clean]; comps = [c["syft_components"] for c in clean]
M = {"syftHonestR": r("honest"), "syftColludingR": r("colluding"), "syftStrippedR": r("stripped"), "syftUnawareR": r("unaware"),
     "syftAllR": r("all"), "syftN": str(b["all"]["n"]), "syftImgs": str(len(clean)),
     "syftColludingHits": str(b["colluding"]["syft-diff strict"]["detected"]), "syftUnawareHits": str(b["unaware"]["syft-diff strict"]["detected"]),
     "syftLooseAllR": f'{b["all"]["syft-diff"]["detected"] / b["all"]["n"]:.2f}',
     "syftStrippedHits": str(b["stripped"]["syft-diff strict"]["detected"]),
     "syftCleanMin": str(min(cf)), "syftCleanMax": str(max(cf)), "syftCompsMin": str(min(comps)), "syftCompsMax": str(max(comps)),
     "syftStrippedFPmed": str(int(statistics.median(st))), "syftSecMax": f'{max(c["seconds"] for c in clean):.1f}',
     "syftInjFP": str(sum(x["syft-diff"]["fp"] for x in rows if x["state"] != "stripped"))}
with open(sys.argv[3], "w") as f:
    for k, v in M.items():
        f.write(f"\\newcommand{{\\{k}}}{{{v}}}\n")
print(M)
