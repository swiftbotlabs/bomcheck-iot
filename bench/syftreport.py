#!/usr/bin/env python3
"""Pool the Syft-diff rows next to the recorded advbench rows (same cases). usage: syftreport.py <syft_dir> <advbench_rows.jsonl> [--json out]"""
import json, sys
from collections import defaultdict
sd, ar = sys.argv[1], sys.argv[2]
S = [json.loads(l) for l in open(f"{sd}/rows.jsonl")]
A = {(r["image"], r["case"], r["state"]): r for r in map(json.loads, open(ar))}
C = [json.loads(l) for l in open(f"{sd}/clean.jsonl")]
tools = ["syft-diff", "syft-diff strict", "pkgdb-diff", "db", "ref", "ref+sibling"]
agg = defaultdict(lambda: {t: [0, 0] for t in tools + ["n"]})
for r in S:
    a = A[(r["image"], r["case"], r["state"])]
    for key in (r["state"], "all"):
        g = agg[key]; g["n"][0] += 1
        for t in tools:
            x = r[t] if t.startswith("syft-diff") else a[t]
            g[t][0] += x["detected"]; g[t][1] += x["fp"]
out = {"images": len(C), "rows": len(S),
       "clean_findings_per_image": [len(c["clean"]) for c in C], "syft_components": [c["syft_components"] for c in C],
       "syft_types": C[0]["syft_types"] if C else {}, "syft_seconds": [c["seconds"] for c in C], "by_state": {}}
print(f"{len(C)} images, {len(S)} rows")
print(f"{'state':10} {'n':>4} " + " ".join(f"{t[:14]:>14}" for t in tools))
for k in ["honest", "colluding", "stripped", "unaware", "all"]:
    if k not in agg: continue
    g = agg[k]; n = g["n"][0]
    out["by_state"][k] = {"n": n, **{t: {"detected": g[t][0], "fp": g[t][1]} for t in tools}}
    print(f"{k:10} {n:>4} " + " ".join(f"{g[t][0]:>5} ({g[t][1]:>5}fp)" for t in tools))
if "--json" in sys.argv:
    json.dump(out, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
