#!/usr/bin/env python3
"""Summarise bench/advbench.py output: precision / recall per database state and tool, misses by error type,
false alarms on the clean images.  usage: advreport.py <out_dir> [--json summary.json]"""
import json
import os
import sys
from collections import defaultdict

TOOLS = ["db", "ref", "ref+sibling", "pkgdb-diff"]
STATES = ["honest", "colluding", "stripped", "unaware"]


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (round(c - h, 3), round(c + h, 3))


def main(d):
    rows = [json.loads(l) for l in open(os.path.join(d, "rows.jsonl"))]
    clean = [json.loads(l) for l in open(os.path.join(d, "clean.jsonl"))]
    out = {"rows": len(rows), "images": sorted({r["image"] for r in rows}), "cells": {}, "by_type": {}, "clean": {}}
    for st in STATES + ["all"]:
        R = [r for r in rows if st == "all" or r["state"] == st]
        for t in TOOLS:
            tp = sum(r[t]["detected"] for r in R)
            fp = sum(r[t]["fp"] for r in R)
            out["cells"][f"{st}|{t}"] = {"n": len(R), "tp": tp, "fp": fp, "recall": round(tp / max(1, len(R)), 3),
                                         "precision": round(tp / max(1, tp + fp), 3), "recall_ci": wilson(tp, len(R))}
    bt = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    for r in rows:
        for t in TOOLS:
            c = bt[f"{r['type']}|{r['state']}"][t]
            c[0] += r[t]["detected"]
            c[1] += 1
    out["by_type"] = {k: {t: f"{v[t][0]}/{v[t][1]}" for t in TOOLS} for k, v in sorted(bt.items())}
    for t in TOOLS:
        n = [len(c["clean"][t]) for c in clean]
        auto = sum(1 for c in clean for f in c["clean"][t] if f.get("verification") == "automated")
        out["clean"][t] = {"total": sum(n), "automated": auto, "per_image": n,
                           "examples": [f["cls"] + " " + f["subject"] for c in clean for f in c["clean"][t]][:12]}
    out["components"] = sum(c["components"] for c in clean)
    return out


def table(s):
    lines = ["| database state | rows | " + " | ".join(TOOLS) + " |", "|---|---|" + "---|" * len(TOOLS)]
    for st in STATES + ["all"]:
        c0 = s["cells"][f"{st}|db"]
        cells = []
        for t in TOOLS:
            c = s["cells"][f"{st}|{t}"]
            cells.append(f"{c['precision']:.3f} / {c['recall']:.3f} ({c['tp']}/{c['n']})")
        lines.append(f"| {st} | {c0['n']} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


if __name__ == "__main__":
    s = main(sys.argv[1])
    print(table(s))
    print(json.dumps({k: v for k, v in s.items() if k in ("by_type", "clean", "components")}, indent=1))
    if "--json" in sys.argv:
        json.dump(s, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
