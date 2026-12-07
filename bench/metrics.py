#!/usr/bin/env python3
"""Aggregate results/bench/cases.jsonl into per-class precision/recall for
bomcheck-iot and the baselines. Writes metrics.json and metrics.md."""
import collections
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench.faultbench import score  # noqa: E402
from bomcheck.findings import TAXONOMY  # noqa: E402


def pr(d):
    tp, fp, fn = d["tp"], d["fp"], d["fn"]
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else 0.0
    return p, r, f1


def main(path, out):
    cases = [json.loads(l) for l in open(path)]
    classes = sorted({c for r in cases for c, _ in r["expected"]} | {h[0] for r in cases for h in r.get("hard", [])})
    from bench.faultbench import matches
    hard = collections.defaultdict(lambda: collections.Counter())
    for r in cases:
        for h in r.get("hard", []):
            c, subj, label = h[:3]
            hit = any(matches(f, c, subj) for f in r["bomcheck"])
            hard[label]["tp" if hit else "fn"] += 1
            if len(h) == 5 and not hit:
                hard[label]["flagged_unverifiable"] += any(matches(f, h[3], h[4]) for f in r["bomcheck"])
    tools = ["bomcheck", "bomcheck-std"] + sorted(cases[0]["baselines"])
    agg = {t: {c: collections.Counter() for c in classes} for t in tools}
    secs = []
    for r in cases:
        secs.append(r["bomcheck_seconds"])
        for t in tools:
            F = r["bomcheck"] if t.startswith("bomcheck") else r["baselines"][t]
            gold = r["gold_findings"] if t.startswith("bomcheck") else []
            if t == "bomcheck-std":   # correct detections of hard-tier plants are neither TP nor FP of the standard tier
                gold = gold + [{"cls": h[0], "subject": h[1]} for h in r.get("hard", [])] + \
                    [{"cls": h[3], "subject": h[4]} for h in r.get("hard", []) if len(h) == 5]
            s = score(F, r["expected"] + [(h[0], h[1]) for h in r.get("hard", [])] if t == "bomcheck" else r["expected"],
                      classes, gold)
            for c in classes:
                agg[t][c].update(s[c])
    res = {"cases": len(cases), "faults": sum(len(r["expected"]) for r in cases),
           "ai_cases": sum(r["ai"] for r in cases), "apk_cases": sum(r["pkgdb"] == "apk" for r in cases),
           "runtime_s": {"median": statistics.median(secs), "max": max(secs)}, "per_class": {}, "per_tool": {}}
    for t in tools:
        tot = collections.Counter()
        for c in classes:
            tot.update({k: agg[t][c][k] for k in ("tp", "fp", "fn")})
            p, rcl, f1 = pr(agg[t][c])
            res["per_class"].setdefault(c, {})[t] = {"tp": agg[t][c]["tp"], "fp": agg[t][c]["fp"], "fn": agg[t][c]["fn"],
                                                     "cascade": agg[t][c]["cascade"], "precision": p, "recall": rcl, "f1": f1}
        p, rcl, f1 = pr(tot)
        res["per_tool"][t] = {"tp": tot["tp"], "fp": tot["fp"], "fn": tot["fn"], "precision": p, "recall": rcl, "f1": f1}
        kinds = collections.defaultdict(collections.Counter)
        for c in classes:
            kinds[TAXONOMY[c][0]].update({k: agg[t][c][k] for k in ("tp", "fp", "fn")})
        res["per_tool"][t]["by_bom"] = {k: dict(zip(("precision", "recall", "f1"), pr(v))) | dict(v) for k, v in kinds.items()}
    res["hard"] = {k: dict(v) for k, v in sorted(hard.items())}
    res["gold_findings_total"] = sum(len(r["gold_findings"]) for r in cases)
    res["cascade_total"] = sum(agg["bomcheck-std"][c]["cascade"] for c in classes)
    json.dump(res, open(os.path.join(out, "metrics.json"), "w"), indent=1)
    f = lambda x: "-" if x is None else f"{x:.2f}"  # noqa: E731
    L = [f"# Fault-injection benchmark: {res['cases']} cases, {res['faults']} injected faults "
         f"({res['ai_cases']} with an edge-AI stack, {res['apk_cases']} apk images)", "",
         "| class | n | " + " | ".join(f"{t} P/R" for t in tools) + " |", "|---|---:|" + "---|" * len(tools)]
    for c in classes:
        n = res["per_class"][c]["bomcheck"]["tp"] + res["per_class"][c]["bomcheck"]["fn"]
        L.append(f"| {c} | {n} | " + " | ".join(f"{f(res['per_class'][c][t]['precision'])}/{f(res['per_class'][c][t]['recall'])}"
                                                 for t in tools) + " |")
    L.append("| **all** | | " + " | ".join(f"**{f(res['per_tool'][t]['precision'])}/{f(res['per_tool'][t]['recall'])}**" for t in tools) + " |")
    L += ["", f"bomcheck median runtime per image (unpack+evidence+all checks): {res['runtime_s']['median']:.2f}s, max {res['runtime_s']['max']:.2f}s"]
    L += ["", "## Hard tier (realistic evasions; bomcheck only)", "", "| evasion | detected / planted | flagged unverifiable |", "|---|---|---|"]
    for k, v in res["hard"].items():
        L.append(f"| {k} | {v.get('tp', 0)}/{v.get('tp', 0) + v.get('fn', 0)} | {v.get('flagged_unverifiable', '-')} |")
    open(os.path.join(out, "metrics.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
