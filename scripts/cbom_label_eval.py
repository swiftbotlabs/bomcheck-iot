#!/usr/bin/env python3
"""Compare bomcheck's CBOM evidence with the crypto-grep baseline on a manually labelled image.
usage: cbom_label_eval.py <rootfs> <labels.json>  (prints unlabelled pairs so they can be labelled)"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import baselines  # noqa: E402
from bomcheck import cbom, evidence  # noqa: E402


def main(root, labels_path):
    L = json.load(open(labels_path))["labels"] if os.path.exists(labels_path) else {}
    ev = evidence.collect(root)
    cx = cbom.discover(ev)
    # both methods are scored on the primitives the keyword baseline can name (baselines.WEAK);
    # pairs for other primitives (e.g. Blowfish via crypt) are reported separately as "extra"
    algs = set(baselines.WEAK)
    extra = sorted(f"{a}|{u}" for a, v in cx["algorithms"].items() if a not in algs for u in v["users"] + v["providers"]
                   if L.get(f"{a}|{u}", "").startswith("TP"))
    ours = {f"{a}|{u}" for a, v in cx["algorithms"].items() if a in algs for u in v["users"] + v["providers"]}
    G = baselines.crypto_grep(None, root, ev)
    grep = {f"{g.subject}|{e}" for g in G for e in g.evidence}
    pos = {k for k, v in L.items() if v.startswith("TP") and k.split("|")[0] in algs}
    res = {}
    for name, S in (("bomcheck", ours), ("crypto-grep", grep)):
        unl = sorted(k for k in S if k not in L)
        S2 = {k for k in S if L.get(k) not in ("UNSURE", None)}
        tp = len(S2 & pos)
        fp = sum(L.get(k) == "FP" for k in S2)
        fn = len(pos - S2)
        res[name] = {"reported": len(S2), "tp": tp, "fp": fp, "fn": fn, "precision": tp / max(1, tp + fp),
                     "recall": tp / max(1, tp + fn), "unlabelled": unl, "missed": sorted(pos - S2)}
    res["bomcheck"]["extra_true_pairs_outside_shared_set"] = extra
    print(json.dumps(res, indent=1))
    return res


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
