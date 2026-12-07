#!/usr/bin/env python3
"""Run the CBOM label scorer (cbom_label_eval.py) over several labelled images and pool the results.
usage: cbom_label_all.py [--tuning LABELS.json]... [--out OUT.json] ROOTFS1 LABELS1 [ROOTFS2 LABELS2 ...]
Prints per-image and pooled (micro-averaged) precision/recall for bomcheck and crypto-grep, and the pooled count of
extra true pairs outside the shared primitive set. Images whose labels file is given with --tuning are reported, but
the pooled HELD-OUT figure excludes them (rules were tuned on those images)."""
import argparse
import contextlib
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cbom_label_eval  # noqa: E402

METHODS = ("bomcheck", "crypto-grep")


def pool(rows):
    out = {}
    for m in METHODS:
        tp = sum(r[m]["tp"] for r in rows)
        fp = sum(r[m]["fp"] for r in rows)
        fn = sum(r[m]["fn"] for r in rows)
        out[m] = {"tp": tp, "fp": fp, "fn": fn, "precision": tp / max(1, tp + fp), "recall": tp / max(1, tp + fn)}
    out["images"] = [r["image"] for r in rows]
    out["extra_true_pairs_outside_shared_set"] = sum(r["extra_true_pairs"] for r in rows)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tuning", action="append", default=[], help="labels file of an image used for rule tuning")
    ap.add_argument("--out", help="also write the JSON result here")
    ap.add_argument("pairs", nargs="+", help="ROOTFS LABELS [ROOTFS LABELS ...]")
    a = ap.parse_args(argv)
    if len(a.pairs) % 2:
        ap.error("arguments must come in (rootfs, labels) pairs")
    pairs = list(zip(a.pairs[::2], a.pairs[1::2]))
    tuning = {os.path.realpath(t) for t in a.tuning}
    for root, lab in pairs:
        if not os.path.isdir(root):
            ap.error(f"not a directory: {root}")
        if not os.path.isfile(lab):
            ap.error(f"labels file not found: {lab}")
        if not isinstance(json.load(open(lab)).get("labels"), dict):
            ap.error(f"no 'labels' object in {lab}")
    unknown = tuning - {os.path.realpath(lab) for _, lab in pairs}
    if unknown:
        ap.error(f"--tuning file not among the given labels: {sorted(unknown)}")
    rows = []
    for root, lab in pairs:
        with contextlib.redirect_stdout(io.StringIO()):
            res = cbom_label_eval.main(root, lab)
        L = json.load(open(lab))["labels"]
        row = {"image": os.path.basename(lab).removesuffix(".json"), "rootfs": root, "labels": lab,
               "role": "tuning" if os.path.realpath(lab) in tuning else "held-out",
               "labelled_pairs": len(L), "labelled_positive_shared": res["bomcheck"]["tp"] + res["bomcheck"]["fn"],
               "extra_true_pairs": len(res["bomcheck"]["extra_true_pairs_outside_shared_set"])}
        for m in METHODS:
            row[m] = {k: res[m][k] for k in ("reported", "tp", "fp", "fn", "precision", "recall", "missed")}
            row[m]["unlabelled"] = len(res[m]["unlabelled"])
        # fail closed: an image without labelled positives or with unlabelled reported pairs cannot be scored honestly
        if row["labelled_positive_shared"] == 0:
            sys.exit(f"FAIL: {lab}: 0 labelled positive pairs on the shared primitives")
        if row["bomcheck"]["unlabelled"] or row["crypto-grep"]["unlabelled"]:
            print(f"WARNING: {lab}: unlabelled reported pairs (bomcheck {row['bomcheck']['unlabelled']}, "
                  f"crypto-grep {row['crypto-grep']['unlabelled']}); they are not scored", file=sys.stderr)
        rows.append(row)
    held = [r for r in rows if r["role"] == "held-out"]
    result = {"per_image": rows, "pooled_all": pool(rows), "pooled_heldout": pool(held) if held else None}
    print("%-40s %-8s %6s | %-24s | %-24s | %5s" % ("image", "role", "pairs", "bomcheck P / R (tp/fp/fn)", "crypto-grep P / R (tp/fp/fn)", "extra"))
    def line(name, role, n, d, extra):
        f = lambda m: "%.3f / %.3f (%d/%d/%d)" % (d[m]["precision"], d[m]["recall"], d[m]["tp"], d[m]["fp"], d[m]["fn"])
        print("%-40s %-8s %6s | %-24s | %-24s | %5s" % (name, role, n, f("bomcheck"), f("crypto-grep"), extra))
    for r in rows:
        line(r["image"], r["role"], r["labelled_pairs"], r, r["extra_true_pairs"])
    line("POOLED all images (micro)", "", sum(r["labelled_pairs"] for r in rows), result["pooled_all"], result["pooled_all"]["extra_true_pairs_outside_shared_set"])
    if held:
        line("POOLED held-out only (micro)", "", sum(r["labelled_pairs"] for r in held), result["pooled_heldout"], result["pooled_heldout"]["extra_true_pairs_outside_shared_set"])
    if a.out:
        with open(a.out, "w") as f:
            json.dump(result, f, indent=1)
    return result


if __name__ == "__main__":
    main()
