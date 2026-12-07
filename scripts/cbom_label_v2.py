#!/usr/bin/env python3
"""cbom2 report: run cbom_label_all.py over the 6 labelled images and pool them by role.
roles: tuning (rules tuned on it), post-hoc (held-out images whose misses were analysed while writing the v2 rules),
fresh-heldout (labelled only after the v2 rule freeze; the honest held-out number).
usage: cbom_label_v2.py [--out OUT.json] [--labels-dir DIR] [--work DIR]"""
import argparse
import contextlib
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cbom_label_all  # noqa: E402

IMAGES = [  # (role, rootfs relative to --work, labels file)
    ("tuning", "lab_t/rootfs", "cbom_24.10.8_archer-c7.json"),
    ("post-hoc", "lab_h/rootfs", "cbom_25.12.6_gl-mt6000_heldout.json"),
    ("post-hoc", "lab_x86/rootfs", "cbom_23.05.5_x86-64_heldout.json"),
    ("post-hoc", "lab_mt7621/rootfs", "cbom_24.10.8_mi4ag_heldout.json"),
    ("fresh-heldout", "adv_heldout/clean/24.10.8_mvebu-cortexa9_linksys_wrt3200acm/rootfs", "cbom_24.10.8_wrt3200acm_fresh.json"),
    ("fresh-heldout", "adv_heldout/clean/23.05.5_rockchip-armv8_friendlyarm_nanopi-r4s/rootfs", "cbom_23.05.5_nanopi-r4s_fresh.json"),
]


def main(argv=None):
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out")
    ap.add_argument("--labels-dir", default=os.path.join(here, "data/labels"))
    ap.add_argument("--work", default=os.environ.get("BOMCHECK_WORK", "work"))
    a = ap.parse_args(argv)
    args = []
    for role, root, lab in IMAGES:
        args += [os.path.join(a.work, root), os.path.join(a.labels_dir, lab)]
    with contextlib.redirect_stdout(io.StringIO()):
        res = cbom_label_all.main(["--tuning", os.path.join(a.labels_dir, IMAGES[0][2])] + args)
    role_of = {os.path.join(a.labels_dir, lab): role for role, _, lab in IMAGES}
    for r in res["per_image"]:
        r["role"] = role_of[r["labels"]]
    out = {"per_image": res["per_image"], "pooled_all": res["pooled_all"]}
    for role in ("tuning", "post-hoc", "fresh-heldout"):
        out[f"pooled_{role}"] = cbom_label_all.pool([r for r in res["per_image"] if r["role"] == role])
    out["_doc"] = ("bomcheck = bomcheck-iot CBOM evidence (v2 rules, frozen; see docs/cbom-freeze.txt); crypto-grep = keyword-scan "
                   "baseline (bench/baselines.py WEAK regexes over every file <= 8 MiB). Pairs (algorithm, file) on the 8 shared deprecated "
                   "primitives; UNSURE and unlabelled pairs are not scored. Roles: tuning; post-hoc = held-out images whose misses were "
                   "analysed while writing v2; fresh-heldout = labelled after the freeze.")
    print("%-34s %-13s %5s | %-26s | %-26s" % ("image", "role", "pairs", "bomcheck P / R (tp/fp/fn)", "crypto-grep P / R (tp/fp/fn)"))
    f = lambda d, m: "%.3f / %.3f (%d/%d/%d)" % (d[m]["precision"], d[m]["recall"], d[m]["tp"], d[m]["fp"], d[m]["fn"])
    for r in res["per_image"]:
        print("%-34s %-13s %5d | %-26s | %-26s" % (r["image"], r["role"], r["labelled_pairs"], f(r, "bomcheck"), f(r, "crypto-grep")))
        if r["bomcheck"]["unlabelled"] or r["crypto-grep"]["unlabelled"]:
            print("   WARNING unlabelled reported pairs:", r["bomcheck"]["unlabelled"], r["crypto-grep"]["unlabelled"])
    for role in ("tuning", "post-hoc", "fresh-heldout"):
        d = out[f"pooled_{role}"]
        print("%-34s %-13s %5s | %-26s | %-26s" % (f"POOLED {role}", "", "", f(d, "bomcheck"), f(d, "crypto-grep")))
    if a.out:
        json.dump(out, open(a.out, "w"), indent=1)
    return out


if __name__ == "__main__":
    main()
