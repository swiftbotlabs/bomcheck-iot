#!/usr/bin/env python3
"""Write the headline numbers into README.md between the RESULTS markers, from the committed result files only.

usage: python3 bench/headline.py [--check]     (--check: exit 1 if README.md is out of date)

Inputs (all in results/):
  adv_heldout.json   bench/advreport.py --json summary of the held-out adversarial run (rules frozen before it)
  adv_tuning.json    the same for the tuning images
  cbom_all.json      scripts/cbom_label_all.py output (manual crypto labels)
  edgeai.json        scripts/edgeai_study.py output (real edge-AI firmware)
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results")
TOOLS = [("db", "trusting the device DB"), ("ref", "`--reference`"), ("ref+sibling", "`--reference --sibling`"),
         ("pkgdb-diff", "DB-diff baseline")]


def load(name):
    p = os.path.join(RES, name)
    return json.load(open(p)) if os.path.exists(p) else None


def adv_block(s, label):
    out = [f"**Adversarial benchmark, {label}** ({s['rows']} injected errors on {len(s['images'])} official images; "
           "recall, precision in brackets):", "",
           "| database state | " + " | ".join(t[1] for t in TOOLS) + " |", "|---|" + "---|" * len(TOOLS)]
    for st in ["honest", "colluding", "stripped", "unaware"]:
        n = s["cells"][f"{st}|db"]["n"]
        if not n:
            continue
        cells = []
        for t, _ in TOOLS:
            c = s["cells"][f"{st}|{t}"]
            cells.append(f"{c['tp']}/{n} (" + ("--" if c["tp"] + c["fp"] == 0 else f"{c['precision']:.2f}") + ")")
        out.append(f"| {st} | " + " | ".join(cells) + " |")
    cl = s["clean"]
    out += ["", "False alarms on the untouched images (all / automated): " +
            ", ".join(f"{lab} {cl[t]['total']} / {cl[t].get('automated', cl[t]['total'])}" for t, lab in TOOLS) + "."]
    return out


def main():
    lines = []
    h, t = load("adv_heldout.json"), load("adv_tuning.json")
    if h:
        lines += adv_block(h, "held-out images (rules frozen before this run)")
    if t:
        lines += [""] + adv_block(t, "tuning images")
    c = load("cbom_all.json")
    if c:
        ph = c["pooled_heldout"]
        b, g = ph["bomcheck"], ph["crypto-grep"]
        lines += ["", f"**CBOM detection against manual labels** on {len(ph['images'])} held-out images "
                  f"({b['tp'] + b['fn']} labelled algorithm-file pairs): bomcheck-iot precision {b['precision']:.3f}, "
                  f"recall {b['recall']:.3f}; keyword scan precision {g['precision']:.3f}, recall {g['recall']:.3f}."]
    e = load("edgeai.json")
    if e:
        pe, box, rpi = e["sources"][0], e["sources"][1], e["sources"][2]
        same = sum(1 for m in e["official_mww_models"] if m["sha256"] in {x["sha256"] for x in pe["models"]})
        lic = len(rpi["comparison"].get("license_needs_review", []))
        lines += ["", f"**Real edge-AI firmware:** {pe['comparison']['found']} TFLite models carved from the Home "
                  f"Assistant Voice PE image ({same} identical by SHA-256 to the published model files; the vendor "
                  f"manifest declares {pe['comparison']['declared_by_vendor_manifest']}), {box['comparison']['found']} "
                  f"from the ESP32-S3-BOX-3 image (one wake word ships different bytes under the same name), "
                  f"{rpi['comparison']['found']} Hailo/IMX500 model containers in the Raspberry Pi packages "
                  f"({lic} declared MIT whose upstream model is AGPL/GPL: needs review)."]
    block = "\n".join(lines)
    readme = os.path.join(ROOT, "README.md")
    s = open(readme).read()
    new = re.sub(r"(<!-- RESULTS:BEGIN[^>]*-->\n).*?(<!-- RESULTS:END -->)", lambda m: m.group(1) + block + "\n" +
                 m.group(2), s, flags=re.S)
    if "--check" in sys.argv:
        sys.exit(0 if new == s else 1)
    open(readme, "w").write(new)
    print(block)


if __name__ == "__main__":
    main()
