#!/usr/bin/env python3
"""Write the headline numbers into README.md between the RESULTS markers, from the committed result files only.

usage: python3 bench/headline.py [--check]     (--check: exit 1 if README.md is out of date)

Inputs (all in results/):
  adv_heldout.json   bench/advreport.py --json summary of the held-out adversarial run (rules frozen before it)
  adv_tuning.json    the same for the tuning images
  cbom_all.json      scripts/cbom_label_all.py output (manual crypto labels)
  edgeai.json        scripts/edgeai_study.py output (real edge-AI firmware)
  cleanctl.json      bench/cleanctl.py output (false alarms on untouched images)
  edgeai2.json       scripts/edgeai_scale.py output (edge-AI scale-up with filename and hash baselines)
  cbom_all_v2.json   scripts/cbom_label_v2.py output (CBOM rule version 2, fresh held-out labels)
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
    cl = load("cleanctl.json")
    if cl:
        S = cl["summary"]
        r, sb, a = S["ref"], S["ref+sibling"], S["db_apk"]
        lines += ["", f"**Clean controls: false alarms on untouched official images with a correct SBOM** "
                  f"({len(cl['rows'])} images, development and held-out; per image in `results/cleanctl.json`):", "",
                  "| mode | images | declared components | false alarms | rate | automated | verified byte-for-byte |",
                  "|---|---|---|---|---|---|---|"]
        for lab, x in (("`--reference`", r), ("`--reference --sibling`", sb)):
            lines.append(f"| {lab} | {x['images']} | {x['components']} | {x['false_alarms']} | "
                         f"{100 * x['false_alarms'] / max(1, x['components']):.2f}% | {x['automated']} | "
                         f"{100 * x['status']['verified'] / max(1, x['components']):.1f}% |")
        lines.append(f"| database mode, apk 25.12 (per-file apk digests) | {a['images']} | {a['components']} | "
                     f"{a['false_alarms']} | {100 * a['false_alarms'] / max(1, a['components']):.2f}% | -- | -- |")
    c2 = load("cbom_all_v2.json")
    if c2:
        fr = c2["pooled_fresh-heldout"]
        b, g = fr["bomcheck"], fr["crypto-grep"]
        C = c2["comparisons"]
        v1f = [v for k, v in C.items() if k.startswith("v1_code_fresh")][0]["pooled_heldout"]["bomcheck"]
        v1 = [v for k, v in C.items() if k.startswith("v1_code_original")][0]["pooled_heldout"]["bomcheck"]
        v2 = [v for k, v in C.items() if k.startswith("v2_code_original")][0]["pooled_heldout"]["bomcheck"]
        lines += ["", f"**CBOM detection against manual labels.** Fresh held-out ({len(fr['images'])} images of 2 new "
                  f"targets, labelled after the rules were frozen; {b['tp'] + b['fn']} true pairs): bomcheck-iot "
                  f"precision {b['precision']:.3f}, recall {b['recall']:.3f}; keyword scan {g['precision']:.3f} / "
                  f"{g['recall']:.3f}; rule version 1 {v1f['precision']:.3f} / {v1f['recall']:.3f}. "
                  f"On the 3 earlier held-out images (now post hoc, every miss analysed in `docs/cbom-misses.md`): "
                  f"version 1 {v1['precision']:.3f} / {v1['recall']:.3f}, version 2 {v2['precision']:.3f} / "
                  f"{v2['recall']:.3f}."]
    c = load("cbom_all.json") if not c2 else None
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
    e2 = load("edgeai2.json")
    if e2:
        T = e2["totals"]
        esp = [x for x in e2["sources"] if x["kind"] == "esp"]
        chg = [c for x in esp for c in x["longitudinal"]["byte_changes_same_name"]]
        und = sum(1 for c in chg if c["vendor_manifest_or_package_declares_model_change"] is False)
        pub = sum(x["summary"]["instances"]["carved_or_parsed_bytes_match_reference"] for x in e2["sources"])
        lines += ["", f"**AI-BOM at scale** ({T['inputs']} vendor-distributed edge-AI artefacts from {len(T['ecosystems'])} "
                  f"ecosystems, every file checked against the vendor's published hash; {T['model_instances']} model "
                  f"instances, {T['distinct_models']} distinct): filename matching finds {T['instances_found_filename']}, "
                  f"whole-file hash matching {T['instances_found_hash']}, content-based discovery (bomcheck-iot) "
                  f"{T['instances_found_content']}, of which {pub} are byte-identical to a published model file. "
                  f"Across {sum(x['summary']['inputs'] for x in esp)} ESPHome firmware versions, a wake-word model's bytes "
                  f"changed {len(chg)} times under the same name, {und} times with no release-note mention. "
                  f"Per-model records: `results/edgeai2.json`; sources: `data/edgeai/SOURCES2.md`."]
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
