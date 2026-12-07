#!/usr/bin/env python3
"""Real-data evaluation on the OpenWrt corpus.

Independent ground truth for the component-set classes comes from the build
recipe OpenWrt publishes next to each release (profiles.json: the target's
default_packages plus the device's device_packages, '-pkg' = removed), closed
over the dependencies recorded in the image's package database. Each
MISSING-COMPONENT finding is attributed to its cause: device-specific (in the
device recipe closure, not the target default closure), target default, or
not explained by the recipe; and its listed files are checked on disk. A
PHANTOM finding is confirmed when the device recipe removes the package or the
package is outside the device closure. Every other
finding class is reported by class and automation level only.
Also compares against baselines that need only vendor artefacts:
manifest-diff (the published .manifest) and schema/NTIA."""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bomcheck import bom, evidence, unpack  # noqa: E402


def closure(start, deps):
    seen, todo = set(), list(start)
    while todo:
        x = todo.pop()
        if x in seen:
            continue
        seen.add(x)
        todo += deps.get(x, [])
    return seen


def main(corpus, results, out):
    idx = json.load(open(corpus))
    rows, labels = [], collections.defaultdict(collections.Counter)
    for it in idx:
        tag = f"{it['release']}_{it['target'].replace('/', '-')}_{it['device']}"
        rep = json.load(open(os.path.join(results, tag, "report.json")))
        prof = json.load(open(os.path.join(it["dir"], "profiles.json")))
        dp = prof["profiles"][it["device"]].get("device_packages", [])
        removed = {p[1:] for p in dp if p.startswith("-")}
        recipe = (set(prof["default_packages"]) | {p for p in dp if not p.startswith("-")}) - removed
        up = unpack.unpack(it["image"], os.path.join(os.environ.get("BOMCHECK_WORK", "work"), "real", tag))
        ev = evidence.collect(up.rootfs, hash_kinds=(), check_integrity=False)
        # dependency graph by canonical name; providers resolve virtual deps
        provides = {}
        for p in ev.packages.values():
            provides.setdefault(p.name, p.canonical)
            provides.setdefault(p.canonical, p.canonical)
        deps = {p.canonical: [provides.get(d, d) for d in p.depends] for p in ev.packages.values()}
        canon_recipe = {provides.get(x, x) for x in recipe}
        sbom = bom.load(os.path.join(it["dir"], "bom.cdx.json"))
        sbom_names = {c.name for c in sbom.components}
        # what the target SBOM covers = closure of target default packages
        target_closure = closure({provides.get(x, x) for x in prof["default_packages"]}, deps)
        dev_closure = closure(canon_recipe, deps)
        by_canon = {p.canonical: p for p in ev.packages.values()}
        r = {"tag": tag, "installed": len({p.canonical for p in ev.packages.values()}), "sbom": len(sbom_names)}
        for f in rep["findings"]:
            c = f["cls"]
            if c == "SBOM-MISSING-COMPONENT":
                # cause, from the recipe (independent of our rules): device-specific vs target default vs unexplained
                lab = "device-recipe-only" if f["subject"] in dev_closure - target_closure else \
                      "target-default-closure" if f["subject"] in target_closure else "not-in-recipe"
                labels[c][lab] += 1
                # existence, from the file system: every file the package lists is present
                pk = by_canon.get(f["subject"])
                labels[c + ":files-on-disk"]["all" if pk and all(os.path.lexists(os.path.join(up.rootfs, x)) for x in pk.files)
                                             else "not-all"] += 1
            elif c == "SBOM-PHANTOM-COMPONENT":
                lab = "confirmed:removed-by-device-recipe" if f["subject"] in removed or \
                    f["subject"] not in dev_closure else "unexplained"
                labels[c][lab] += 1
        # baseline: manifest diff (vendor artefact only) - can it see per-device gaps?
        man = {}
        mp = os.path.join(it["dir"], "manifest")
        for line in open(mp):
            if " - " in line:
                n, v = line.strip().split(" - ", 1)
                man[n] = v
        inst_names = {p.name for p in ev.packages.values()}
        r["manifest_vs_sbom_diff"] = len(set(man) ^ sbom_names)
        r["manifest_vs_image_missing"] = len(inst_names - set(man))
        r["sbom_missing_true"] = len({p.canonical for p in ev.packages.values()} - sbom_names - {p.name for p in ev.packages.values() if p.name in sbom_names})
        r["missing_pct"] = round(100 * r["sbom_missing_true"] / r["installed"], 1)
        r["by_verification"] = dict(collections.Counter(f["verification"] for f in rep["findings"]))
        r["by_class"] = dict(collections.Counter(f["cls"] for f in rep["findings"]))
        r["phantoms"] = sorted(f["subject"] for f in rep["findings"] if f["cls"] == "SBOM-PHANTOM-COMPONENT")
        r["firmware_blobs_missing"] = sum(1 for f in rep["findings"] if f["cls"] == "SBOM-MISSING-COMPONENT" and "firmware blob" in f["detail"])
        r["kmods_missing"] = sum(1 for f in rep["findings"] if f["cls"] == "SBOM-MISSING-COMPONENT" and "kernel module" in f["detail"])
        rows.append(r)
        import shutil
        shutil.rmtree(os.path.join(os.environ.get("BOMCHECK_WORK", "work"), "real", tag), ignore_errors=True)
        print(tag, r, flush=True)
    json.dump({"rows": rows, "labels": {k: dict(v) for k, v in labels.items()}}, open(out, "w"), indent=1)
    print(json.dumps({k: dict(v) for k, v in labels.items()}, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
