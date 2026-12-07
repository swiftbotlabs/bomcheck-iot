#!/usr/bin/env python3
"""Clean controls: false alarms of reference mode on untouched official images whose SBOM is correct.

For every official image (and, where the same release and target has a second official image, with that image as the
sibling) the SBOM is the exact installed set. Any SBOM finding that contradicts it (missing, phantom, version mismatch,
integrity, unowned executable, device-DB conflict) is a false alarm. Each component also gets a status:
  verified      its files' bytes match the publisher's build and its version is confirmed (sibling, signed manifest
                or frozen target index)
  unconfirmed   bytes match a signed build, but only a moving feed knows the version
  drift         its files differ from the current feed build of a newer version (reported as unverifiable)
  differs       at least one file differs from the confirmed build (an integrity finding)
  meta          an empty meta package: nothing in the bytes can confirm or refute it
  absent        no file of it was matched (a missing-component false alarm)
apk-based releases (25.12) are covered by the reference at index level only; for them this script reports the
database mode, whose per-file apk digests are verified.

usage: cleanctl.py <out.json> <corpus.json> [corpus.json ...] --work DIR --ref-cache DIR [--reuse DIR ...]
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench.faultbench import gold_sbom  # noqa: E402
from bomcheck import bom as bommod, evidence, refcheck, reference, sbomcheck, unpack  # noqa: E402

FALSE_ALARM = {"SBOM-MISSING-COMPONENT", "SBOM-PHANTOM-COMPONENT", "SBOM-VERSION-MISMATCH", "SBOM-INTEGRITY",
               "SBOM-UNOWNED-FILE", "SBOM-DEVICE-DB-CONFLICT"}


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def tag_of(it):
    return f"{it['release']}_{it['target'].replace('/', '-')}_{it['device']}"


def rootfs(it, work, reuse):
    tag = tag_of(it)
    for d in reuse + [os.path.join(work, "clean")]:
        rf = os.path.join(d, tag, "rootfs")
        if os.path.isdir(rf):
            return rf
    return unpack.unpack(it["image"], os.path.join(work, "clean", tag)).rootfs


def statuses(e2, gold_names):
    r = e2.reference
    drift, unconf = set(r["drift_packages"]), set(r["unconfirmed_versions"])
    empty = set(r["empty_packages"])
    differ = {v[0] for v in r.get("differ_sources", {}).values()}
    have = {}
    for p in e2.packages.values():
        have[p.name] = p
        have.setdefault(p.canonical, p)
    out = {}
    for n in gold_names:
        p = have.get(n)
        if n in empty:
            out[n] = "meta"
        elif p is None:
            out[n] = "absent"
        elif p.name in differ:
            out[n] = "differs"
        elif p.name in drift:
            out[n] = "drift"
        elif p.name in unconf or not p.version:
            out[n] = "unconfirmed"
        else:
            out[n] = "verified"
    return out


def run(it, items, work, reuse, cache, refs):
    tag = tag_of(it)
    root = rootfs(it, work, reuse)
    ev = evidence.collect(root, hash_kinds=None, check_integrity=True)
    gold = gold_sbom(ev, None)
    gpath = os.path.join(work, tag + ".gold.cdx.json")
    json.dump(gold, open(gpath, "w"))
    b = bommod.load(gpath)
    names = [c.name for c in b.components]
    rec = {"image": tag, "release": it["release"], "target": it["target"], "components": len(names),
           "files": len(ev.files), "executables": sum(1 for f in ev.files.values() if f.get("kind") == "elf")}
    rk = (it["release"], it["target"])
    if rk not in refs:
        refs[rk] = reference.Reference(it["release"], it["target"], cache).load()
    ref = refs[rk]
    if ref.apk:
        F = sbomcheck.check(b, ev, schema=False)
        rec["mode"] = "db (apk digests)"
        rec["integrity_checked"] = ev.integrity.get("checked")
        rec["db"] = [f.to_dict() for f in F if f.cls in FALSE_ALARM]
        return rec
    profile, ok = refcheck.image_profile(ref, sha(it["image"]))
    assert ok, tag
    sibs = [j for j in items if j["release"] == it["release"] and j["target"] == it["target"]
            and j["device"] != it["device"]]
    sib = refcheck.sibling_reference(ref, rootfs(sibs[0], work, reuse), sha(sibs[0]["image"])) if sibs else None
    rec["mode"] = "reference"
    rec["sibling"] = sib["profile"] if sib else None
    for tool, s in (("ref", None), ("ref+sibling", sib)):
        if tool == "ref+sibling" and not sib:
            continue
        e2 = copy.deepcopy(ev)
        refcheck.apply(e2, ref, names, profile=profile, sibling=s)
        F = sbomcheck.check(b, e2, schema=False) + refcheck.devicedb_findings(e2)
        st = statuses(e2, names)
        rec[tool] = {"false_alarms": [f.to_dict() for f in F if f.cls in FALSE_ALARM],
                     "status": {k: sum(1 for v in st.values() if v == k) for k in
                                ("verified", "unconfirmed", "drift", "differs", "meta", "absent")},
                     "files_matched": e2.reference["matched_files"], "unreferenced_files": e2.reference["unreferenced_files"],
                     "drift_files": e2.reference["drift_files"], "config_files": e2.reference["config_files"]}
    return rec


def summary(rows):
    S = {}
    for tool in ("ref", "ref+sibling"):
        R = [r[tool] | {"components": r["components"]} for r in rows if tool in r]
        comps = sum(x["components"] for x in R)
        fa = [f for x in R for f in x["false_alarms"]]
        auto = [f for f in fa if f["verification"] == "automated"]
        st = {k: sum(x["status"][k] for x in R) for k in ("verified", "unconfirmed", "drift", "differs", "meta", "absent")}
        S[tool] = {"images": len(R), "components": comps, "false_alarms": len(fa), "automated": len(auto),
                   "rate": round(len(fa) / max(1, comps), 5), "automated_rate": round(len(auto) / max(1, comps), 5),
                   "per_image": [len(x["false_alarms"]) for x in R], "status": st,
                   "by_class": {c: sum(1 for f in fa if f["cls"] == c) for c in sorted({f["cls"] for f in fa})},
                   "examples": sorted({f["cls"] + " " + f["subject"] + " [" + f["verification"] + "]" for f in fa})[:30]}
    D = [r for r in rows if r["mode"].startswith("db")]
    S["db_apk"] = {"images": len(D), "components": sum(r["components"] for r in D),
                   "false_alarms": sum(len(r["db"]) for r in D),
                   "examples": sorted({f["cls"] + " " + f["subject"] for r in D for f in r["db"]})[:20]}
    return S


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("corpus", nargs="+")
    ap.add_argument("--work", required=True)
    ap.add_argument("--ref-cache", required=True)
    ap.add_argument("--reuse", nargs="*", default=[])
    a = ap.parse_args(argv)
    os.makedirs(a.work, exist_ok=True)
    items = [it for c in a.corpus for it in json.load(open(c))]
    seen, uniq = set(), []
    for it in items:
        if it["image"] not in seen:
            seen.add(it["image"])
            uniq.append(it)
    rows_path = a.out + ".rows.jsonl"
    done = {json.loads(l)["image"] for l in open(rows_path)} if os.path.exists(rows_path) else set()
    refs = {}
    with open(rows_path, "a") as fo:
        for it in uniq:
            if tag_of(it) in done:
                continue
            rec = run(it, uniq, a.work, a.reuse, a.ref_cache, refs)
            fo.write(json.dumps(rec) + "\n")
            fo.flush()
            print(rec["image"], rec["mode"], {t: len(rec[t]["false_alarms"]) for t in ("ref", "ref+sibling") if t in rec},
                  flush=True)
    rows = [json.loads(l) for l in open(rows_path)]
    s = summary(rows)
    json.dump({"summary": s, "rows": rows}, open(a.out, "w"), indent=1)
    print(json.dumps({k: {kk: v[kk] for kk in v if kk not in ("examples", "per_image")} for k, v in s.items()}, indent=1))


if __name__ == "__main__":
    main()
