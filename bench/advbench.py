#!/usr/bin/env python3
"""Adversarial benchmark: does a verdict survive when the device's own package database lies or is gone?

Per official OpenWrt image (and its official sibling of the same release and target) we seed errors and score four
tools on the same rows:
  db           bomcheck in its default mode (inventory from the device package database)
  ref          bomcheck --reference (inventory from bytes + OpenWrt's signed packages; no sibling)
  ref+sibling  bomcheck --reference --sibling (adds the build-time exact sibling image)
  pkgdb-diff   regenerate-and-diff baseline (what an SBOM generator that reads the package DB, diffed with the
               declaration, can see; our re-implementation, see bench/baselines.py)

BOM-level errors, each scored under three database states:
  M1 omit     an installed package is left out of the SBOM                  -> SBOM-MISSING-COMPONENT
  M2 version  a component's declared version is wrong                       -> SBOM-VERSION-MISMATCH
  M3 phantom  a real package of the release that is not installed is added  -> SBOM-PHANTOM-COMPONENT
  honest:    database untouched;  colluding: database edited to agree with the wrong SBOM;  stripped: database removed
Firmware-level errors ("unaware": SBOM and database both still describe the original image):
  U1 implant  an executable from a package that is not installed is added   -> SBOM-UNOWNED-FILE (path)
  U2 patch    one byte of an installed executable is changed                -> SBOM-INTEGRITY (path)
  U3 swap     an executable is replaced by the same file of the other release (a downgrade or upgrade
              under an unchanged label)                                     -> SBOM-INTEGRITY (path)
  U4 removed  all files of an installed package are deleted                 -> SBOM-PHANTOM-COMPONENT
usage: advbench.py <corpus.json> <out_dir> <work_dir> [per_type] [--ref-cache DIR]
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import baselines  # noqa: E402
from bench.faultbench import bump, gold_sbom, matches  # noqa: E402
from bomcheck import bom as bommod, evidence, refcheck, reference, sbomcheck, unpack  # noqa: E402

SCORED = ["SBOM-MISSING-COMPONENT", "SBOM-PHANTOM-COMPONENT", "SBOM-VERSION-MISMATCH", "SBOM-INTEGRITY",
          "SBOM-UNOWNED-FILE"]
TOOLS = ["db", "ref", "ref+sibling", "pkgdb-diff"]
SKIP = {"kernel", "base-files", "libc", "libgcc", "libpthread", "librt"}


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def hardlink_copy(src, dst):
    shutil.rmtree(dst, ignore_errors=True)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    subprocess.run(["cp", "-al", src, dst], check=True)


def write_new(path, data: bytes):
    """Replace a file without writing through a hard link."""
    if os.path.lexists(path):
        os.unlink(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


# ------------------------------------------------------------------ opkg database edits
INFO = "usr/lib/opkg/info"
STATUS = "usr/lib/opkg/status"


def _status_blocks(root):
    p = os.path.join(root, STATUS)
    return open(p).read().split("\n\n") if os.path.exists(p) else []


def _write_status(root, blocks):
    write_new(os.path.join(root, STATUS), "\n\n".join(b for b in blocks if b.strip()).encode() + b"\n")


def db_remove(root, name):
    for fn in os.listdir(os.path.join(root, INFO)):
        if fn.rsplit(".", 1)[0] == name:
            os.unlink(os.path.join(root, INFO, fn))
    _write_status(root, [b for b in _status_blocks(root) if not b.startswith(f"Package: {name}\n")])


def db_set_version(root, name, version):
    c = os.path.join(root, INFO, name + ".control")
    txt = open(c).read()
    lines = [f"Version: {version}" if l.startswith("Version: ") else l for l in txt.splitlines()]
    write_new(c, ("\n".join(lines) + "\n").encode())
    out = []
    for b in _status_blocks(root):
        if b.startswith(f"Package: {name}\n"):
            b = "\n".join(f"Version: {version}" if l.startswith("Version: ") else l for l in b.splitlines())
        out.append(b)
    _write_status(root, out)


def db_add(root, name, version, arch, files):
    write_new(os.path.join(root, INFO, name + ".control"),
              f"Package: {name}\nVersion: {version}\nDepends: libc\nArchitecture: {arch}\nInstalled-Time: 1700000000\n".encode())
    write_new(os.path.join(root, INFO, name + ".list"), ("".join("/" + f + "\n" for f in files)).encode())
    _write_status(root, _status_blocks(root) + [f"Package: {name}\nVersion: {version}\nStatus: install user installed\n"
                                                f"Architecture: {arch}\nInstalled-Time: 1700000000"])


def db_strip(root):
    shutil.rmtree(os.path.join(root, "usr/lib/opkg"), ignore_errors=True)


# ------------------------------------------------------------------ tools
class Ctx:
    def __init__(self, ref, profile, sib):
        self.ref, self.profile, self.sib = ref, profile, sib


def run_tools(root, sbom_path, ctx):
    b = bommod.load(sbom_path)
    names = [c.name for c in b.components]
    ev = evidence.collect(root, hash_kinds=None, check_integrity=True)
    out = {}
    t0 = time.time()
    out["db"] = [f.to_dict() for f in sbomcheck.check(b, ev, schema=False)]
    out["pkgdb-diff"] = [f.to_dict() for f in baselines.pkgdb_diff(sbom_path, root, ev)]
    for tool, sib in (("ref", None), ("ref+sibling", ctx.sib)):
        e2 = copy.deepcopy(ev)
        refcheck.apply(e2, ctx.ref, names, profile=ctx.profile, sibling=sib)
        out[tool] = [f.to_dict() for f in sbomcheck.check(b, e2, schema=False) + refcheck.devicedb_findings(e2)]
    out["_seconds"] = round(time.time() - t0, 2)
    return out


def score_row(findings, expected, clean):
    """detected?, number of case-level false positives (scored classes, not on the clean image, not the expected
    subject or a cascade on it)."""
    exp_cls, exp_subj = expected[0], expected[1]
    alts = [(exp_cls, exp_subj)] + ([("SBOM-MISSING-COMPONENT", expected[2])] if len(expected) > 2 else [])
    det = any(matches(f, c, s) for f in findings for c, s in alts)
    base = {(f["cls"], f["subject"]) for f in clean}
    fp = 0
    for f in findings:
        if f["cls"] not in SCORED or (f["cls"], f["subject"]) in base:
            continue
        if any(matches(f, c, s) for c, s in alts):
            continue
        subj = f["subject"].lower()
        if any(s.lower() in subj or subj in s.lower() for _c, s in alts) or any(s in f.get("evidence", []) for _c, s in alts):
            continue
        fp += 1
    return det, fp


# ------------------------------------------------------------------ cases
def ipk_member(ref, name, path):
    return reference.ipk_member(ref._get(ref.index[name]["_url"]), path)


def build_cases(it, root, ev, ref, other_root, rng, k):
    pk = [p for p in ev.packages.values() if p.name not in SKIP and not p.name.startswith("kmod-")
          and any(f in ev.files and not f.startswith("etc/") for f in p.files)]
    pk_k = [p for p in ev.packages.values() if p.name.startswith("kmod-") and any(f in ev.files for f in p.files)]
    rng.shuffle(pk)
    rng.shuffle(pk_k)
    pool = pk[: 2 * k] + pk_k[: k]
    rng.shuffle(pool)
    installed = {p.name for p in ev.packages.values()} | {p.canonical for p in ev.packages.values()}
    arch = next(iter(ev.packages.values())).arch
    # not-installed packages with files, from the frozen target index and the base feed
    absent = sorted(n for n, r in ref.index.items() if n not in installed and r.get("Architecture") in (arch, "all")
                    and (r["_src"].startswith("targets/") or r["_src"].endswith("/base")) and not n.startswith("kmod-")
                    and int(r.get("Installed-Size", "0") or 0) > 4096)
    rng.shuffle(absent)
    cases = []
    for i in range(k):
        p = pool[i % len(pool)]
        cases.append({"type": "M1", "pkg": p.name, "canon": p.canonical, "expected": ["SBOM-MISSING-COMPONENT", p.canonical]})
        q = pool[(i + k) % len(pool)]
        cases.append({"type": "M2", "pkg": q.name, "canon": q.canonical, "fake": bump(q.version, rng),
                      "expected": ["SBOM-VERSION-MISMATCH", q.canonical]})
    added = 0
    for n in absent:
        if added >= k:
            break
        pf = ref.package_files(n)
        if not pf or not [f for f in pf["files"] if not f.startswith("etc/")]:
            continue
        rec = ref.index[n]
        abi = rec.get("ABIVersion")
        canon = n[: -len(abi)] if abi and n.endswith(abi) else n
        cases.append({"type": "M3", "pkg": n, "canon": canon, "version": rec["Version"], "files": sorted(pf["files"]),
                      "expected": ["SBOM-PHANTOM-COMPONENT", canon]})
        added += 1
    # unaware
    elfs = [(path, rec["owner"]) for path, rec in ev.files.items() if rec["kind"] == "elf" and rec["owner"]
            and not path.startswith("lib/modules/")]
    rng.shuffle(elfs)
    implants = 0
    for n in absent:
        if implants >= k:
            break
        pf = ref.package_files(n)
        cand = [f for f in pf["files"] if f.startswith(("usr/bin/", "usr/sbin/", "bin/", "sbin/", "usr/lib/")) and
                f not in ev.files]
        for f in cand:
            data = ipk_member(ref, n, f)
            if data and data[:4] == b"\x7fELF":
                rec = ref.index[n]
                abi = rec.get("ABIVersion")
                cases.append({"type": "U1", "path": f, "data_pkg": n,
                              "expected": ["SBOM-UNOWNED-FILE", f, n[: -len(abi)] if abi and n.endswith(abi) else n]})
                implants += 1
                break
    for path, owner in elfs[:k]:
        cases.append({"type": "U2", "path": path, "expected": ["SBOM-INTEGRITY", path]})
    swaps = 0
    if other_root:
        for path, owner in elfs[k:]:
            o = os.path.join(other_root, path)
            if swaps >= k:
                break
            if os.path.isfile(o) and not os.path.islink(o) and sha(o) != ev.files[path].get("sha256"):
                cases.append({"type": "U3", "path": path, "expected": ["SBOM-INTEGRITY", path]})
                swaps += 1
    for p in pool[2 * k % len(pool):][:k] if len(pool) > 2 * k else pool[:k]:
        cases.append({"type": "U4", "pkg": p.name, "files": [f for f in p.files if f in ev.files],
                      "expected": ["SBOM-PHANTOM-COMPONENT", p.canonical]})
    return cases


def apply_case(c, clean_root, case_root, gold, ref, other_root, state, rng):
    """Build the case's file system and declaration; returns the SBOM document."""
    hardlink_copy(clean_root, case_root)
    sb = copy.deepcopy(gold)
    comps = sb["components"]
    t = c["type"]
    if t == "M1":
        sb["components"] = [x for x in comps if x["name"] != c["canon"]]
        if state == "colluding":
            db_remove(case_root, c["pkg"])
    elif t == "M2":
        for x in comps:
            if x["name"] == c["canon"]:
                x["version"] = c["fake"]
                x["purl"] = f"pkg:generic/openwrt/{x['name']}@{c['fake']}"
        if state == "colluding":
            db_set_version(case_root, c["pkg"], c["fake"])
    elif t == "M3":
        comps.append({"type": "application", "bom-ref": f"pkg/{c['canon']}", "name": c["canon"], "version": c["version"],
                      "supplier": {"name": "OpenWrt Project"}, "purl": f"pkg:generic/openwrt/{c['canon']}@{c['version']}",
                      "licenses": [{"expression": "GPL-2.0-only"}]})
        if state == "colluding":
            db_add(case_root, c["pkg"], c["version"], ref.index[c["pkg"]].get("Architecture", "all"), c["files"])
    elif t == "U1":
        write_new(os.path.join(case_root, c["path"]), ipk_member(ref, c["data_pkg"], c["path"]))
        os.chmod(os.path.join(case_root, c["path"]), 0o755)
    elif t == "U2":
        p = os.path.join(case_root, c["path"])
        data = bytearray(open(p, "rb").read())
        i = len(data) // 2 + rng.randint(0, max(1, len(data) // 4))
        i = min(i, len(data) - 1)
        data[i] ^= 0x01
        write_new(p, bytes(data))
    elif t == "U3":
        write_new(os.path.join(case_root, c["path"]), open(os.path.join(other_root, c["path"]), "rb").read())
    elif t == "U4":
        for f in c["files"]:
            if os.path.lexists(os.path.join(case_root, f)):
                os.unlink(os.path.join(case_root, f))
    if state == "stripped":
        db_strip(case_root)
    return sb


def main(corpus, out, work, k=8, ref_cache=None):
    os.makedirs(out, exist_ok=True)
    os.makedirs(work, exist_ok=True)
    items = json.load(open(corpus))
    refs = {}
    roots = {}

    def rootfs(it):
        key = it["image"]
        if key not in roots:
            d = os.path.join(work, "clean", f"{it['release']}_{it['target'].replace('/', '-')}_{it['device']}")
            rf = os.path.join(d, "rootfs")
            if not os.path.isdir(rf):
                up = unpack.unpack(it["image"], d)
                rf = up.rootfs
            roots[key] = rf
        return roots[key]

    rows_path = os.path.join(out, "rows.jsonl")
    done = set()
    if os.path.exists(rows_path):
        for line in open(rows_path):
            r = json.loads(line)
            done.add((r["image"], r["case"], r["state"]))
    fo = open(rows_path, "a")
    clean_path = os.path.join(out, "clean.jsonl")
    for it in items:
        tag = f"{it['release']}_{it['target'].replace('/', '-')}_{it['device']}"
        rk = (it["release"], it["target"])
        if rk not in refs:
            refs[rk] = reference.Reference(it["release"], it["target"], ref_cache or os.path.join(work, "refcache")).load()
        ref = refs[rk]
        root = rootfs(it)
        sibs = [j for j in items if j["release"] == it["release"] and j["target"] == it["target"] and j["device"] != it["device"]]
        sib = None
        if sibs:
            sib = refcheck.sibling_reference(ref, rootfs(sibs[0]), sha(sibs[0]["image"]))
        others = [j for j in items if j["device"] == it["device"] and j["target"] == it["target"] and j["release"] != it["release"]]
        other_root = rootfs(others[0]) if others else None
        profile, ok = refcheck.image_profile(ref, sha(it["image"]))
        assert ok, f"{it['image']} is not an official image of {rk}"
        ctx = Ctx(ref, profile, sib)
        ev = evidence.collect(root, hash_kinds=None)
        gold = gold_sbom(ev, None)
        gpath = os.path.join(work, tag + ".gold.cdx.json")
        json.dump(gold, open(gpath, "w"))
        clean = run_tools(root, gpath, ctx)
        with open(clean_path, "a") as fc:
            fc.write(json.dumps({"image": tag, "sibling": sib["profile"] if sib else None, "components": len(gold["components"]),
                                 "files": len(ev.files), "reference": ev.stats,
                                 "clean": {t: [f for f in clean[t] if f["cls"] in SCORED] for t in TOOLS}}) + "\n")
        rng = random.Random(zlib.crc32(tag.encode()))
        cases = build_cases(it, root, ev, ref, other_root, rng, k)
        case_root = os.path.join(work, "case", "rootfs")
        for ci, c in enumerate(cases):
            states = ["honest", "colluding", "stripped"] if c["type"].startswith("M") else ["unaware"]
            for st in states:
                if (tag, ci, st) in done:
                    continue
                crng = random.Random(zlib.crc32(f"{tag}/{ci}/{st}".encode()))
                sb = apply_case(c, root, case_root, gold, ref, other_root, st, crng)
                spath = os.path.join(work, "case", "sbom.cdx.json")
                json.dump(sb, open(spath, "w"))
                res = run_tools(case_root, spath, ctx)
                row = {"image": tag, "case": ci, "type": c["type"], "state": st, "expected": c["expected"],
                       "seconds": res.pop("_seconds")}
                for t in TOOLS:
                    det, fp = score_row(res[t], c["expected"], clean[t])
                    row[t] = {"detected": det, "fp": fp}
                fo.write(json.dumps(row) + "\n")
                fo.flush()
        print(tag, len(cases), "cases", flush=True)
    shutil.rmtree(os.path.join(work, "case"), ignore_errors=True)


if __name__ == "__main__":
    a = sys.argv[1:]
    rc = None
    if "--ref-cache" in a:
        i = a.index("--ref-cache")
        rc = a[i + 1]
        del a[i:i + 2]
    main(a[0], a[1], a[2], int(a[3]) if len(a) > 3 else 8, rc)
