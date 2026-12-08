#!/usr/bin/env python3
"""Syft-diff baseline on the frozen adversarial benchmark, with the real Syft (built from source, run offline).

Replays the exact cases of bench/advbench.py (same corpus, same per-image seeds, same case builder) and, per row,
runs Syft on the case's file system, then diffs Syft's inventory against the declared SBOM by name and version
(the same regenerate-and-diff rule as the pkgdb-diff baseline). Rows are scored with advbench.score_row against
Syft's own findings on the untouched image, exactly as the other tools.

Syft is a generator, not a verifier: this adapter (the diff and the name normalisation) is ours.
Name normalisation: OpenWrt package names carry an ABI suffix (libubox20240329); the SBOMs use the name without
it, as OpenWrt's own ABIVersion field defines. We strip it with the ABIVersion values of the clean image's
database and of the release index (an adapter step, not something Syft is asked to know).

Each case row is checked against results/adv_heldout/rows.jsonl (same image, case, type, state, expected) so the
cases are provably the ones the other tools were scored on.

usage: syftbench.py <corpus.json> <advbench_rows.jsonl> <out_dir> <work_dir> <syft_binary> <sandbox_script>
       [per_type] [--ref-cache DIR] [--limit-images N]
"""
from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import advbench as A  # noqa: E402
from bench.faultbench import gold_sbom  # noqa: E402
from bomcheck import bom as bommod, evidence, refcheck, reference, unpack  # noqa: E402

TOOL = "syft-diff"


def run_syft(syft, sandbox, sbx_root, rootfs, out_json):
    """Syft in the bwrap sandbox: no network, nothing visible but /usr, /etc and sbx_root (rootfs + output)."""
    # no network inside, so Syft's update check simply fails (the sandbox clears the environment)
    cmd = [sandbox, sbx_root, syft, "scan", f"dir:{rootfs}", "-q", "-o", f"syft-json={out_json}"]
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    dt = time.time() - t0
    if p.returncode != 0 or not os.path.exists(out_json):
        raise RuntimeError(f"syft failed rc={p.returncode}: {p.stderr[-800:]}")
    doc = json.load(open(out_json))
    os.unlink(out_json)
    return doc, dt


def syft_inventory(doc, abi):
    """name -> version over every artifact Syft reports (any cataloger), ABI suffix stripped."""
    inv, types = {}, {}
    for a in doc.get("artifacts", []):
        n, v = a.get("name") or "", a.get("version") or ""
        if n in abi and abi[n] and n.endswith(abi[n]):
            n = n[: -len(abi[n])]
        inv.setdefault(n, v)
        types[a.get("type", "?")] = types.get(a.get("type", "?"), 0) + 1
    return inv, types


def syft_diff(sbom_path, inv):
    b = bommod.load(sbom_path)
    dec = {c.name: c.version for c in b.components if c.ctype not in ("cryptographic-asset", "machine-learning-model")}
    F = []
    for n in sorted(set(inv) - set(dec)):
        F.append({"cls": "SBOM-MISSING-COMPONENT", "subject": n, "detail": "in Syft inventory, not in SBOM"})
    for n in sorted(set(dec) - set(inv)):
        F.append({"cls": "SBOM-PHANTOM-COMPONENT", "subject": n, "detail": "in SBOM, not in Syft inventory"})
    for n in sorted(set(dec) & set(inv)):
        if (dec[n] or "") != (inv[n] or ""):
            F.append({"cls": "SBOM-VERSION-MISMATCH", "subject": n, "detail": f"{dec[n]} != {inv[n]}"})
    return F


def recorded_cases(tag, ref_rows, built, ev, ref):
    """The case list of the recorded advbench run for this image. The case builder draws unaware (U*) cases from the
    file walk order, which is not stable across runs; the recorded row names the subject, so a U case that differs is
    rebuilt from it (U2 byte flip and U3 swap: the path; U1 implant: the path and the package that owns it in the
    release index; U4 removal: the installed package). M cases must match exactly (they do not depend on walk order)."""
    n = 1 + max(ci for (img, ci, _st) in ref_rows if img == tag)
    out, rebuilt = [], 0
    for ci in range(n):
        rr = next(ref_rows[(tag, ci, st)] for st in ("honest", "unaware", "colluding", "stripped") if (tag, ci, st) in ref_rows)
        b = built[ci] if ci < len(built) else None
        if b is not None and b["type"] == rr["type"] and b["expected"] == rr["expected"]:
            out.append(b)
            continue
        t, e = rr["type"], rr["expected"]
        if t in ("U2", "U3"):
            c = {"type": t, "path": e[1], "expected": e}
        elif t == "U1":
            cands = [nm for nm, r in ref.index.items() if (nm == e[2] or (r.get("ABIVersion") and nm == e[2] + r["ABIVersion"]))]
            cands = [nm for nm in cands if e[1] in (ref.package_files(nm) or {}).get("files", [])]
            src = None
            if not cands:
                # the feed was rebuilt since the recorded run (e.g. libevent_extra-2.1.so.7.0.1 -> 7.0.2 under the same
                # package): implant the package's current file with the same stem under the recorded path
                stem = e[1].split(".so")[0]
                for nm, r in ref.index.items():
                    if nm == e[2] or (r.get("ABIVersion") and nm == e[2] + r["ABIVersion"]):
                        fs = [f for f in (ref.package_files(nm) or {}).get("files", []) if f.split(".so")[0] == stem]
                        if len(fs) == 1:
                            cands, src = [nm], fs[0]
            if len(cands) != 1:
                raise SystemExit(f"cannot rebuild U1 {tag}/{ci}: {cands}")
            c = {"type": t, "path": e[1], "data_pkg": cands[0], "expected": e}
            if src:
                c["src_path"] = src
                print(f"U1 {tag}/{ci}: feed file now {src}; implanted under the recorded path {e[1]}", flush=True)
        elif t == "U4":
            ps = [p for p in ev.packages.values() if p.canonical == e[1]]
            if len(ps) != 1:
                raise SystemExit(f"cannot rebuild U4 {tag}/{ci}: {len(ps)}")
            c = {"type": t, "pkg": ps[0].name, "files": [f for f in ps[0].files if f in ev.files], "expected": e}
        else:
            raise SystemExit(f"M case differs at {tag}/{ci}: {b and b['expected']} vs {e}")
        out.append(c)
        rebuilt += 1
    return out, rebuilt


def main(corpus, adv_rows, out, work, syft, sandbox, k=6, ref_cache=None, limit=None):
    os.makedirs(out, exist_ok=True)
    os.makedirs(work, exist_ok=True)
    items = json.load(open(corpus))[: limit or None]
    ref_rows = {}
    for line in open(adv_rows):
        r = json.loads(line)
        ref_rows[(r["image"], r["case"], r["state"])] = r
    refs, roots = {}, {}

    def rootfs(it):
        key = it["image"]
        if key not in roots:
            d = os.path.join(work, "clean", f"{it['release']}_{it['target'].replace('/', '-')}_{it['device']}")
            rf = os.path.join(d, "rootfs")
            if not os.path.isdir(rf):
                rf = unpack.unpack(it["image"], d).rootfs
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
    clean_done = set()
    if os.path.exists(clean_path):
        for line in open(clean_path):
            clean_done.add(json.loads(line)["image"])
    case_root = os.path.join(work, "case", "rootfs")
    tmp_json = os.path.join(work, "syft-out.json")
    for it in items:
        tag = f"{it['release']}_{it['target'].replace('/', '-')}_{it['device']}"
        rk = (it["release"], it["target"])
        if rk not in refs:
            refs[rk] = reference.Reference(it["release"], it["target"], ref_cache or os.path.join(work, "refcache")).load()
        ref = refs[rk]
        root = rootfs(it)
        others = [j for j in items if j["device"] == it["device"] and j["target"] == it["target"] and j["release"] != it["release"]]
        if not others:   # the other release may be outside --limit-images
            others = [j for j in json.load(open(corpus)) if j["device"] == it["device"] and j["target"] == it["target"]
                      and j["release"] != it["release"]]
        other_root = rootfs(others[0]) if others else None
        ev = evidence.collect(root, hash_kinds=None)
        gold = gold_sbom(ev, None)
        gpath = os.path.join(work, tag + ".gold.cdx.json")
        json.dump(gold, open(gpath, "w"))
        abi = {n: r.get("ABIVersion") for n, r in ref.index.items() if r.get("ABIVersion")}
        abi.update({p.name: p.name[len(p.canonical):] for p in ev.packages.values() if p.name != p.canonical
                    and p.name.startswith(p.canonical)})
        # clean image (inside the sandbox root: hard-link copy, like every case)
        A.hardlink_copy(root, case_root)
        doc, dt = run_syft(syft, sandbox, work, case_root, tmp_json)
        inv, types = syft_inventory(doc, abi)
        clean = syft_diff(gpath, inv)
        if tag not in clean_done:
            with open(clean_path, "a") as fc:
                fc.write(json.dumps({"image": tag, "components": len(gold["components"]), "syft_components": len(inv),
                                     "syft_types": types, "seconds": round(dt, 2),
                                     "clean": [f for f in clean if f["cls"] in A.SCORED]}) + "\n")
        rng = random.Random(zlib.crc32(tag.encode()))
        built = A.build_cases(it, root, ev, ref, other_root, rng, k)
        cases, rebuilt = recorded_cases(tag, ref_rows, built, ev, ref)
        print(tag, "cases rebuilt from the recorded rows:", rebuilt, flush=True)
        for ci, c in enumerate(cases):
            states = ["honest", "colluding", "stripped"] if c["type"].startswith("M") else ["unaware"]
            for st in states:
                if (tag, ci, st) in done:
                    continue
                rr = ref_rows.get((tag, ci, st))
                if rr is None or rr["type"] != c["type"] or rr["expected"] != c["expected"]:
                    raise SystemExit(f"case mismatch with advbench rows at {tag}/{ci}/{st}: {c['expected']} vs "
                                     f"{rr and rr['expected']}")
                crng = random.Random(zlib.crc32(f"{tag}/{ci}/{st}".encode()))
                if c.get("src_path"):
                    sb = A.apply_case({**c, "path": c["src_path"]}, root, case_root, gold, ref, other_root, st, crng)
                    os.rename(os.path.join(case_root, c["src_path"]), os.path.join(case_root, c["path"]))
                else:
                    sb = A.apply_case(c, root, case_root, gold, ref, other_root, st, crng)
                spath = os.path.join(work, "case", "sbom.cdx.json")
                json.dump(sb, open(spath, "w"))
                doc, dt = run_syft(syft, sandbox, work, case_root, tmp_json)
                inv, _types = syft_inventory(doc, abi)
                F = syft_diff(spath, inv)
                det, fp = A.score_row(F, c["expected"], clean)
                # strict: only findings that are not already raised on the untouched image may count as the detection
                # (Syft lists kernel modules by module name, so e.g. a clean-image "missing: slhc" would otherwise match kmod-slhc)
                base = {(f["cls"], f["subject"]) for f in clean}
                new = [f for f in F if (f["cls"], f["subject"]) not in base]
                det_new, _ = A.score_row(new, c["expected"], clean)
                row = {"image": tag, "case": ci, "type": c["type"], "state": st, "expected": c["expected"],
                       "seconds": round(dt, 2), TOOL: {"detected": det, "fp": fp},
                       TOOL + " strict": {"detected": det_new, "fp": fp},
                       "new_findings": [[f["cls"], f["subject"]] for f in new if f["cls"] in A.SCORED][:400]}
                fo.write(json.dumps(row) + "\n")
                fo.flush()
        print(tag, len(cases), "cases", flush=True)
    shutil.rmtree(os.path.join(work, "case"), ignore_errors=True)


if __name__ == "__main__":
    a = sys.argv[1:]
    opts = {}
    for flag in ("--ref-cache", "--limit-images"):
        if flag in a:
            i = a.index(flag)
            opts[flag] = a[i + 1]
            del a[i:i + 2]
    main(a[0], a[1], a[2], a[3], a[4], a[5], int(a[6]) if len(a) > 6 else 6, opts.get("--ref-cache"),
         int(opts["--limit-images"]) if "--limit-images" in opts else None)
