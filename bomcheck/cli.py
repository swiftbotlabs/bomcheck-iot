"""bomcheck-iot command line.

  bomcheck verify  --image FW [--sbom S] [--cbom C] [--aibom A] --out DIR [--fail-on high]
  bomcheck generate --image FW --out DIR      (evidence-backed SBOM + CBOM + AI-BOM, CycloneDX 1.6)
"""
from __future__ import annotations

import argparse
import hashlib
import datetime as dt
import json
import os
import sys
import time
import uuid

from . import __version__, aibom, bom, carve, cbom, evidence, report, sbomcheck, unpack, vulns
from .findings import Finding


def analyse(image, sbom_path=None, cbom_path=None, aibom_path=None, workdir=None, as_of=None, vuln_db=None,
            schema=True, meta=None, reference=None, ref_cache=None, offline=False, sibling=None):
    t0 = time.time()
    workdir = workdir or os.path.join("/tmp", "bomcheck-" + uuid.uuid4().hex[:8])
    up = unpack.unpack(image, workdir)
    meta = dict(meta or {})
    meta.update({"image": image, "image_name": os.path.basename(image), "unpack": up.method,
                 "squashfs_offsets": up.squashfs_offsets, "notes": up.notes})
    if not up.rootfs:
        meta["unverifiable"] = "no file system recovered (encrypted or unknown container)"
        ai = carve.discover_flat(image) if os.path.isfile(image) else {"models": []}
        if ai["models"]:   # microcontroller app image: models linked into the flat binary can still be checked
            meta["unverifiable"] += "; AI models carved from the flat image (AI-BOM checks only)"
            daibom = bom.load(aibom_path) if aibom_path else None
            declared = bom.load(sbom_path) if sbom_path else None
            return meta, aibom.check(ai, declared, daibom), None, None, ai
        return meta, [], None, None, None
    t1 = time.time()
    declared = bom.load(sbom_path) if sbom_path else None
    ref = None
    if reference and reference != "none":
        from . import reference as refmod, refcheck
        rel, tgt = refmod.from_image(up.rootfs) if reference == "auto" else reference.split(":", 1)
        if rel and tgt:
            ref = refmod.Reference(rel, tgt, ref_cache or os.path.join(os.path.expanduser("~"), ".cache", "bomcheck-ref"),
                                   offline=offline).load()
        else:
            meta["reference"] = "not an OpenWrt image (no etc/openwrt_release): reference mode skipped"
    ev = evidence.collect(up.rootfs, hash_kinds=None if ref else ("elf", "pem", "model"))
    if ref is not None and not ref.apk:
        if not meta.get("image_sha256") and os.path.isfile(image):
            meta["image_sha256"] = hashlib.sha256(open(image, "rb").read()).hexdigest()
        names = [c.name for c in declared.components] if declared else []
        sib = None
        if sibling:
            sup = unpack.unpack(sibling, os.path.join(workdir, "sibling"))
            ssha = hashlib.sha256(open(sibling, "rb").read()).hexdigest() if os.path.isfile(sibling) else None
            sib = refcheck.sibling_reference(ref, sup.rootfs, ssha) if sup.rootfs else None
            if sib is None:
                meta["sibling"] = "not used: its SHA-256 is not in the signed profiles.json of this release and target"
        refcheck.apply(ev, ref, names, meta.get("image_sha256"), sibling=sib)
        meta["reference"] = ev.reference
    elif ref is not None:
        meta["reference"] = {"release": ref.release, "target": ref.target, "chain": ref.log,
                             "note": "apk release: index-level reference only; inventory from the device database"}
    t2 = time.time()
    dcbom = bom.load(cbom_path) if cbom_path else None
    daibom = bom.load(aibom_path) if aibom_path else None
    F = []
    if declared:
        F += sbomcheck.check(declared, ev, os.path.basename(image), schema=schema)
        meta["sbom"] = sbom_path
    cx = cbom.discover(ev, as_of=as_of)
    F += cbom.check(cx, declared, dcbom)
    ai = carve.extend(aibom.discover(ev), ev)   # + .hef/.rpk containers and TFLite linked into other files
    F += aibom.check(ai, declared, daibom)
    F += aibom.opaque_blobs(ev, ai)
    if ev.pkgdb == "reference":
        from . import refcheck
        F += refcheck.devicedb_findings(ev)
    if ev.pkgdb == "opkg":
        owned = sum(1 for r in ev.files.values() if r["owner"])
        F.append(Finding("SBOM-INTEGRITY-UNVERIFIABLE", "package-db",
                         f"opkg records no file digests: {owned} packaged files cannot be checked for tampering",
                         evidence=["usr/lib/opkg/info/*.list"]))
    if vuln_db:
        F += vulns.check(declared, ev, vuln_db)
    t3 = time.time()
    meta.update({"pkgdb": ev.pkgdb, "kernel": ev.kernel, "evidence": ev.stats,
                 "runtime_s": {"unpack": round(t1 - t0, 2), "evidence": round(t2 - t1, 2), "checks": round(t3 - t2, 2)}})
    return meta, F, ev, cx, ai


def generated_boms(ev, cx, ai, meta):
    comps = []
    for p in sorted(ev.packages.values(), key=lambda p: p.name):
        c = {"type": "library" if p.name.startswith("lib") else "application", "bom-ref": f"pkg/{p.name}",
             "name": p.canonical, "version": p.version,
             "purl": f"pkg:generic/openwrt/{p.canonical}@{p.version}" + (f"?arch={p.arch}" if p.arch else "")}
        if p.license:
            st = sbomcheck.license_status(p.license)
            c["licenses"] = [{"license": {"id": p.license}}] if st == "ok" and " " not in p.license.strip() \
                else [{"expression": p.license}] if st == "ok" else [{"license": {"name": p.license}}]
        if p.cpe:
            c["cpe"] = p.cpe
        files = [f for f in p.files if ev.files.get(f, {}).get("sha256")][:50]
        if files:
            c["evidence"] = {"occurrences": [{"location": f} for f in files[:10]]}
        comps.append(c)
    deps = []
    names = {p.name for p in ev.packages.values()}
    for p in ev.packages.values():
        deps.append({"ref": f"pkg/{p.name}", "dependsOn": sorted({f"pkg/{d}" for d in p.depends if d in names})})
    md = {"timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
          "tools": {"components": [{"type": "application", "name": "bomcheck-iot", "version": __version__}]},
          "component": {"type": "firmware", "name": meta.get("image_name", "firmware"),
                        "hashes": [{"alg": "SHA-256", "content": meta["image_sha256"]}] if meta.get("image_sha256") else []}}
    base = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": md}
    sb = dict(base, serialNumber=f"urn:uuid:{uuid.uuid4()}", components=comps, dependencies=deps)
    cb = dict(base, serialNumber=f"urn:uuid:{uuid.uuid4()}", components=cbom.to_cyclonedx(cx))
    ab = dict(base, serialNumber=f"urn:uuid:{uuid.uuid4()}", components=aibom.to_cyclonedx(ai))
    return sb, cb, ab


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bomcheck", description="Unified SBOM/CBOM/AI-BOM verification for IoT firmware")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("verify", "generate"):
        p = sub.add_parser(name)
        p.add_argument("--image", required=True, help="firmware image, rootfs tarball or unpacked directory")
        p.add_argument("--out", required=True)
        p.add_argument("--workdir")
        p.add_argument("--as-of", help="UTC date for certificate expiry (default: now)")
        if name == "verify":
            p.add_argument("--sbom")
            p.add_argument("--cbom")
            p.add_argument("--aibom")
            p.add_argument("--vuln-db", help="directory with cached NVD CVE matches (see scripts/nvd_cache.py)")
            p.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never")
        p.add_argument("--reference", default="none",
                       help="'auto' or RELEASE:TARGET: check bytes against OpenWrt's signed packages instead of trusting "
                            "the device package database (default: none)")
        p.add_argument("--ref-cache", help="cache directory for the signed reference (default ~/.cache/bomcheck-ref)")
        p.add_argument("--offline", action="store_true", help="use only the reference cache, no downloads")
        p.add_argument("--sibling", help="another official image of the same release and target (authenticated by "
                                         "its SHA-256 in the signed profiles.json): build-time reference for feed packages")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    as_of = dt.datetime.fromisoformat(a.as_of).replace(tzinfo=dt.timezone.utc) if a.as_of else None
    meta, F, ev, cx, ai = analyse(a.image, getattr(a, "sbom", None), getattr(a, "cbom", None), getattr(a, "aibom", None),
                                  workdir=a.workdir or os.path.join(a.out, "work"), as_of=as_of,
                                  vuln_db=getattr(a, "vuln_db", None), reference=a.reference, ref_cache=a.ref_cache,
                                  offline=a.offline, sibling=a.sibling)
    if ev is None and not ai:
        print(json.dumps(meta, indent=1))
        return 3
    if ev is None:                               # flat image: AI-BOM evidence only
        ab = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": aibom.to_cyclonedx(ai)}
        json.dump(ab, open(os.path.join(a.out, "evidence.aibom.cdx.json"), "w"), indent=1)
        report.to_json(meta, F, os.path.join(a.out, "report.json"))
        report.to_sarif(meta, F, os.path.join(a.out, "report.sarif"))
        report.to_markdown(meta, F, os.path.join(a.out, "report.md"), {})
        print(f"{meta['image_name']}: {len(F)} findings (flat image, AI-BOM only) -> {a.out}/report.md")
        return 0
    sb, cb, ab = generated_boms(ev, cx, ai, meta)
    for fn, doc in (("evidence.sbom.cdx.json", sb), ("evidence.cbom.cdx.json", cb), ("evidence.aibom.cdx.json", ab)):
        json.dump(doc, open(os.path.join(a.out, fn), "w"), indent=1)
    if a.cmd == "generate":
        print(f"wrote {a.out}/evidence.{{sbom,cbom,aibom}}.cdx.json: {len(sb['components'])} components, "
              f"{len(cb['components'])} crypto assets, {len(ab['components'])} AI components")
        return 0
    report.to_json(meta, F, os.path.join(a.out, "report.json"))
    report.to_sarif(meta, F, os.path.join(a.out, "report.sarif"))
    report.to_markdown(meta, F, os.path.join(a.out, "report.md"), ev.stats)
    s = report.summary(F)
    print(f"{meta['image_name']}: {s['total']} findings {s['by_severity']} -> {a.out}/report.md")
    if a.fail_on != "never":
        bad = {"high": ["high"], "medium": ["high", "medium"], "low": ["high", "medium", "low"]}[a.fail_on]
        if any(f.severity in bad for f in F):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
