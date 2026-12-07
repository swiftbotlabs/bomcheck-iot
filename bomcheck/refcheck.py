"""Replace the device-reported inventory with one derived from the bytes and an authenticated publisher reference.

After apply(), ev.packages lists the packages whose files are present with the publisher's bytes, ev.files[*]["owner"]
is the package a file's path AND content belong to, ev.unowned are the files that belong to no authenticated package,
and ev.integrity["mismatched"] are packaged files whose bytes differ from the publisher's build. The device's own
package database is kept in ev.devicedb and compared separately (SBOM-DEVICE-DB-CONFLICT); in this mode it is never
used for a verdict about the BOM.

Reference sources, strongest first:
  sibling  another official image of the same release and target, authenticated by its SHA-256 in the signed
           profiles.json; it was built in the same run, so its files and package versions are build-time exact
  target   packages and kmods of the target, pinned by the signed sha256sums (frozen with the release)
  feed     shared feed packages (signed index); feeds are rebuilt during a release's life, so a feed package's
           version is only "confirmed" through the sibling or the signed manifest, and differing bytes of an
           unconfirmed feed package are reported as unverifiable drift, never as tampering
"""
from __future__ import annotations

import hashlib
import os
import re

from . import evidence as evmod
from .findings import Finding
from .reference import Reference, masked_sha256, resolve

# files the image build writes or rewrites that no package carries verbatim
BUILD_GENERATED = ("usr/lib/opkg/", "etc/opkg/", "etc/apk/", "lib/apk/", "etc/uci-defaults/", "etc/board.d/",
                   "etc/openwrt_version", "etc/openwrt_release", "usr/lib/os-release", "etc/os-release",
                   "etc/device_info", "etc/banner", "etc/shadow", "etc/passwd", "etc/group", "etc/rc.d/",
                   "etc/modules-boot.d/", "etc/modules.d/", "etc/config/", "etc/ssl/certs/")


def image_profile(ref: Reference, image_sha256: str | None):
    """The publisher's profile whose image has this SHA-256 (authenticates the image file itself)."""
    if not image_sha256:
        return None, False
    for name, prof in ref.profiles.get("profiles", {}).items():
        for im in prof.get("images", []):
            if image_sha256 in (im.get("sha256"), im.get("sha256_unsigned")):
                return name, True
    return None, False


def closure(names, ref: Reference):
    res = resolve(names, ref)
    todo = list(set(res.values()))
    seen = set(todo)
    while todo:
        n = todo.pop()
        rec = ref.index.get(n, {})
        deps = [d.strip().split(" ")[0] for d in rec.get("Depends", "").split(",") if d.strip()]
        for d in resolve(deps, ref).values():
            if d not in seen:
                seen.add(d)
                todo.append(d)
    return seen


def _vless(path):
    """Path with version numbers removed (libfoo.so.2.28.9 -> libfoo.so.#)."""
    return re.sub(r"\d+(\.\d+)+", "#", path)


def _sha(root, rel):
    with open(os.path.join(root, rel), "rb") as f:
        data = f.read()
    return hashlib.sha256(data).hexdigest(), masked_sha256(data)


def sibling_reference(ref: Reference, sib_root: str, sib_sha256: str | None):
    """{path: (pkg, sha, masked)} and {pkg: version} from an official sibling image; its package database is
    trusted only because the whole image is pinned by the signed profiles.json."""
    prof, ok = image_profile(ref, sib_sha256)
    if not ok:
        return None
    sev = evmod.collect(sib_root, hash_kinds=None, check_integrity=False)
    files, vers = {}, {}
    for p in sev.packages.values():
        vers[p.name] = p.version
        for f in p.files:
            r = sev.files.get(f)
            if r and r.get("sha256"):
                files[f] = (p.name, r["sha256"], masked_sha256(open(os.path.join(sib_root, f), "rb").read()))
    return {"profile": prof, "files": files, "versions": vers}


def apply(ev, ref: Reference, declared_names=(), image_sha256=None, profile=None, sibling=None):
    """profile: the publisher's device profile, if known (else looked up by the image's SHA-256).
    sibling: the dict from sibling_reference(), or None."""
    official = False
    if not profile:
        profile, official = image_profile(ref, image_sha256)
    db = dict(ev.packages)
    ev.devicedb = db
    ev.devicedb_kind = ev.pkgdb
    hint = set(declared_names) | set(ref.manifest) | {p.name for p in db.values()}
    if sibling:
        hint |= set(sibling["versions"])
    if profile:
        hint |= ref.device_recipe(profile)
    else:
        for prof in ref.profiles.get("profiles", {}).values():
            hint |= {p for p in prof.get("device_packages", []) if not p.startswith("-")}
    cands = closure(hint, ref)
    owners = {}
    meta = {}
    fetch_errors = []
    for n in sorted(cands):
        try:
            pf = ref.package_files(n)
        except Exception as e:  # noqa: BLE001
            fetch_errors.append(f"{n}: {e}")
            continue
        if not pf:
            continue
        meta[n] = pf
        conf = set(pf["conffiles"])
        src = "target" if pf["src"].startswith("targets/") else "feed"
        for path, sha in pf["files"].items():
            owners.setdefault(path, []).append((n, sha, pf["masked"].get(path), path in conf, src))
    sib_files = sibling["files"] if sibling else {}
    sib_vers = sibling["versions"] if sibling else {}

    def confirmed(n):
        """Build-time version of package n and where it is confirmed from (None if only a moving feed knows it)."""
        if n in sib_vers:
            return sib_vers[n], "sibling"
        if n in ref.manifest:
            return ref.manifest[n], "manifest"
        if n in meta and meta[n]["src"].startswith("targets/"):
            return meta[n]["version"], "target index"
        return None, None

    matched, differ, configs, drifted, masked_hits = {}, {}, {}, {}, 0
    differ_src = {}
    unowned = []
    versionless = {}
    for path, cl in owners.items():
        versionless.setdefault(_vless(path), cl[0][0])
    for rel, rec in ev.files.items():
        cand = list(owners.get(rel, []))
        if rel in sib_files:
            n, sha, msha = sib_files[rel]
            cand.insert(0, (n, sha, msha, rel.startswith("etc/"), "sibling"))
        if not cand:
            twin = versionless.get(_vless(rel))
            if twin and meta[twin]["src"] != "sibling" and not meta[twin]["src"].startswith("targets/"):
                rec["owner"] = twin                           # same file, other version of a moving feed package
                drifted.setdefault(twin, []).append(rel)
                continue
            rec["owner"] = None
            if not evmod.PKGDB_PATHS.match(rel):
                unowned.append(rel)
            continue
        sha, msha = _sha(ev.root, rel)
        hit = [c for c in cand if c[1] == sha] or [c for c in cand if msha and c[2] == msha]
        if hit:
            masked_hits += hit[0][1] != sha
            rec["owner"] = hit[0][0]
            matched.setdefault(hit[0][0], []).append(rel)
            continue
        n, src = cand[0][0], cand[0][4]
        rec["owner"] = n
        if any(c[3] for c in cand) or rel.startswith(BUILD_GENERATED):
            configs.setdefault(n, []).append(rel)
        elif src == "feed" and confirmed(n)[0] != meta[n]["version"]:
            drifted.setdefault(n, []).append(rel)     # compared with another build than the image's (or unknown)
        else:
            differ.setdefault(n, []).append(rel)
            differ_src[rel] = (n, src)
    pk = {}
    absent, empty, unconfirmed = [], [], []
    names = set(meta) | set(matched) | set(differ) | set(configs) | set(drifted)
    for n in sorted(names):
        pf = meta.get(n)
        m, d, c, dr = matched.get(n, []), differ.get(n, []), configs.get(n, []), drifted.get(n, [])
        if pf is not None and not pf["files"]:
            empty.append(n)          # meta package: nothing in the bytes can confirm or refute it
            continue
        if not (m or d or c or dr):
            absent.append(n)
            continue
        ver, _how = confirmed(n)
        if ver is None:
            unconfirmed.append(n)
        rec = ref.index.get(n, {})
        abi = rec.get("ABIVersion")
        provides = [p.strip().split(" ")[0].split("=")[0] for p in rec.get("Provides", "").split(",") if p.strip()]
        pk[n] = evmod.Pkg(name=n, version=ver or "", canonical=evmod.canonical_name(n, provides, abi),
                          license=rec.get("License"), cpe=rec.get("CPE-ID"), source=rec.get("SourceName"),
                          arch=rec.get("Architecture"), depends=evmod._deps(rec.get("Depends")),
                          license_files=(rec.get("LicenseFiles") or "").split(),
                          files=sorted(m + d + c + dr), db="reference")
    # the kernel is not a file in the root file system: its exact version is what every kmod in the signed index
    # depends on ("kernel (=6.6.144~<vermagic>-r1)"); it is confirmed when that version's module directory exists
    kver = next((m.group(1) for r in ref.index.values() for m in [re.search(r"kernel \(=([^)]+)\)", r.get("Depends", ""))]
                 if m), None)
    if kver and os.path.isdir(os.path.join(ev.root, "lib/modules", re.split(r"[~-]", kver)[0])):
        kv = re.split(r"[~-]", kver)[0]
        pk["kernel"] = evmod.Pkg(name="kernel", version=kver, canonical="kernel", license="GPL-2.0", db="reference",
                                 files=[f"lib/modules/{kv}"])
    mism = sorted(f for fs in differ.values() for f in fs)
    ev.packages = pk
    ev.unowned = sorted(unowned)
    ev.pkgdb = "reference"
    ev.integrity = {"checked": sum(len(v) for v in matched.values()) + len(mism), "mismatched": mism, "missing": []}
    ev.reference = {"release": ref.release, "target": ref.target, "profile": profile, "image_authenticated": official,
                    "sibling": sibling["profile"] if sibling else None,
                    "chain": ref.log, "candidates": len(cands), "fetched": len(meta), "fetch_errors": fetch_errors,
                    "matched_files": sum(len(v) for v in matched.values()), "matched_after_date_mask": masked_hits,
                    "differing_files": len(mism), "differ_sources": differ_src, "drift_files": sum(len(v) for v in drifted.values()),
                    "drift_packages": sorted(drifted), "empty_packages": sorted(empty),
                    "unconfirmed_versions": sorted(unconfirmed),
                    "config_files": sum(len(v) for v in configs.values()),
                    "unreferenced_files": len(unowned), "absent_candidates": len(absent)}
    ev.stats.update({"packages": len(pk), "unowned": len(unowned)})
    return ev


def devicedb_findings(ev):
    """Compare the device's own package database with the byte-level inventory (the DB is evidence, not truth)."""
    F = []
    db = getattr(ev, "devicedb", None)
    if db is None:
        return F
    if not db:
        F.append(Finding("SBOM-DEVICE-DB-CONFLICT", "package-db",
                         "image carries no package database: nothing on the device describes its software "
                         "(inventory derived from bytes and the publisher's signed packages only)", severity="medium"))
        return F
    bycanon = {}
    for p in ev.packages.values():
        bycanon[p.name] = p
        bycanon.setdefault(p.canonical, p)
    empty = set(ev.reference.get("empty_packages", []))
    for p in sorted(db.values(), key=lambda p: p.name):
        b = bycanon.get(p.name) or bycanon.get(p.canonical)
        if b is None:
            real = [f for f in p.files if f in ev.files]
            if p.files and not real and p.name not in empty:
                F.append(Finding("SBOM-DEVICE-DB-CONFLICT", p.name,
                                 f"package database lists {p.name} {p.version}, but none of its {len(p.files)} files is in the image",
                                 evidence=[f"{ev.devicedb_kind}:{p.name}"]))
            continue
        if p.version and b.version and p.version != b.version:
            F.append(Finding("SBOM-DEVICE-DB-CONFLICT", p.name,
                             f"package database says {p.version}; the publisher's build of these bytes is {b.name} {b.version}",
                             evidence=[f"{ev.devicedb_kind}:{p.name}"] + b.files[:2]))
    dbn = {p.name for p in db.values()} | {p.canonical for p in db.values()}
    for b in sorted(ev.packages.values(), key=lambda p: p.name):
        if b.name not in dbn and b.canonical not in dbn:
            F.append(Finding("SBOM-DEVICE-DB-CONFLICT", b.name,
                             f"files of {b.name} {b.version or '(version unconfirmed)'} are in the image with the publisher's "
                             f"bytes, but the package database has no record of it", evidence=b.files[:3]))
    return F
