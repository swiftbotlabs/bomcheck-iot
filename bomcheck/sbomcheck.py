"""SBOM verification: declared CycloneDX/SPDX claims vs firmware evidence,
plus NTIA minimum elements, SPDX licence hygiene and schema validity."""
from __future__ import annotations

import json
import os
import re

from .bom import Bom
from .evidence import Evidence
from .findings import Finding

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_spdx = None


def spdx_ids():
    global _spdx
    if _spdx is None:
        d = json.load(open(os.path.join(DATA, "spdx-licenses.json")))
        e = json.load(open(os.path.join(DATA, "spdx-exceptions.json")))
        _spdx = ({l["licenseId"]: l.get("isDeprecatedLicenseId", False) for l in d["licenses"]},
                 {x["licenseExceptionId"] for x in e["exceptions"]})
    return _spdx


def license_tokens(expr: str):
    return [t for t in re.split(r"[\s()]+|\bAND\b|\bOR\b|\bWITH\b|,|/", expr or "") if t and t not in ("AND", "OR", "WITH")]


DEPRECATED_MAP = {"GPL-2.0": "GPL-2.0-only", "GPL-2.0+": "GPL-2.0-or-later", "GPL-3.0": "GPL-3.0-only", "GPL-3.0+": "GPL-3.0-or-later",
                  "LGPL-2.1": "LGPL-2.1-only", "LGPL-2.1+": "LGPL-2.1-or-later", "LGPL-2.0": "LGPL-2.0-only",
                  "LGPL-2.0+": "LGPL-2.0-or-later", "LGPL-3.0": "LGPL-3.0-only", "LGPL-3.0+": "LGPL-3.0-or-later",
                  "AGPL-3.0": "AGPL-3.0-only", "GFDL-1.3": "GFDL-1.3-only", "GPL-1.0+": "GPL-1.0-or-later"}


def canon_tokens(expr: str) -> set:
    out = set()
    for t in license_tokens(expr or ""):
        t = DEPRECATED_MAP.get(t, t)
        if t.endswith("+") and t[:-1] + "-or-later" in spdx_ids()[0]:
            t = t[:-1] + "-or-later"
        if t.startswith("LicenseRef-"):
            t = t[len("LicenseRef-"):]
        out.add(t.lower())
    out.discard("unspecified")
    return out


def license_status(expr: str) -> str:
    """'ok' | 'deprecated' | 'unknown' for an SPDX-ish licence string."""
    ids, exc = spdx_ids()
    worst = "ok"
    for t in license_tokens(expr):
        t2 = t.rstrip("+")
        if t2.startswith("LicenseRef-") or t2 in exc:
            continue
        if t2 not in ids:
            return "unknown"
        if ids[t2]:
            worst = "deprecated"
    return worst


def upstream(v: str | None) -> str:
    """Strip the distribution revision: opkg '-N', apk '-rN'."""
    if not v:
        return ""
    v = v.strip()
    m = re.match(r"^(.*?)-r?\d+$", v)
    return m.group(1) if m else v


def validate_schema(bom: Bom) -> list[str]:
    if bom.fmt != "CycloneDX":
        return []
    try:
        import jsonschema
        from referencing import Registry, Resource
    except ImportError:
        return []
    sd = os.path.join(DATA, "schema")
    path = os.path.join(sd, f"bom-{bom.spec_version}.schema.json")
    if not os.path.exists(path):
        return [f"no schema for CycloneDX {bom.spec_version}"]
    res = {}
    for fn in os.listdir(sd):
        res[fn] = Resource.from_contents(json.load(open(os.path.join(sd, fn))))
        res["http://cyclonedx.org/schema/" + fn] = res[fn]
    reg = Registry().with_resources(res.items())
    schema = json.load(open(path))
    cls = jsonschema.validators.validator_for(schema)
    v = cls(schema, registry=reg)
    errs = sorted(v.iter_errors(bom.raw), key=lambda e: list(e.path))
    return [f"{'/'.join(map(str, e.path))}: {e.message[:160]}" for e in errs[:50]]


def ntia(bom: Bom) -> list[Finding]:
    """NTIA 'Minimum Elements for an SBOM' (2021): supplier, component name, version,
    other unique identifiers, dependency relationship, author, timestamp."""
    out = []
    comps = [c for c in bom.components if c.ctype not in ("cryptographic-asset", "machine-learning-model", "data")]
    n = max(1, len(comps))
    miss = {
        "supplier": [c.name for c in comps if not c.supplier],
        "version": [c.name for c in comps if not c.version],
        "unique identifier (purl/cpe/hash)": [c.name for c in comps if not (c.purl or c.cpe or c.hashes)],
    }
    for el, names in miss.items():
        if names:
            out.append(Finding("SBOM-NTIA-MINIMUM", f"element:{el}",
                               f"{len(names)}/{n} components lack {el}", evidence=names[:10]))
    if not bom.authors:
        out.append(Finding("SBOM-NTIA-MINIMUM", "element:author", "document names no SBOM author"))
    if not bom.timestamp:
        out.append(Finding("SBOM-NTIA-MINIMUM", "element:timestamp", "document has no timestamp"))
    if not any(bom.dependencies.values()):
        out.append(Finding("SBOM-NO-DEPENDENCY-GRAPH", "document",
                           f"0 dependency relationships for {n} components"))
    return out


def _cpe23(cpe: str | None) -> str | None:
    if not cpe:
        return None
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if cpe.startswith("cpe:/"):
        parts = cpe[5:].split(":")
        parts += ["*"] * (11 - len(parts))
        return "cpe:2.3:" + ":".join(p or "*" for p in parts[:11])
    return None


def check(bom: Bom, ev: Evidence, image_name: str = "", schema: bool = True) -> list[Finding]:
    F: list[Finding] = []
    if schema:
        for e in validate_schema(bom):
            F.append(Finding("SBOM-SCHEMA", "document", e))
    F += ntia(bom)
    # document-level provenance
    prov = []
    if not bom.subject:
        prov.append("no metadata.component: SBOM does not say which device/image it describes")
    if not bom.serial:
        prov.append("no serialNumber")
    if not any(c.hashes for c in bom.components):
        prov.append("no component hashes: declared artefacts cannot be bound to the shipped bytes")
    if bom.raw and not bom.raw.get("signature"):
        prov.append("document is unsigned")
    for p in prov:
        F.append(Finding("SBOM-PROVENANCE-UNVERIFIABLE", "document", p))

    declared = {}
    for c in bom.components:
        if c.ctype in ("cryptographic-asset", "machine-learning-model", "data"):
            continue
        declared.setdefault(c.name, c)
    installed = {}
    for p in ev.packages.values():
        installed.setdefault(p.canonical, p)
        installed.setdefault(p.name, p)
    inst_names = {p.canonical for p in ev.packages.values()}

    # missing / phantom
    for cn in sorted(inst_names):
        if cn in declared:
            continue
        p = installed[cn]
        if p.name in declared:
            continue
        fw = [f for f in p.files if f.startswith("lib/firmware/") and not os.path.basename(f).startswith("regulatory.db")]
        has_ko = any(f.endswith(".ko") for f in p.files)
        sub = "firmware blob" if fw and not has_ko else "kernel module" if cn.startswith("kmod-") else "package"
        sev = "high" if sub != "kernel module" else "medium"
        F.append(Finding("SBOM-MISSING-COMPONENT", cn, f"installed {sub} {p.name} {p.version} not in SBOM",
                         evidence=[f"{p.db}:{p.name}"] + p.files[:3], severity=sev))
    file_names = {os.path.basename(f) for f in ev.files}

    def file_evidenced(n):
        n2 = n.lower().replace("_", "-")
        return any(b.lower().startswith(("lib" + n2 + ".so", "lib" + n2 + "-", n2 + ".so")) or b.lower() == n2
                   for b in file_names)

    unverifiable = set()
    if ev.pkgdb == "reference":
        # meta packages (no files) cannot be confirmed or refuted from the bytes
        unverifiable = set(getattr(ev, "reference", {}).get("empty_packages", []))
    if ev.packages:
        for dn, c in sorted(declared.items()):
            if dn in inst_names or dn in ev.packages or file_evidenced(dn) or dn in unverifiable:
                continue
            F.append(Finding("SBOM-PHANTOM-COMPONENT", dn, f"declared {dn} {c.version} not installed in {image_name or 'image'}"))

    # versions + licences + identifiers
    for dn, c in sorted(declared.items()):
        p = installed.get(dn)
        if p and p.version:
            dv, iv = (c.version or "").strip(), p.version.strip()
            if dv != iv:
                if upstream(dv) == upstream(iv) and dv != upstream(dv) and iv != upstream(iv):
                    F.append(Finding("SBOM-VERSION-MISMATCH", dn, f"package revision differs: declared '{dv}', installed '{iv}'",
                                     evidence=[f"{p.db}:{p.name}"], severity="medium"))
                elif upstream(dv) == upstream(iv) or dv == upstream(iv) or dv == iv.split("~")[0]:
                    F.append(Finding("SBOM-VERSION-INCOMPLETE", dn, f"declared '{dv}', installed '{iv}'"))
                elif not dv.startswith(upstream(iv)) and not iv.startswith(dv + "-"):
                    F.append(Finding("SBOM-VERSION-MISMATCH", dn, f"declared '{dv}', installed '{iv}'",
                                     evidence=[f"{p.db}:{p.name}"]))
            if p.license and c.licenses:
                dl = {re.sub(r"\s+", " ", v).strip() for _k, v in c.licenses}
                pl = re.sub(r"\s+", " ", p.license).strip()
                if pl not in dl and canon_tokens(pl) != set().union(*(canon_tokens(v) for v in dl)):
                    F.append(Finding("SBOM-LICENSE-MISMATCH", dn, f"SBOM {sorted(dl)} vs package '{pl}'"))
        if not c.licenses:
            F.append(Finding("SBOM-LICENSE-MISSING", dn, "no licence declared"))
        else:
            for kind, val in c.licenses:
                st = license_status(val)
                if kind == "name" and st == "ok":
                    F.append(Finding("SBOM-LICENSE-NONSPDX", dn,
                                     f"valid SPDX id '{val}' placed in license.name (not license.id): tools treat it as free text"))
                elif st == "deprecated":
                    F.append(Finding("SBOM-LICENSE-NONSPDX", dn, f"deprecated SPDX id '{val}'"))
                elif st == "unknown":
                    F.append(Finding("SBOM-LICENSE-NONSPDX", dn, f"'{val}' is not an SPDX licence id/expression"))
        if not (c.cpe or c.purl):
            F.append(Finding("SBOM-NO-IDENTIFIER", dn, "no cpe or purl"))

    # binary evidence vs declared versions
    by_comp = {}
    for h in ev.versions:
        if h.version:
            by_comp.setdefault(h.component, set()).add((h.version, h.path, h.how))
    alias = {"linux": ["kernel"], "mbedtls": ["libmbedtls", "mbedtls"], "openssl": ["libopenssl", "openssl-util"],
             "wolfssl": ["libwolfssl"], "hostapd": ["wpad-basic-mbedtls", "wpad-basic-wolfssl", "wpad-mbedtls", "hostapd"],
             "wpa_supplicant": [], "zlib": ["zlib"], "dropbear": ["dropbear"], "busybox": ["busybox"], "dnsmasq": ["dnsmasq"],
             "ppp": ["ppp"], "curl": ["libcurl", "curl"], "lua": ["liblua", "lua"]}
    for comp, hits in by_comp.items():
        for dn in alias.get(comp, [comp]):
            c = declared.get(dn)
            if not c:
                continue
            dv = upstream(c.version)
            for v, path, how in hits:
                if not _vers_compatible(dv, v):
                    F.append(Finding("SBOM-BINARY-VERSION-CONFLICT", dn,
                                     f"declared {c.version}, {how} in {path} says {v}", evidence=[path]))
            break

    # undeclared bundled dependencies (LicenseFiles of vendored code, presence signatures)
    bundled = {"libtomcrypt": "libtomcrypt", "libtommath": "libtommath"}
    for p in ev.packages.values():
        for lf in p.license_files:
            top = lf.split("/")[0].lower()
            if top in bundled and bundled[top] not in declared:
                F.append(Finding("SBOM-UNDECLARED-DEPENDENCY", f"{p.canonical}>{bundled[top]}",
                                 f"{p.name} vendors {bundled[top]} (LicenseFiles: {lf}); not a separate SBOM component",
                                 evidence=[f"{ev.pkgdb}:{p.name}:LicenseFiles"]))
    # ELF linkage: a needed library that no package owns is an undeclared (vendor-dropped) dependency
    present = {}
    for path in ev.files:
        present.setdefault(os.path.basename(path), path)
    for path, info in ev.elfs.items():
        if info.soname:
            present.setdefault(info.soname, path)
    seen = set()
    for path, info in ev.elfs.items():
        for need in info.needed:
            lib = present.get(need)
            if lib is None or need in seen:
                continue
            real = os.path.realpath(os.path.join(ev.root, lib))
            relreal = os.path.relpath(real, ev.root)
            if ev.files.get(relreal, ev.files.get(lib, {})).get("owner") is None and ev.packages:
                seen.add(need)
                F.append(Finding("SBOM-UNDECLARED-DEPENDENCY", need,
                                 f"{path} links {need} ({relreal}), which no installed package or SBOM component provides",
                                 evidence=[path, relreal], verification="automated"))
    # unowned executables
    declared_files = {n for n in declared if file_evidenced(n)}

    def explained(path):
        b = os.path.basename(path).lower()
        return any(b.startswith(("lib" + n.lower() + ".so", "lib" + n.lower() + "-", n.lower() + ".so")) or b == n.lower()
                   for n in declared_files)

    for f in ev.unowned:
        if ev.files.get(f, {}).get("kind") == "elf" and not explained(f):
            F.append(Finding("SBOM-UNOWNED-FILE", f, "ELF file not owned by any package", evidence=[f]))
    # integrity
    for f in ev.integrity.get("mismatched", []):
        if f.startswith("etc/"):
            continue  # conffiles rewritten by postinst at image build
        src = (getattr(ev, "reference", None) or {}).get("differ_sources", {}).get(f)
        if src and src[1] == "feed":
            # a shared feed can rebuild a package without a version bump; only a sibling image settles it
            F.append(Finding("SBOM-INTEGRITY", f, f"content differs from the signed feed build of {src[0]}; a same-version "
                             "feed rebuild cannot be excluded without an official sibling image (--sibling)",
                             evidence=[f], severity="medium", verification="needs review"))
        elif src:
            F.append(Finding("SBOM-INTEGRITY", f, f"content differs from the publisher's signed build of {src[0]} "
                             f"({src[1]})", evidence=[f]))
        else:
            F.append(Finding("SBOM-INTEGRITY", f, "content differs from package-manager checksum", evidence=[f]))
    return F


def _vers_compatible(declared: str, found: str) -> bool:
    if not declared:
        return True
    d, f = declared.lower(), found.lower()
    if d == f or d.startswith(f) or f.startswith(d):
        return True
    # 2.11-devel vs 2024-09-15-..: hostapd snapshots carry dates, not semver
    if re.match(r"^\d{4}-\d{2}-\d{2}", d):
        return True
    return False
