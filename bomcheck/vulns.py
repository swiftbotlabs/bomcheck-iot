"""Vulnerable-component check against a local cache of NVD CPE matches
(built by scripts/nvd_cache.py, so runs are offline and reproducible).
Identity comes from the SBOM CPE when present, otherwise from evidence
(package CPE-ID in the firmware's own package database)."""
from __future__ import annotations

import json
import os

from .findings import Finding
from .sbomcheck import _cpe23, upstream


def identities(declared, ev):
    """(component, version, cpe23, source) for every component we can identify."""
    out = {}
    dec = {c.name: c for c in declared.components} if declared else {}
    for p in ev.packages.values():
        c = dec.get(p.canonical) or dec.get(p.name)
        cpe = (c.cpe if c and c.cpe else None)
        src = "sbom"
        if not cpe and p.cpe:
            cpe, src = p.cpe, "evidence"
        if not cpe:
            continue
        cpe23 = _cpe23(cpe)
        parts = cpe23.split(":")
        ver = upstream(p.version).split("+")[0]
        if p.canonical == "kernel":
            ver = ver.split("-")[0]
        if parts[5] in ("*", "", "-"):
            parts[5] = ver
        out[p.canonical] = (p.canonical, parts[5], ":".join(parts), src)
    return list(out.values())


def key(cpe23):
    return cpe23.replace("/", "_").replace(":", "_").replace("*", "x")


def check(declared, ev, db_dir) -> list[Finding]:
    F = []
    groups = {}
    for name, ver, cpe23, src in identities(declared, ev):
        groups.setdefault(cpe23, []).append((name, ver, src))
    for cpe23, members in groups.items():
        members.sort(key=lambda m: (m[0] != "kernel", m[0]))
        name, ver, src = members[0]
        p = os.path.join(db_dir, key(cpe23) + ".json")
        if not os.path.exists(p):
            continue
        cves = json.load(open(p))
        if not cves:
            continue
        top = sorted(cves, key=lambda c: -(c.get("cvss") or 0))[:5]
        kernel = ":linux:linux_kernel:" in cpe23
        shared = f" (shared by {len(members)} packages)" if len(members) > 1 else ""
        F.append(Finding("SBOM-VULNERABLE-COMPONENT", name,
                         f"{len(cves)} NVD CVEs match {cpe23}{shared} (identity from {src}); top: "
                         + ", ".join(f"{c['id']}({c.get('cvss')})" for c in top),
                         evidence=[c["id"] for c in cves[:20]],
                         severity="high" if any((c.get("cvss") or 0) >= 7 for c in cves) else "medium",
                         # distro kernels carry backported fixes: NVD version ranges over-match without VEX
                         verification="needs-review" if kernel else "automated"))
    return F
