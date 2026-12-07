"""Baselines, each emitting findings in the bomcheck taxonomy so they are scored
the same way:
  schema     - CycloneDX JSON-schema validation (what `cyclonedx validate` checks)
  ntia       - NTIA minimum-elements conformance (as in ntia-conformance-checker / sbomqs)
  pkgdb-diff - regenerate-and-diff: list the package-manager database the way a
               generic SBOM generator does, diff names and versions exactly
  crypto-grep- keyword search for weak-algorithm names in every file (string-based CBOM scanners)
"""
from __future__ import annotations

import os
import re

from bomcheck import bom as bommod
from bomcheck import sbomcheck
from bomcheck.findings import Finding


def schema(sbom_path, root=None, ev=None):
    b = bommod.load(sbom_path)
    return [Finding("SBOM-SCHEMA", "document", e) for e in sbomcheck.validate_schema(b)]


def ntia(sbom_path, root=None, ev=None):
    return sbomcheck.ntia(bommod.load(sbom_path))


def pkgdb_diff(sbom_path, root, ev):
    b = bommod.load(sbom_path)
    dec = {c.name: c.version for c in b.components if c.ctype not in ("cryptographic-asset", "machine-learning-model")}
    inst = {p.canonical: p.version for p in ev.packages.values()}   # ABI suffixes removed, as in the SBOMs
    F = []
    for n in sorted(set(inst) - set(dec)):
        F.append(Finding("SBOM-MISSING-COMPONENT", n, "in package DB, not in SBOM"))
    for n in sorted(set(dec) - set(inst)):
        F.append(Finding("SBOM-PHANTOM-COMPONENT", n, "in SBOM, not in package DB"))
    for n in sorted(set(dec) & set(inst)):
        if (dec[n] or "") != inst[n]:
            F.append(Finding("SBOM-VERSION-MISMATCH", n, f"{dec[n]} != {inst[n]}"))
    return F


WEAK = {"MD5": rb"(?i)\bmd5\b", "SHA-1": rb"(?i)\bsha-?1\b", "DES": rb"(?i)\bdes(?:-cbc|_|\b)", "3DES": rb"(?i)3des|des-ede3|des3",
        "RC4": rb"(?i)\b(?:rc4|arc4|arcfour)\b", "DSA": rb"(?i)\bssh-dss\b|\bdsa\b", "TKIP": rb"\bTKIP\b", "WEP": rb"\bWEP(?:40|104)?\b"}


def crypto_grep(sbom_path, root, ev):
    hits = {k: [] for k in WEAK}
    rx = {k: re.compile(v) for k, v in WEAK.items()}
    for path, rec in ev.files.items():
        if rec["size"] > 8 << 20:
            continue
        data = open(os.path.join(root, path), "rb").read()
        for k, r in rx.items():
            if r.search(data):
                hits[k].append(path)
    return [Finding("CBOM-DEPRECATED-PRIMITIVE", k, f"keyword in {len(v)} files", evidence=v[:50])
            for k, v in hits.items() if v]


ALL = {"schema": schema, "ntia": ntia, "pkgdb-diff": pkgdb_diff}
