"""Load declared BOMs (CycloneDX 1.2-1.6 JSON incl. CBOM cryptographic-asset
and ML-BOM machine-learning-model components; SPDX 2.2/2.3 JSON) into one
normalized model."""
from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass
class Component:
    name: str
    version: str | None = None
    ctype: str = "library"          # library|application|firmware|operating-system|cryptographic-asset|machine-learning-model|file|data
    purl: str | None = None
    cpe: str | None = None
    licenses: list = field(default_factory=list)   # list of (kind, value): ("id","MIT") | ("name","GPL-2.0") | ("expression", "...")
    supplier: str | None = None
    hashes: dict = field(default_factory=dict)      # alg -> hex
    bom_ref: str | None = None
    properties: dict = field(default_factory=dict)
    crypto: dict | None = None      # CycloneDX cryptoProperties
    model_card: dict | None = None  # CycloneDX modelCard
    raw: dict | None = None


@dataclass
class Bom:
    fmt: str
    spec_version: str
    components: list
    serial: str | None = None
    timestamp: str | None = None
    authors: list = field(default_factory=list)
    tools: list = field(default_factory=list)
    subject: Component | None = None
    dependencies: dict = field(default_factory=dict)   # ref -> [refs]
    path: str | None = None
    raw: dict | None = None

    def by_type(self, *types):
        return [c for c in self.components if c.ctype in types]


def load(path: str) -> Bom:
    with open(path) as f:
        doc = json.load(f)
    if doc.get("bomFormat") == "CycloneDX":
        b = _cdx(doc)
    elif "spdxVersion" in doc:
        b = _spdx(doc)
    else:
        raise ValueError(f"{path}: not CycloneDX or SPDX JSON")
    b.path = path
    b.raw = doc
    return b


def _cdx_licenses(lst):
    out = []
    for e in lst or []:
        if "expression" in e:
            out.append(("expression", e["expression"]))
        lic = e.get("license") or {}
        if lic.get("id"):
            out.append(("id", lic["id"]))
        elif lic.get("name"):
            out.append(("name", lic["name"]))
    return out


def _cdx_component(c: dict, out: list):
    sup = c.get("supplier") or {}
    comp = Component(
        name=c.get("name", ""), version=c.get("version"), ctype=c.get("type", "library"),
        purl=c.get("purl"), cpe=c.get("cpe"), licenses=_cdx_licenses(c.get("licenses")),
        supplier=sup.get("name") or c.get("publisher") or c.get("author"),
        hashes={h.get("alg", "").upper().replace("-", ""): h.get("content", "").lower() for h in c.get("hashes") or []},
        bom_ref=c.get("bom-ref"),
        properties={p.get("name"): p.get("value") for p in c.get("properties") or []},
        crypto=c.get("cryptoProperties"), model_card=c.get("modelCard"), raw=c)
    out.append(comp)
    for sub in c.get("components") or []:
        _cdx_component(sub, out)


def _cdx(doc: dict) -> Bom:
    comps: list = []
    for c in doc.get("components") or []:
        _cdx_component(c, comps)
    md = doc.get("metadata") or {}
    subj = None
    if md.get("component"):
        tmp: list = []
        _cdx_component(md["component"], tmp)
        subj = tmp[0]
    tools = md.get("tools")
    if isinstance(tools, dict):
        tools = (tools.get("components") or []) + (tools.get("services") or [])
    authors = [a.get("name") for a in md.get("authors") or [] if a.get("name")]
    if md.get("manufacture"):
        authors.append(md["manufacture"].get("name"))
    if md.get("supplier"):
        authors.append(md["supplier"].get("name"))
    deps = {d.get("ref"): list(d.get("dependsOn") or []) for d in doc.get("dependencies") or []}
    return Bom("CycloneDX", str(doc.get("specVersion")), comps, serial=doc.get("serialNumber"),
               timestamp=md.get("timestamp"), authors=[a for a in authors if a], tools=tools or [], subject=subj,
               dependencies=deps)


def _spdx(doc: dict) -> Bom:
    comps = []
    for p in doc.get("packages") or []:
        lic = p.get("licenseConcluded") or p.get("licenseDeclared")
        lics = [] if lic in (None, "NOASSERTION", "NONE") else [("expression", lic)]
        purl = cpe = None
        for r in p.get("externalRefs") or []:
            if r.get("referenceType") == "purl":
                purl = r.get("referenceLocator")
            if r.get("referenceType", "").startswith("cpe"):
                cpe = r.get("referenceLocator")
        sup = p.get("supplier") or ""
        sup = None if sup in ("", "NOASSERTION") else sup.split(":", 1)[-1].strip()
        comps.append(Component(name=p.get("name", ""), version=p.get("versionInfo"), purl=purl, cpe=cpe,
                               licenses=lics, supplier=sup, bom_ref=p.get("SPDXID"),
                               hashes={c["algorithm"].upper().replace("-", ""): c["checksumValue"].lower()
                                       for c in p.get("checksums") or []}, raw=p))
    deps: dict = {}
    for r in doc.get("relationships") or []:
        if r.get("relationshipType") == "DEPENDS_ON":
            deps.setdefault(r["spdxElementId"], []).append(r["relatedSpdxElement"])
    ci = doc.get("creationInfo") or {}
    creators = ci.get("creators") or []
    return Bom("SPDX", doc.get("spdxVersion", ""), comps, serial=doc.get("documentNamespace"),
               timestamp=ci.get("created"), authors=[c for c in creators if not c.startswith("Tool:")],
               tools=[c for c in creators if c.startswith("Tool:")], dependencies=deps)
