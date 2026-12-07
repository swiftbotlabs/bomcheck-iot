"""Reports: JSON (machine), SARIF 2.1.0 (CI code-scanning), Markdown (human)."""
from __future__ import annotations

import collections
import json

from . import __version__
from .findings import TAXONOMY

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def summary(findings):
    by_cls = collections.Counter(f.cls for f in findings)
    by_kind = collections.Counter(f.kind for f in findings)
    by_ver = collections.Counter(f.verification for f in findings)
    by_sev = collections.Counter(f.severity for f in findings)
    return {"total": len(findings), "by_class": dict(sorted(by_cls.items())), "by_bom": dict(by_kind),
            "by_verification": dict(by_ver), "by_severity": dict(by_sev)}


def to_json(meta, findings, path):
    doc = {"tool": {"name": "bomcheck-iot", "version": __version__}, "subject": meta,
           "summary": summary(findings), "findings": [f.to_dict() for f in sorted(findings, key=lambda f: (SEV_ORDER[f.severity], f.cls, f.subject))]}
    json.dump(doc, open(path, "w"), indent=1, default=str)
    return doc


def to_sarif(meta, findings, path):
    rules = [{"id": k, "name": k.title().replace("-", ""), "shortDescription": {"text": v[1]},
              "properties": {"bom": v[0], "verification": v[3]},
              "defaultConfiguration": {"level": SARIF_LEVEL[v[2]]}} for k, v in TAXONOMY.items()]
    results = []
    for f in findings:
        loc = f.evidence[0] if f.evidence and isinstance(f.evidence[0], str) and "/" in f.evidence[0] else meta.get("sbom", "sbom")
        results.append({"ruleId": f.cls, "level": SARIF_LEVEL[f.severity],
                        "message": {"text": f"{f.subject}: {f.detail}"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": loc}}}],
                        "properties": {"verification": f.verification, "bom": f.kind}})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "bomcheck-iot", "version": __version__, "rules": rules}}, "results": results}]}
    json.dump(doc, open(path, "w"), indent=1)


def to_markdown(meta, findings, path, stats=None):
    s = summary(findings)
    L = [f"# bomcheck-iot report: {meta.get('image_name', meta.get('image', ''))}", ""]
    for k in ("release", "target", "device", "sbom", "pkgdb", "kernel"):
        if meta.get(k):
            L.append(f"- **{k}**: `{meta[k]}`")
    if stats:
        L.append(f"- **evidence**: {stats}")
    L += ["", f"**{s['total']} findings** - by BOM {s['by_bom']} - by severity {s['by_severity']} - "
          f"automated/needs-review/unverifiable {s['by_verification']}", "",
          "| class | n | severity | verification |", "|---|---:|---|---|"]
    for cls, n in sorted(s["by_class"].items(), key=lambda kv: (SEV_ORDER[TAXONOMY[kv[0]][2]], kv[0])):
        vs = collections.Counter(f.verification for f in findings if f.cls == cls)
        vtxt = ", ".join(f"{v} ({c})" if len(vs) > 1 else v for v, c in sorted(vs.items()))
        L.append(f"| {cls} | {n} | {TAXONOMY[cls][2]} | {vtxt} |")
    L += ["", "## Findings (high and medium first, max 200)", ""]
    for f in sorted(findings, key=lambda f: (SEV_ORDER[f.severity], f.cls, f.subject))[:200]:
        L.append(f"- `{f.severity}` **{f.cls}** `{f.subject}` - {f.detail}"
                 + (f" _({f.verification})_" if f.verification != "automated" else ""))
    open(path, "w").write("\n".join(L) + "\n")
