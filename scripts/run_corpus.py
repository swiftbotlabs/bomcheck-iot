#!/usr/bin/env python3
"""Run bomcheck-iot over the whole OpenWrt corpus (data/openwrt/corpus.json):
verify each device image against its release/target's published SBOM and
write per-image reports + results/corpus_summary.json."""
import collections
import datetime as dt
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bomcheck import cli, report  # noqa: E402

AS_OF = dt.datetime(2026, 12, 7, tzinfo=dt.timezone.utc)   # fixed for reproducibility


def main(corpus, out, vuln_db=None):
    idx = json.load(open(corpus))
    rows = []
    for it in idx:
        tag = f"{it['release']}_{it['target'].replace('/', '-')}_{it['device']}"
        od = os.path.join(out, tag)
        os.makedirs(od, exist_ok=True)
        t = time.time()
        meta, F, ev, cx, ai = cli.analyse(it["image"], os.path.join(it["dir"], "bom.cdx.json"), workdir=os.path.join(od, "work"),
                                          as_of=AS_OF, vuln_db=vuln_db,
                                          meta={"release": it["release"], "target": it["target"], "device": it["device"],
                                                "image_sha256": it["sha256"]})
        el = time.time() - t
        report.to_json(meta, F, os.path.join(od, "report.json"))
        report.to_markdown(meta, F, os.path.join(od, "report.md"), ev.stats if ev else None)
        report.to_sarif(meta, F, os.path.join(od, "report.sarif"))
        if ev:
            sb, cb, ab = cli.generated_boms(ev, cx, ai, meta)
            for fn, doc in (("evidence.sbom.cdx.json", sb), ("evidence.cbom.cdx.json", cb), ("evidence.aibom.cdx.json", ab)):
                json.dump(doc, open(os.path.join(od, fn), "w"), indent=1)
        decl = json.load(open(os.path.join(it["dir"], "bom.cdx.json")))
        rows.append({"tag": tag, "release": it["release"], "target": it["target"], "device": it["device"],
                     "declared_components": len(decl.get("components", [])), "spec": decl.get("specVersion"),
                     "pkgdb": meta.get("pkgdb"), "installed": ev.stats["packages"] if ev else None,
                     "files": ev.stats["files"] if ev else None, "elf": ev.stats["elf"] if ev else None,
                     "kernel": meta.get("kernel"), "seconds": round(el, 2), "runtime": meta.get("runtime_s"),
                     "image_bytes": os.path.getsize(it["image"]),
                     "by_class": dict(collections.Counter(f.cls for f in F)),
                     "algorithms_in_use": sorted(a for a, v in (cx or {}).get("algorithms", {}).items() if v["users"]),
                     "certs": len((cx or {}).get("certs", [])), "keys": len((cx or {}).get("keys", [])),
                     "models": len((ai or {}).get("models", [])), "unverifiable": meta.get("unverifiable")})
        print(f"{tag}: {len(F)} findings in {el:.1f}s", flush=True)
        # keep disk small: drop the unpacked rootfs
        import shutil
        shutil.rmtree(os.path.join(od, "work"), ignore_errors=True)
    json.dump(rows, open(os.path.join(out, "corpus_summary.json"), "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
