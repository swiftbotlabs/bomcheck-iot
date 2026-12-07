#!/usr/bin/env python3
"""Build the offline NVD cache used by `--vuln-db`: for every component identity
(CPE from the SBOM, else the package's CPE-ID in the firmware) query the NVD
CVE API 2.0 once (virtualMatchString honours version ranges) and store
[{id, cvss}] per CPE. Respects the public rate limit (5 requests / 30 s)."""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bomcheck import bom, evidence, unpack, vulns  # noqa: E402

API = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString="


def score(v):
    m = v["cve"].get("metrics", {})
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if m.get(k):
            return m[k][0]["cvssData"].get("baseScore")
    return None


def fetch(cpe):
    out, start = [], 0
    while True:
        url = API + urllib.parse.quote(cpe, safe=":*") + f"&startIndex={start}"
        for i in range(6):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "bomcheck-iot-research"})
                d = json.load(urllib.request.urlopen(req, timeout=60))
                break
            except urllib.error.HTTPError as e:
                if e.code in (400, 404):   # NVD rejects malformed match strings (e.g. '~' in versions)
                    print("  rejected", cpe, e.code, flush=True)
                    time.sleep(6.5)
                    return None
                print("  retry", cpe, e, flush=True)
                time.sleep(15 * (i + 1))
            except Exception as e:  # noqa: BLE001
                print("  retry", cpe, e, flush=True)
                time.sleep(15 * (i + 1))
        else:
            raise SystemExit("NVD unreachable")
        out += [{"id": v["cve"]["id"], "cvss": score(v), "published": v["cve"].get("published", "")[:10]}
                for v in d["vulnerabilities"]]
        time.sleep(6.5)
        start += d["resultsPerPage"]
        if start >= d["totalResults"] or not d["resultsPerPage"]:
            return out


def main(corpus, db_dir, work):
    os.makedirs(db_dir, exist_ok=True)
    ids = {}
    for it in json.load(open(corpus)):
        up = unpack.unpack(it["image"], os.path.join(work, os.path.basename(it["image"])))
        ev = evidence.collect(up.rootfs, hash_kinds=(), check_integrity=False)
        dec = bom.load(os.path.join(it["dir"], "bom.cdx.json"))
        for name, ver, cpe, src in vulns.identities(dec, ev):
            ids[cpe] = (name, ver, src)
        import shutil
        shutil.rmtree(os.path.join(work, os.path.basename(it["image"])), ignore_errors=True)
    print(len(ids), "identities", flush=True)
    json.dump(ids, open(os.path.join(db_dir, "_identities.json"), "w"), indent=1)
    for cpe in sorted(ids):
        p = os.path.join(db_dir, vulns.key(cpe) + ".json")
        if os.path.exists(p) or os.path.exists(p + ".rejected"):
            continue
        res = fetch(cpe)
        if res is None:
            json.dump({"rejected": True}, open(p + ".rejected", "w"))
            continue
        json.dump(res, open(p, "w"))
        print(cpe, len(res), flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
