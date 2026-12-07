#!/usr/bin/env python3
"""fetch_pypi.py <project>...: per release pick one file (manylinux x86_64 wheel, else py3-none-any, else sdist),
download into data/edgeai2/pypi-<project>/<version>/ and check against PyPI's published sha256."""
import json, os, subprocess, sys, urllib.request
F = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fetch.py")
for p in sys.argv[1:]:
    d = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{p}/json", timeout=60))
    root = f"data/edgeai2/pypi-{p}"
    os.makedirs(root, exist_ok=True)
    json.dump({"info": {k: d["info"].get(k) for k in ("name", "license", "license_expression", "summary", "author", "home_page", "project_urls", "classifiers")},
               "releases": d["releases"]}, open(os.path.join(root, "pypi.json"), "w"), indent=1)
    for v, fs in d["releases"].items():
        whl = [f for f in fs if f["filename"].endswith(".whl") and ("manylinux" in f["filename"] and "x86_64" in f["filename"] or f["filename"].endswith("none-any.whl"))]
        sd = [f for f in fs if f["packagetype"] == "sdist"]
        pick = (whl or sd)[:1]
        for f in pick:
            r = subprocess.run([sys.executable, "-I", F, f["url"], os.path.join(root, v), "--expect-sha256", f["digests"]["sha256"],
                                "--note", "PyPI JSON digest", "--cap", "64"], capture_output=True, text=True)
            print(p, v, r.stdout.strip()[:200], r.stderr.strip()[-200:])
