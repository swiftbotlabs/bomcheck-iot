#!/usr/bin/env python3
"""fetch_esphome.py <base_url> <label> <versions_file>: per version get <v>/manifest.json, then the OTA it names,
checking sha256+md5 from that manifest."""
import json, os, subprocess, sys, time
base, label, vf = sys.argv[1:4]
F = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fetch.py")
root = "data/edgeai2/esphome-" + label
for v in open(vf).read().split():
    d = os.path.join(root, v)
    r = subprocess.run([sys.executable, "-I", F, f"{base}/{v}/manifest.json", d], capture_output=True, text=True)
    mp = os.path.join(d, "manifest.json")
    if r.returncode or not os.path.exists(mp):
        print(v, "no manifest", r.stdout.strip()[:200]); continue
    m = json.load(open(mp))
    for b in m.get("builds", []):
        ota = b.get("ota") or {}
        p = ota.get("path", "")
        # paths in per-version manifests may be relative to the version dir or to the base
        url = f"{base}/{p}" if p.startswith(v + "/") else f"{base}/{v}/{os.path.basename(p)}"
        r = subprocess.run([sys.executable, "-I", F, url, d, "--expect-sha256", ota.get("sha256", ""), "--expect-md5",
                            ota.get("md5", ""), "--note", f"{v}/manifest.json", "--cap", "16"], capture_output=True, text=True)
        print(v, r.stdout.strip()[:300], r.stderr.strip()[-200:])
    time.sleep(0.3)
