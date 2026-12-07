#!/bin/sh
# Download the analysis objects listed in objects.json into $1 and check each SHA-256. Exits non-zero on any mismatch.
set -eu
OUT=${1:?usage: fetch.sh <dir>}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
python3 - "$HERE/objects.json" "$OUT" <<'PY'
import hashlib, json, os, sys, urllib.request
spec, out = json.load(open(sys.argv[1])), sys.argv[2]
for o in spec["objects"]:
    p = os.path.join(out, o["file"])
    if not (os.path.exists(p) and hashlib.sha256(open(p, "rb").read()).hexdigest() == o["sha256"]):
        req = urllib.request.Request(f"{spec['base']}/{o['file']}", headers={"User-Agent": "bomcheck-iot-harness"})
        with urllib.request.urlopen(req, timeout=120) as r, open(p + ".part", "wb") as f:
            f.write(r.read())
        os.replace(p + ".part", p)
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    if h != o["sha256"]:
        sys.exit(f"SHA-256 mismatch for {o['file']}: {h}")
    print(f"{o['role']:8} {o['file']}  sha256 OK")
PY
