#!/usr/bin/env python3
"""Render data/edgeai/SOURCES2.md from data/edgeai2/sources.jsonl (+ the two RPi debs reused from
data/edgeai). Recomputes size + sha256 from the bytes on disk; refuses to list a file whose bytes changed."""
import hashlib, json, os, sys
D = "data/edgeai2"
rows, fails, seen = [], [], set()
for line in open(os.path.join(D, "sources.jsonl")):
    r = json.loads(line)
    p = os.path.join(r["dir"], r["file"])
    if r.get("ok") is False:
        fails.append(r); continue
    if p in seen:
        continue
    seen.add(p)
    b = open(p, "rb").read()
    h = hashlib.sha256(b).hexdigest()
    if h != r["sha256"]:
        sys.exit(f"bytes changed: {p}")
    vc = r.get("vendor_check") or "-"
    if r["file"].startswith("Contents-"):
        vc = "sha256 match (debian trixie Release SHA256; Release GPG not verified)"
    rows.append((os.path.relpath(r["dir"], D), r["file"], r["url"], len(b), h, vc))
out = ["# Edge-AI scale-up sources (edgeai2, downloaded 2026-12-07 UTC)", "",
       "Every file below was fetched over HTTP(S) from the vendor's own host (no GitHub), stored under "
       "`data/edgeai2/<dir>/`, and never executed. `vendor hash check` compares the bytes with the digest the "
       "vendor publishes next to the file (ESPHome per-version manifest.json, Raspberry Pi Packages index, PyPI JSON API, "
       "S3 ETag). Size and sha256 are recomputed from the bytes on disk when this file is generated.", "",
       "| dir | file | source URL | size | sha256 | vendor hash check |", "|---|---|---|---|---|---|"]
for r in rows:
    out.append("| %s | %s | %s | %d | %s | %s |" % r)
out += ["", f"Files: {len(rows)}; total bytes: {sum(r[3] for r in rows)}", "",
        "Also used (downloaded earlier, listed in SOURCES.md): `rpi-apt/imx500-models_1.0.0-1_all.deb` and "
        "`rpi-apt/hailo-models_1.0.0-2_all.deb`, both matching the trixie Packages SHA256, and the five microWakeWord "
        "reference files in `declared/tflite/`.", "", "## Failed or refused fetches", "",
        "| URL | status | note |", "|---|---|---|"]
for f in fails:
    out.append(f"| {f['url']} | {f.get('status')} | recorded, moved on |")
out += ["| https://packages.cloud.google.com/apt/dists/coral-edgetpu-stable/Release (and binary-*/Packages) | 403 | "
        "\"denied: Project #844758894060 has been deleted\": the Coral apt repository is gone; Coral models taken from "
        "dl.google.com/coral/canned_models instead |",
        "| https://dl.google.com/coral/canned_models/<non-edgetpu>.tflite (13 files) | 404 | only the *_edgetpu.tflite "
        "variants are published individually |",
        "| https://deb.debian.org/debian/dists/trixie/main/Contents-{all,arm64}.gz | 200 | searched: no .tflite/.onnx/"
        ".gguf/.safetensors/.hef/.rpk in Debian trixie main outside libonnx-testdata (5,795 ONNX conformance-test "
        "files); Debian contributes no shipped edge model, so it is not a study source |"]
open("data/edgeai/SOURCES2.md", "w").write("\n".join(out) + "\n")
print(len(rows), "files,", len(fails), "failed")
