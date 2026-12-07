#!/usr/bin/env python3
"""Downloader for the edgeai2 study: one file per call, size-capped, appends a record to sources.jsonl.
usage: fetch.py <url> <dest_dir> [--expect-sha256 H] [--expect-md5 H] [--cap MB] [--vendor-check-note TEXT]"""
import argparse, hashlib, json, os, sys, time, urllib.request, urllib.parse
ap = argparse.ArgumentParser()
ap.add_argument("url"); ap.add_argument("dest")
ap.add_argument("--expect-sha256"); ap.add_argument("--expect-md5"); ap.add_argument("--note", default="")
ap.add_argument("--cap", type=int, default=400); ap.add_argument("--name")
ap.add_argument("--log", default="data/edgeai2/sources.jsonl")
a = ap.parse_args()
host = urllib.parse.urlparse(a.url).hostname or ""
if "github" in host:
    sys.exit("refused: github host")
os.makedirs(a.dest, exist_ok=True)
name = a.name or os.path.basename(urllib.parse.urlparse(a.url).path)
out = os.path.join(a.dest, name)
rec = {"url": a.url, "dir": a.dest, "file": name, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
if os.path.exists(out) and not os.path.islink(out):
    data = open(out, "rb").read(); rec["status"] = "cached"
else:
    req = urllib.request.Request(a.url, headers={"User-Agent": "Mozilla/5.0 (research fetch)"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            rec["status"] = r.status
            data = r.read(a.cap * 1048576 + 1)
    except Exception as e:
        rec["status"] = getattr(e, "code", None) or str(e)[:120]
        rec["ok"] = False
        open(a.log, "a").write(json.dumps(rec) + "\n"); print(json.dumps(rec)); sys.exit(1)
    if len(data) > a.cap * 1048576:
        rec["ok"] = False; rec["status"] = "over cap"; open(a.log, "a").write(json.dumps(rec) + "\n"); sys.exit(1)
    tmp = out + ".part"
    open(tmp, "wb").write(data); os.replace(tmp, out)
rec["size"] = len(data); rec["sha256"] = hashlib.sha256(data).hexdigest(); rec["md5"] = hashlib.md5(data).hexdigest()
chk = []
if a.expect_sha256: chk.append("sha256 " + ("match" if a.expect_sha256 == rec["sha256"] else "MISMATCH"))
if a.expect_md5: chk.append("md5 " + ("match" if a.expect_md5 == rec["md5"] else "MISMATCH"))
rec["vendor_check"] = (", ".join(chk) + (" (" + a.note + ")" if a.note else "")) if chk else (a.note or "-")
rec["ok"] = "MISMATCH" not in rec["vendor_check"]
open(a.log, "a").write(json.dumps(rec) + "\n")
print(json.dumps({k: rec[k] for k in ("file", "status", "size", "vendor_check")}))
