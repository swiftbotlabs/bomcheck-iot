#!/usr/bin/env python3
"""Scaled edge-AI AI-BOM study: real shipped models from several vendors and ecosystems, many firmware / package
versions, and three discovery methods run on the same inputs:

  (a) filename baseline  - what a file-cataloguing SBOM generator sees: files named *.tflite, *.onnx, *.hef, *.rpk,
                           *.gguf, *.safetensors, *.pb, *.pt (a flat MCU image is one opaque file: it finds nothing)
  (b) hash baseline      - whole-file SHA-256 of every file in the input against vendor-published reference model
                           files (a reference never counts for the source it was taken from)
  (c) bomcheck-iot       - the unchanged CLI (`bomcheck verify`), i.e. content-based discovery (TFLite carving, ONNX /
                           GGUF / ggml / HEF / RPK parsers); models read from its evidence.aibom.cdx.json

Run:  python3 -I -u scripts/edgeai_scale.py --data data/edgeai2 --data1 data/edgeai \
          --work work/edgeai2 --out results/edgeai2.json

Inputs are downloaded beforehand (data/edgeai/SOURCES2.md lists each URL, size, sha256 and vendor-hash check);
this script only reads bytes. Nothing downloaded is executed or installed."""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "scripts"))
from bomcheck import aibom, carve  # noqa: E402
import edgeai_study as E  # noqa: E402  (deb helpers, ESP image parser, DEP-5 reader)

MODEL_EXT = (".tflite", ".onnx", ".hef", ".rpk", ".gguf", ".safetensors", ".pb", ".pt")
MAX_UNPACK = 1 << 30
MAX_FILES = 20000
MAX_READ = 512 << 20
CLI = ("import sys; sys.path.insert(0, %r); from bomcheck.cli import main; sys.exit(main(sys.argv[1:]))" % HERE)

# ---- sources ---------------------------------------------------------------------------------------------------
SOURCES = [
    {"id": "esphome-voice-pe", "ecosystem": "ESPHome firmware (Nabu Casa)", "vendor": "Nabu Casa", "kind": "esp",
     "device": "Home Assistant Voice PE", "glob": "esphome-voice-pe/*/*.ota.bin"},
    {"id": "esphome-esp32-s3-box-3", "ecosystem": "ESPHome firmware (Nabu Casa)", "vendor": "ESPHome / Espressif hw",
     "kind": "esp", "device": "ESP32-S3-BOX-3", "glob": "esphome-esp32-s3-box-3/*/*.ota.bin"},
    {"id": "esphome-esp32-s3-box", "ecosystem": "ESPHome firmware (Nabu Casa)", "vendor": "ESPHome / Espressif hw",
     "kind": "esp", "device": "ESP32-S3-BOX", "glob": "esphome-esp32-s3-box/*/*.ota.bin"},
    {"id": "esphome-esp32-s3-box-lite", "ecosystem": "ESPHome firmware (Nabu Casa)", "vendor": "ESPHome / Espressif hw",
     "kind": "esp", "device": "ESP32-S3-BOX-Lite", "glob": "esphome-esp32-s3-box-lite/*/*.ota.bin"},
    {"id": "esphome-m5stack-atom-echo", "ecosystem": "ESPHome firmware (Nabu Casa)", "vendor": "ESPHome / M5Stack hw",
     "kind": "esp", "device": "M5Stack Atom Echo", "glob": "esphome-m5stack-atom-echo/*/*.ota.bin"},
    {"id": "rpi-imx500-models", "ecosystem": "Raspberry Pi apt (Sony IMX500 AI Camera)", "vendor": "Raspberry Pi / Sony",
     "kind": "deb", "globs": ["@2/rpi-imx500-models-1.9.0/*.deb", "@1/rpi-apt/imx500-models_*.deb"]},
    {"id": "rpi-hailo-models", "ecosystem": "Raspberry Pi apt (Hailo AI Kit / HAT+)", "vendor": "Raspberry Pi / Hailo",
     "kind": "deb", "globs": ["@2/rpi-hailo-models-1.0.0-1/*.deb", "@1/rpi-apt/hailo-models_*.deb"]},
    {"id": "coral-canned-models", "ecosystem": "Google Coral (Edge TPU)", "vendor": "Google Coral", "kind": "tar",
     "glob": "coral-canned-models/*.tar.gz"},
    {"id": "coral-edgetpu-api", "ecosystem": "Google Coral (Edge TPU)", "vendor": "Google Coral", "kind": "tar",
     "glob": "coral-edgetpu-api/*.tar.gz"},
    {"id": "pypi-pymicro-wakeword", "ecosystem": "PyPI voice libraries (Open Home Foundation)", "vendor": "OHF / rhasspy",
     "kind": "pypi", "glob": "pypi-pymicro-wakeword/*/*"},
    {"id": "pypi-pyopen-wakeword", "ecosystem": "PyPI voice libraries (Open Home Foundation)", "vendor": "OHF / rhasspy",
     "kind": "pypi", "glob": "pypi-pyopen-wakeword/*/*"},
    {"id": "pypi-pysilero-vad", "ecosystem": "PyPI voice libraries (Open Home Foundation)", "vendor": "OHF / rhasspy",
     "kind": "pypi", "glob": "pypi-pysilero-vad/*/*"},
    {"id": "pypi-pymicro-vad", "ecosystem": "PyPI voice libraries (Open Home Foundation)", "vendor": "OHF / rhasspy",
     "kind": "pypi", "glob": "pypi-pymicro-vad/*/*"},
]

# vendor-published model files used as hash references (baseline b and provenance); 'source' = the study source
# the file comes from (it is not used as a reference for that source).
REFERENCES = [
    {"set": "microWakeWord official model files", "glob": "@1/declared/tflite/*.tflite", "source": None},
    {"set": "Hailo Model Zoo compiled HEF (S3)", "glob": "@2/ref-hailo-mz/*/*.hef", "source": None},
    {"set": "Coral canned models, individually published", "glob": "@2/ref-coral-canned/*.tflite", "source": None},
    {"set": "pymicro-wakeword wheels (PyPI)", "pypi": "pypi-pymicro-wakeword", "source": "pypi-pymicro-wakeword"},
    {"set": "pyopen-wakeword wheels (PyPI)", "pypi": "pypi-pyopen-wakeword", "source": "pypi-pyopen-wakeword"},
    {"set": "pysilero-vad wheels (PyPI)", "pypi": "pypi-pysilero-vad", "source": "pypi-pysilero-vad"},
]
MWW_REF_URLS = {  # where the coordinator fetched the microWakeWord reference files (data/edgeai/SOURCES.md)
    "hey_jarvis": "https://raw.githubusercontent.com/esphome/micro-wake-word-models/main/models/v2/hey_jarvis.tflite",
    "hey_mycroft": "https://raw.githubusercontent.com/esphome/micro-wake-word-models/main/models/v2/hey_mycroft.tflite",
    "vad": "https://raw.githubusercontent.com/esphome/micro-wake-word-models/main/models/v2/vad.tflite",
    "okay_nabu": "https://github.com/kahrendt/microWakeWord/releases/download/okay_nabu_20241226.3/okay_nabu.tflite",
    "stop": "https://github.com/kahrendt/microWakeWord/releases/download/stop/stop.tflite"}

# upstream licence evidence, each from a non-GitHub primary page saved under <data>/licence-sources/
UPSTREAM = {
    "openwakeword": {"license": "CC-BY-NC-SA-4.0 (pre-trained models); Apache-2.0 (code)",
                     "source": "https://pypi.org/project/openwakeword/ (README, section 'License', v0.6.0)",
                     "quote": "All of the included pre-trained models are licensed under the Creative Commons "
                              "Attribution-NonCommercial-ShareAlike 4.0 International license"},
    "ultralytics": {"license": "AGPL-3.0", "source": "https://pypi.org/project/ultralytics/ (License: AGPL-3.0)"},
    "yolov5": {"license": "GPL (yolov5 PyPI package; Ultralytics YOLOv5 repo is AGPL-3.0)",
               "source": "https://pypi.org/project/yolov5/ (License: GPL)"},
    "silero-vad": {"license": "MIT", "source": "https://pypi.org/project/silero-vad/ (classifier MIT License; README "
                   "'Published under permissive license (MIT)')"},
    "microwakeword": {"license": "Apache-2.0 (as redistributed by OHF in pymicro-wakeword)",
                      "source": "https://pypi.org/project/pymicro-wakeword/ (License: Apache-2.0)"},
}
OWW_PRETRAINED = {"alexa", "hey_jarvis", "hey_mycroft", "hey_rhasspy"}   # openWakeWord's published wake-word models
YOLO_ULTRALYTICS = re.compile(r"^(yolov5|yolov8|yolov11|yolo11)")

WAKE_WORDS = dict(E.WAKE_WORDS, alexa="Alexa")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def vkey(v: str):
    ep = 0
    if ":" in v:
        e, v = v.split(":", 1)
        ep = int(e) if e.isdigit() else 0
    return (ep, [int(x) for x in re.findall(r"\d+", v.split("~")[0].split("-")[0])], v)


def rpath(data: str, data1: str, g: str) -> str:
    if g.startswith("@1/"):
        return os.path.join(data1, g[3:])
    if g.startswith("@2/"):
        return os.path.join(data, g[3:])
    return os.path.join(data, g)


# ---- safe unpackers (no links, size/count caps, no absolute or parent paths) ---------------------------------

def _safe_name(n: str) -> str | None:
    n = n.replace("\\", "/")
    if n.startswith("/") or any(p == ".." for p in n.split("/")) or not n.strip("/"):
        return None
    return n


def unpack_zip(path: str, dest: str) -> int:
    total = 0
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        if len(infos) > MAX_FILES:
            raise ValueError("too many members")
        for i in infos:
            total += i.file_size
            if total > MAX_UNPACK:
                raise ValueError("decompressed size cap")
        for i in infos:
            n = _safe_name(i.filename)
            if n is None or i.is_dir():
                continue
            out = os.path.join(dest, n)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with z.open(i) as src, open(out, "wb") as dst:
                left = i.file_size + 1
                while chunk := src.read(min(1 << 20, left)):
                    left -= len(chunk)
                    if left <= 0:
                        raise ValueError("member larger than declared")
                    dst.write(chunk)
    return total


def unpack_tar(path: str, dest: str) -> int:
    total = 0
    with tarfile.open(path, "r:*") as t:
        ms = t.getmembers()
        if len(ms) > MAX_FILES:
            raise ValueError("too many members")
        keep = []
        for m in ms:
            total += max(m.size, 0)
            if total > MAX_UNPACK:
                raise ValueError("decompressed size cap")
            if m.isfile() or m.isdir():
                keep.append(m)
        t.extractall(dest, members=keep, filter="data")
    return total


def unpack_nested_wheels(root: str) -> list[str]:
    done = []
    for dp, _dn, fn in os.walk(root):
        for f in fn:
            if f.endswith(".whl") and not os.path.islink(os.path.join(dp, f)):
                d = os.path.join(dp, f + ".d")
                unpack_zip(os.path.join(dp, f), d)
                done.append(os.path.relpath(os.path.join(dp, f), root))
    return done


def walk_files(root: str):
    for dp, _dn, fn in os.walk(root):
        for f in sorted(fn):
            p = os.path.join(dp, f)
            if not os.path.islink(p) and os.path.isfile(p):
                yield os.path.relpath(p, root)


# ---- vendor hash checks ---------------------------------------------------------------------------------------

def load_jsonl(path):
    out = {}
    if os.path.exists(path):
        for line in open(path):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("ok") is not False and r.get("sha256"):
                out[os.path.join(r["dir"], r["file"])] = r
    return out


def s3_multipart_ok(b: bytes, etag: str) -> str | None:
    if "-" not in etag:
        return "match" if hashlib.md5(b).hexdigest() == etag else "MISMATCH"
    h, n = etag.split("-")
    for mib in (5, 8, 15, 16, 32, 50, 64, 100):
        ps = mib << 20
        parts = [b[i:i + ps] for i in range(0, len(b), ps)]
        if len(parts) != int(n):
            continue
        if hashlib.md5(b"".join(hashlib.md5(p).digest() for p in parts)).hexdigest() == h:
            return f"match (multipart, {mib} MiB parts)"
    return "not verifiable (multipart part size unknown)"


def packages_index(data1: str) -> dict:
    import gzip
    idx = {}
    for f in glob.glob(os.path.join(data1, "rpi-apt", "Packages-*.gz")):
        rel = os.path.basename(f)
        for para in gzip.open(f, "rt", errors="replace").read().split("\n\n"):
            fn = re.search(r"^Filename: (.+)$", para, re.M)
            sh = re.search(r"^SHA256: (\w+)$", para, re.M)
            if fn and sh:
                idx[os.path.basename(fn.group(1))] = (sh.group(1), rel)
    return idx


def vendor_check(src, path, b_sha, ctx) -> dict:
    base = os.path.basename(path)
    if src["kind"] == "esp":
        mp = os.path.join(os.path.dirname(path), "manifest.json")
        try:
            ota = json.load(open(mp))["builds"][0]["ota"]
        except (OSError, ValueError, KeyError, IndexError):
            return {"status": "no manifest"}
        if ota.get("sha256"):
            return {"status": "match" if ota["sha256"] == b_sha else "MISMATCH", "against": "manifest.json ota.sha256"}
        md5 = hashlib.md5(open(path, "rb").read()).hexdigest()
        return {"status": "match" if ota.get("md5") == md5 else "MISMATCH", "against": "manifest.json ota.md5 (no sha256 published)"}
    if src["kind"] == "deb":
        hit = ctx["packages"].get(base)
        if not hit:
            return {"status": "no vendor hash", "against": "version not in the current RPi Packages indexes; "
                    "integrity checked by the package's own md5sums"}
        return {"status": "match" if hit[0] == b_sha else "MISMATCH", "against": f"{hit[1]} SHA256 (InRelease GPG not verified)"}
    if src["kind"] == "pypi":
        pj = os.path.join(os.path.dirname(os.path.dirname(path)), "pypi.json")
        try:
            rel = json.load(open(pj))["releases"][os.path.basename(os.path.dirname(path))]
        except (OSError, ValueError, KeyError):
            return {"status": "no index"}
        for f in rel:
            if f["filename"] == base:
                return {"status": "match" if f["digests"]["sha256"] == b_sha else "MISMATCH", "against": "PyPI JSON sha256 digest"}
        return {"status": "file not in index"}
    return {"status": "no vendor hash", "against": "dl.google.com publishes no digest"}


# ---- references -----------------------------------------------------------------------------------------------

def build_references(data, data1, work, fetched) -> list[dict]:
    refs = []
    for r in REFERENCES:
        if "glob" in r:
            for f in sorted(glob.glob(rpath(data, data1, r["glob"]))):
                b = open(f, "rb").read()
                rec = {"set": r["set"], "name": os.path.basename(f), "file": f, "size": len(b), "sha256": sha256(b),
                       "source": r["source"]}
                fr = fetched.get(f)
                if fr:
                    rec["url"] = fr["url"]
                    m = re.search(r'ETag ([0-9a-f]+(?:-\d+)?)', fr.get("vendor_check", ""))
                    if "S3" in fr.get("vendor_check", ""):
                        et = m.group(1) if m else None
                        if et is None and "md5 match" in fr.get("vendor_check", ""):
                            et = fr["md5"]
                        rec["vendor_check"] = "S3 ETag " + (s3_multipart_ok(b, et) if et else "missing")
                    else:
                        rec["vendor_check"] = fr.get("vendor_check")
                elif "declared/tflite" in f:
                    rec["url"] = MWW_REF_URLS.get(rec["name"][:-7])
                    rec["vendor_check"] = "fetched earlier by the coordinator (data/edgeai/SOURCES.md)"
                refs.append(rec)
        else:
            for whl in sorted(glob.glob(os.path.join(data, r["pypi"], "*", "*"))):
                if not whl.endswith((".whl", ".tar.gz")):
                    continue
                ver = os.path.basename(os.path.dirname(whl))
                d = os.path.join(work, "refs", r["pypi"], ver)
                if not os.path.isdir(d):
                    (unpack_zip if whl.endswith(".whl") else unpack_tar)(whl, d)
                for rel in walk_files(d):
                    b = open(os.path.join(d, rel), "rb").read() if os.path.getsize(os.path.join(d, rel)) < MAX_READ else b""
                    if aibom.detect_model(rel, b):
                        refs.append({"set": r["set"], "name": os.path.basename(rel), "file": f"{whl}!{rel}", "size": len(b),
                                     "sha256": sha256(b), "source": r["source"], "version": ver,
                                     "url": (fetched.get(whl) or {}).get("url"), "vendor_check": "wheel sha256 = PyPI digest"})
    return refs


# ---- per-model parsing ----------------------------------------------------------------------------------------

def parse_model(b: bytes, fmt: str) -> dict:
    out = {"format": fmt}
    try:
        if fmt == "tflite":
            p = carve.parse_tflite(b)
            s = E._slim(dict(p, offset=0))
            s.pop("offset", None)
            s.pop("sha256", None)
            s.pop("length", None)
            out.update(s)
            out["edgetpu"] = b"edgetpu-custom-op" in b
        elif fmt == "onnx":
            out.update(aibom.onnx_meta(b))
        elif fmt == "ggml":
            out.update(aibom.ggml_meta(b))
        elif fmt == "gguf":
            out.update(aibom.gguf_meta(b))
        elif fmt in ("hailo-hef", "imx500-rpk"):
            info = carve.identify_container("x." + ("hef" if fmt == "hailo-hef" else "rpk"), b) or {}
            out.update({k: v for k, v in info.items() if k not in ("sha256", "size")})
    except Exception as e:  # noqa: BLE001  (record, never crash the study on one malformed model)
        out["parse_error"] = str(e)[:200]
    return out


def model_format(path: str, b: bytes) -> str | None:
    info = carve.identify_container(path, b)
    if info and info["format"] != "imx500-fpk":
        return info["format"]
    m = aibom.detect_model(path, b)
    return m["format"] if m else None


# ---- the bomcheck CLI (method c) ------------------------------------------------------------------------------

def run_cli(image: str, out_dir: str) -> dict:
    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    try:
        cp = subprocess.run(["nice", sys.executable, "-I", "-c", CLI, "verify", "--image", image, "--out", out_dir,
                             "--workdir", os.path.join(out_dir, "work")], capture_output=True, text=True, timeout=1800)
        rc, tail = cp.returncode, (cp.stdout.strip() + " " + cp.stderr.strip())[-300:]
    except subprocess.TimeoutExpired:
        return {"rc": "timeout", "models": [], "runtimes": []}
    res = {"rc": rc, "tail": tail, "models": [], "runtimes": []}
    ab = os.path.join(out_dir, "evidence.aibom.cdx.json")
    if os.path.exists(ab):
        for c in json.load(open(ab)).get("components", []):
            if c["type"] == "machine-learning-model":
                props = {p["name"]: p["value"] for p in c.get("properties", [])}
                res["models"].append({"location": c["evidence"]["occurrences"][0]["location"],
                                      "sha256": c["hashes"][0]["content"], "format": props.get("bomcheck:format")})
            else:
                res["runtimes"].append({"name": c["name"], "version": c.get("version")})
    rj = os.path.join(out_dir, "report.json")
    if os.path.exists(rj):
        fs = json.load(open(rj)).get("findings", [])
        res["aibom_findings"] = sorted({f.get("id") or f.get("rule") or f.get("cls") or "?" for f in fs
                                        if str(f.get("id") or f.get("rule") or f.get("cls") or "").startswith("AIBOM")})
        res["findings_total"] = len(fs)
    shutil.rmtree(os.path.join(out_dir, "work"), ignore_errors=True)
    return res


# ---- declared information -------------------------------------------------------------------------------------

NOTE_RX = re.compile(r"(?i)wake ?word|okay nabu|hey jarvis|hey mycroft|micro_?wake|\bvad\b|\bmodel")


def declared_esp(path: str, b: bytes) -> dict:
    try:
        man = json.load(open(os.path.join(os.path.dirname(path), "manifest.json")))
    except (OSError, ValueError):
        man = {}
    ota = ((man.get("builds") or [{}])[0]).get("ota", {})
    summ = ota.get("summary") or ""
    low = b.lower()     # 24.x BOX images carry the display name in lower case ('okay nabu')
    ww = [k for k, v in WAKE_WORDS.items() if b"\0" + v.lower().encode() + b"\0" in low]
    stop = b"activate_stop_word_once" in b or b"\0stop_word\0" in b
    esp = E.esp_image(b)
    return {"manifest_name": man.get("name"), "manifest_version": man.get("version"),
            "manifest_fields": sorted(man.keys()), "manifest_models_declared": 0, "manifest_license": None,
            "release_note_model_lines": [l.strip()[:160] for l in summ.splitlines() if NOTE_RX.search(l)],
            "release_url": ota.get("release_url"),
            "firmware_wake_word_strings": ww, "firmware_stop_word": stop,
            "app_desc": esp.get("app_desc"),
            "runtime_string": "esp-tflite-micro" if b"espressif__esp-tflite-micro" in b else None}


def wheel_metadata(root: str) -> dict:
    out = {}
    for rel in walk_files(root):
        if rel.endswith((".dist-info/METADATA", "PKG-INFO")) and rel.count("/") <= 2:
            txt = open(os.path.join(root, rel), errors="replace").read(65536)
            for k in ("Name", "Version", "License", "License-Expression", "Summary", "Author", "Author-email"):
                m = re.search(rf"^{k}: (.+)$", txt, re.M)
                if m and k not in out:
                    out[k] = m.group(1).strip()[:200]
            out["classifiers_license"] = re.findall(r"^Classifier: (License ::.+)$", txt, re.M)
        if re.search(r"(?i)(^|/)(LICEN[CS]E|COPYING)[^/]*$", rel):
            out.setdefault("license_files", []).append(rel)
    return out


# ---- main per-input pipeline ----------------------------------------------------------------------------------

def study_input(src, path, ctx) -> dict:
    data_b = open(path, "rb").read()
    fsha = sha256(data_b)
    fr = ctx["fetched"].get(path) or {}
    rec = {"file": path, "url": fr.get("url") or ctx["old_urls"].get(os.path.basename(path)), "size": len(data_b),
           "sha256": fsha, "vendor_hash_check": vendor_check(src, path, fsha, ctx)}
    wdir = os.path.join(ctx["work"], src["id"], os.path.basename(os.path.dirname(path)) + "__" + os.path.basename(path))
    refs, ref_sets = {}, {}
    for r in ctx["refs"]:
        if r["source"] != src["id"]:
            refs.setdefault(r["sha256"], r)          # first listed set wins (official files before redistributions)
            ref_sets.setdefault(r["sha256"], [])
            if r["set"] not in ref_sets[r["sha256"]]:
                ref_sets[r["sha256"]].append(r["set"])
    instances = {}   # location -> record

    def inst(loc):
        return instances.setdefault(loc, {"location": loc, "found_by": {"filename": False, "hash": False, "content": False}})

    if src["kind"] == "esp":
        rec["version"] = os.path.basename(os.path.dirname(path))
        rec["declared"] = declared_esp(path, data_b)
        tree, image_for_cli = None, path
        names = [os.path.basename(path)]
        # (a) the image is one file named *.ota.bin: no model extension
        # (b) whole-file hash of the image itself
        if fsha in refs:
            inst(os.path.basename(path))["found_by"]["hash"] = True
    else:
        tree = os.path.join(wdir, "root")
        if os.path.exists(wdir):
            shutil.rmtree(wdir)
        os.makedirs(tree)
        if src["kind"] == "deb":
            ctl = E.deb_control(path)
            f = ctl["fields"]
            E.deb_extract(path, tree)
            doc = os.path.join(tree, "usr/share/doc", f.get("Package", "?"), "copyright")
            cr = open(doc, errors="replace").read() if os.path.exists(doc) else ""
            stanzas = E.dep5(cr)
            rec["version"] = f.get("Version")
            bad = [p for p, h in ctl["md5sums"].items() if not os.path.isfile(os.path.join(tree, p))
                   or hashlib.md5(open(os.path.join(tree, p), "rb").read()).hexdigest() != h]
            rec["declared"] = {"package": f.get("Package"), "control": {k: f[k] for k in ("Description", "Depends", "Breaks",
                               "Replaces", "Maintainer", "Homepage") if k in f}, "md5sums_entries": len(ctl["md5sums"]),
                               "md5sums_mismatch": bad, "copyright_stanzas": len(stanzas)}
            ctx["_stanzas"] = stanzas
        elif src["kind"] == "tar":
            unpack_tar(path, tree)
            rec["version"] = re.sub(r"\.tar\.gz$", "", os.path.basename(path))
            rec["declared"] = {"nested_wheels": unpack_nested_wheels(tree)}
        else:
            (unpack_zip if path.endswith(".whl") else unpack_tar)(path, tree)
            rec["version"] = os.path.basename(os.path.dirname(path))
            rec["declared"] = wheel_metadata(tree)
            try:
                rec["declared"]["pypi_license"] = json.load(open(os.path.join(os.path.dirname(os.path.dirname(path)),
                                                                              "pypi.json")))["info"].get("license")
            except (OSError, ValueError, KeyError):
                pass
        names = list(walk_files(tree))
        lic_files = [n for n in names if re.search(r"(?i)(^|/)(LICEN[CS]E|COPYING|copyright)[^/]*$", n)]
        rec["declared"]["license_files_in_input"] = lic_files[:20]
        image_for_cli = tree
        for n in names:
            low = n.lower()
            full = os.path.join(tree, n)
            sz = os.path.getsize(full)
            if low.endswith(MODEL_EXT):
                inst(n)["found_by"]["filename"] = True
            if sz <= MAX_READ:
                h = hashlib.sha256()
                with open(full, "rb") as fh:
                    for ch in iter(lambda: fh.read(1 << 20), b""):
                        h.update(ch)
                if h.hexdigest() in refs:
                    inst(n)["found_by"]["hash"] = True
    # (c) the bomcheck CLI
    cli = run_cli(image_for_cli, os.path.join(wdir, "bomcheck"))
    rec["cli"] = {k: cli[k] for k in ("rc", "runtimes", "aibom_findings", "findings_total") if k in cli}
    rec["cli"]["models_reported"] = len(cli["models"])
    for m in cli["models"]:
        loc = m["location"]
        if src["kind"] == "esp":   # 'image.bin@0x1234'
            pass
        else:
            loc = os.path.relpath(os.path.join(tree, loc), tree) if not loc.startswith("/") else loc.lstrip("/")
        i = inst(loc)
        i["found_by"]["content"] = True
        i["sha256"], i["format"] = m["sha256"], m["format"]
    # resolve every instance: bytes, format, size, sha, parsed metadata, references, declared licence
    for loc, i in instances.items():
        if src["kind"] == "esp":
            mm = re.search(r"@0x([0-9a-f]+)$", loc)
            if not mm:
                i["format"], i["not_a_model"] = None, True
                continue
            off = int(mm.group(1), 16)
            p = carve.parse_tflite(data_b, off)
            b = data_b[off:off + p["length"]]
            i["offset"] = off
            esp = E.esp_image(data_b)
            i["segment"] = E._segment_of(esp.get("segments", []), off)
        else:
            if "@0x" in loc:     # model carved out of another file (e.g. linked into a .so)
                fpath, off = loc.rsplit("@0x", 1)
                fb = open(os.path.join(tree, fpath), "rb").read()
                off = int(off, 16)
                b = fb[off:off + carve.parse_tflite(fb, off)["length"]]
                i["offset"], i["container_file"] = off, fpath
            else:
                full = os.path.join(tree, loc)
                b = open(full, "rb").read() if os.path.getsize(full) <= MAX_READ else b""
        fmt = i.get("format") or model_format(loc, b)
        i["format"] = fmt
        i["size"], i["sha256"] = len(b), sha256(b)
        if fmt is None:
            i["not_a_model"] = True     # a filename hit that does not parse as any model container
            continue
        if i["sha256"] not in ctx["models"]:
            ctx["models"][i["sha256"]] = parse_model(b, fmt) | {"size": len(b)}
        r = refs.get(i["sha256"])
        i["reference_match"] = {"set": r["set"], "name": r["name"], "url": r.get("url"),
                                "all_sets": ref_sets[i["sha256"]]} if r else None
        if src["kind"] == "deb":
            lic, _hits = E.license_for(os.path.basename(loc), ctx.get("_stanzas", []))
            i["declared_license"] = lic
    rec["instances"] = sorted(instances.values(), key=lambda x: (x.get("offset", 0), x["location"]))
    # independent miss check: model magics that no method accounted for
    unexplained = []
    if src["kind"] == "esp":
        offs = {i.get("offset") for i in instances.values()}
        p = data_b.find(b"TFL3")
        while p != -1:
            if p - 4 not in offs:
                unexplained.append({"location": f"@0x{p - 4:x}", "marker": "TFL3"})
            p = data_b.find(b"TFL3", p + 1)
    else:
        found_files = {i["location"].split("@0x")[0] for i in instances.values() if not i.get("not_a_model")}
        for n in names:
            full = os.path.join(tree, n)
            if n in found_files or os.path.getsize(full) > MAX_READ:
                continue
            fb = open(full, "rb").read()
            marks = [m for m, hit in (("TFL3", b"TFL3" in fb), ("lmgg", fb[:4] == b"lmgg"), ("GGUF", fb[:4] == b"GGUF"),
                                      ("onnx-ext", n.lower().endswith(".onnx"))) if hit]
            if marks:
                unexplained.append({"location": n, "marker": ",".join(marks), "elf": fb[:4] == b"\x7fELF", "size": len(fb)})
    rec["unexplained_model_markers"] = unexplained
    real = [i for i in rec["instances"] if not i.get("not_a_model")]
    rec["counts"] = {"total": len(real),
                     "filename": sum(i["found_by"]["filename"] for i in real),
                     "hash": sum(i["found_by"]["hash"] for i in real),
                     "content": sum(i["found_by"]["content"] for i in real),
                     "filename_false_positive": sum(1 for i in rec["instances"] if i.get("not_a_model") and i["found_by"]["filename"]),
                     "carved_or_parsed_bytes_match_reference": sum(1 for i in real if i.get("reference_match"))}
    if tree:
        shutil.rmtree(tree, ignore_errors=True)   # keep the work dir small; the CLI report stays
    return rec


# ---- roles, longitudinal diffs, licence findings ---------------------------------------------------------------

def assign_roles(src, inputs):
    """Name each model instance: by its reference match, by its path, or (ESP images) by elimination against the
    wake-word display names compiled into the same image."""
    for r in inputs:
        real = [i for i in r["instances"] if not i.get("not_a_model")]
        for i in real:
            if src["kind"] != "esp":
                i["role"] = re.sub(r"\.(tflite|onnx|hef|rpk|bin)$", "", os.path.basename(i["location"]))
            elif i.get("reference_match"):
                i["role"] = re.sub(r"\.tflite$", "", i["reference_match"]["name"])
                i["role_basis"] = "sha256 = published reference"
        if src["kind"] == "esp":
            d = r["declared"]
            declared_roles = set(d["firmware_wake_word_strings"]) | ({"stop"} if d["firmware_stop_word"] else set())
            left = declared_roles - {i.get("role") for i in real}
            un = [i for i in real if not i.get("role")]
            if len(left) == 1 and len(un) == 1:
                un[0]["role"] = next(iter(left))
                un[0]["role_basis"] = "inferred: the only declared wake word without a byte-identical reference"
            for i in un:
                i.setdefault("role", f"unnamed@{i['size']}B")
                i.setdefault("role_basis", "no reference match")


def longitudinal(src, inputs):
    vers = sorted(inputs, key=lambda r: vkey(r["version"]))
    series = {}
    for r in vers:
        for i in r["instances"]:
            if not i.get("not_a_model"):
                series.setdefault(i["role"], {})[r["version"]] = i["sha256"]
    changes, slots = [], {}
    for role, by_v in series.items():
        prev = None
        hist = []
        for r in vers:
            v = r["version"]
            h = by_v.get(v)
            if h != (hist[-1][1] if hist else None):
                hist.append((v, h))
            if prev is not None and h is not None and prev[1] is not None and h != prev[1]:
                notes = r["declared"].get("release_note_model_lines") if src["kind"] == "esp" else None
                name_same = True
                if src["kind"] == "esp":
                    name_same = role in (r["declared"]["firmware_wake_word_strings"] + (["stop"] if r["declared"]["firmware_stop_word"] else []))
                changes.append({"role": role, "from_version": prev[0], "to_version": v, "old_sha256": prev[1], "new_sha256": h,
                                "old_size": ctx_size(prev[1]), "new_size": ctx_size(h),
                                "declared_name_unchanged": name_same,
                                "vendor_manifest_or_package_declares_model_change": bool(notes) if notes is not None else None,
                                "release_note_model_lines": notes})
            prev = (v, h)
        slots[role] = [{"from_version": v, "sha256": h} for v, h in hist]
    return {"versions": [r["version"] for r in vers], "history": slots, "byte_changes_same_name": changes}


_CTX = {}


def ctx_size(h):
    m = _CTX.get("models", {}).get(h)
    return m.get("size") if m else None


def licence_findings(src, inputs):
    out = []
    latest = sorted(inputs, key=lambda r: vkey(r["version"]))[-1]
    for i in latest["instances"]:
        if i.get("not_a_model"):
            continue
        role = i.get("role", "")
        d = latest["declared"]
        if src["kind"] == "esp":
            up = UPSTREAM["microwakeword"]
            out.append({"version": latest["version"], "model": role, "sha256": i["sha256"], "offset": i.get("offset"),
                        "declared": "none (OTA manifest has no licence or model inventory; image carries no licence text)",
                        "upstream": up["license"], "upstream_source": up["source"],
                        "finding": "UNDECLARED-LICENSE: Apache-2.0 notice requirement not met by the distributed image"})
        elif src["id"] == "pypi-pyopen-wakeword" and role in OWW_PRETRAINED:
            up = UPSTREAM["openwakeword"]
            out.append({"version": latest["version"], "model": i["location"], "sha256": i["sha256"],
                        "declared": f"{d.get('License-Expression') or d.get('License') or d.get('pypi_license')} (wheel metadata + LICENSE)",
                        "upstream": up["license"], "upstream_source": up["source"], "upstream_quote": up["quote"],
                        "finding": "LICENSE-CONFLICT: model name matches an openWakeWord pre-trained model (CC BY-NC-SA 4.0) "
                                   "shipped under a package-wide Apache-2.0 licence; byte identity with the upstream file not "
                                   "checked (upstream file hosted on GitHub, out of scope)"})
        elif src["id"] == "pypi-pysilero-vad":
            up = UPSTREAM["silero-vad"]
            out.append({"version": latest["version"], "model": i["location"], "sha256": i["sha256"],
                        "declared": d.get("License-Expression") or d.get("License") or d.get("pypi_license"),
                        "upstream": up["license"], "upstream_source": up["source"], "finding": "consistent"})
        elif src["id"] == "rpi-hailo-models" and YOLO_ULTRALYTICS.search(role):
            up = UPSTREAM["yolov5" if role.startswith("yolov5") else "ultralytics"]
            if i.get("declared_license") and "GPL" not in (i.get("declared_license") or ""):
                out.append({"version": latest["version"], "model": i["location"], "sha256": i["sha256"],
                            "declared": i["declared_license"] + " (debian/copyright)", "upstream": up["license"],
                            "upstream_source": up["source"],
                            "finding": "LICENSE-NEEDS-REVIEW: compiled YOLO derivative declared MIT; upstream reference "
                                       "implementation is (A)GPL"})
        elif src["kind"] == "tar" and not latest["declared"].get("license_files_in_input"):
            out.append({"version": latest["version"], "model": i["location"], "sha256": i["sha256"],
                        "declared": "none (archive has no licence, copyright or README file)", "upstream": None,
                        "finding": "UNDECLARED-LICENSE"})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/edgeai2")
    ap.add_argument("--data1", default="data/edgeai")
    ap.add_argument("--work", default="work/edgeai2")
    ap.add_argument("--out", default="results/edgeai2.json")
    ap.add_argument("--only", help="comma-separated source ids (for a quick end-to-end check)")
    ap.add_argument("--limit", type=int, default=0, help="max inputs per source (0 = all)")
    a = ap.parse_args(argv)
    os.makedirs(a.work, exist_ok=True)
    fetched = load_jsonl(os.path.join(a.data, "sources.jsonl"))
    old_urls = {}
    s1 = os.path.join(a.data1, "SOURCES.md")
    if os.path.exists(s1):
        for line in open(s1):
            c = [x.strip() for x in line.split("|")]
            if len(c) > 4 and c[3].startswith("http"):
                old_urls[c[2]] = c[3]
    ctx = {"work": a.work, "fetched": fetched, "old_urls": old_urls, "packages": packages_index(a.data1), "models": {}}
    _CTX["models"] = ctx["models"]
    ctx["refs"] = build_references(a.data, a.data1, a.work, fetched)
    print(f"references: {len(ctx['refs'])}", flush=True)
    only = set(a.only.split(",")) if a.only else None
    out_sources = []
    for src in SOURCES:
        if only and src["id"] not in only:
            continue
        files = []
        for g in src.get("globs") or [src["glob"]]:
            files += [f for f in glob.glob(rpath(a.data, a.data1, g))
                      if os.path.isfile(f) and not f.endswith((".json", ".part")) and not os.path.islink(f)]
        files = sorted(set(files))
        if a.limit:
            files = files[-a.limit:]
        inputs = []
        for f in files:
            r = study_input(src, f, ctx)
            print(f"{src['id']} {r['version']}: {r['counts']} vendor={r['vendor_hash_check']['status']} cli_rc={r['cli']['rc']}", flush=True)
            inputs.append(r)
        if not inputs:
            print(f"{src['id']}: NO INPUTS", flush=True)
            continue
        assign_roles(src, inputs)
        S = {k: src[k] for k in ("id", "ecosystem", "vendor", "kind") if k in src}
        S["device"] = src.get("device")
        S["inputs"] = inputs
        tot = {k: sum(r["counts"][k] for r in inputs) for k in inputs[0]["counts"]}
        distinct = {i["sha256"] for r in inputs for i in r["instances"] if not i.get("not_a_model")}
        found_c = {i["sha256"] for r in inputs for i in r["instances"] if not i.get("not_a_model") and i["found_by"]["content"]}
        found_a = {i["sha256"] for r in inputs for i in r["instances"] if not i.get("not_a_model") and i["found_by"]["filename"]}
        found_b = {i["sha256"] for r in inputs for i in r["instances"] if not i.get("not_a_model") and i["found_by"]["hash"]}
        S["summary"] = {"inputs": len(inputs), "versions": sorted({r["version"] for r in inputs}, key=vkey),
                        "vendor_hash": {s: sum(1 for r in inputs if r["vendor_hash_check"]["status"].startswith(s))
                                        for s in ("match", "MISMATCH", "no")},
                        "instances": tot, "distinct_models": len(distinct), "distinct_found_content": len(found_c),
                        "distinct_found_filename": len(found_a), "distinct_found_hash": len(found_b)}
        S["longitudinal"] = longitudinal(src, inputs)
        S["licence_findings"] = licence_findings(src, inputs)
        out_sources.append(S)
    # totals
    tot = {"sources": len(out_sources), "ecosystems": sorted({s["ecosystem"] for s in out_sources}),
           "inputs": sum(s["summary"]["inputs"] for s in out_sources),
           "model_instances": sum(s["summary"]["instances"]["total"] for s in out_sources),
           "distinct_models": len({i["sha256"] for s in out_sources for r in s["inputs"] for i in r["instances"] if not i.get("not_a_model")})}
    for k in ("filename", "hash", "content", "filename_false_positive"):
        tot[f"instances_found_{k}"] = sum(s["summary"]["instances"][k] for s in out_sources)
    for k in ("filename", "hash", "content"):
        tot[f"distinct_found_{k}"] = len({i["sha256"] for s in out_sources for r in s["inputs"] for i in r["instances"]
                                         if not i.get("not_a_model") and i["found_by"][k]})
    doc = {"generated_by": "scripts/edgeai_scale.py", "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "methods": {"filename": "files whose names end in " + ", ".join(MODEL_EXT) + " (file-cataloguing SBOM view)",
                       "hash": "whole-file SHA-256 of every file in the input against vendor-published reference files "
                               "(references from the same source excluded)",
                       "content": "bomcheck-iot CLI `verify` (content-based: TFLite carving, ONNX/GGUF/ggml/HEF/RPK parsers); "
                                  "models read from its evidence.aibom.cdx.json"},
           "ground_truth": "union of the three methods; every instance is confirmed by parsing its bytes as a model "
                           "container (filename hits that do not parse are counted as filename false positives)",
           "references": ctx["refs"], "totals": tot, "sources": out_sources, "models_by_sha256": ctx["models"]}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    tmp = a.out + ".part"
    with open(tmp, "w") as f:
        json.dump(doc, f, indent=1, default=str)
    os.replace(tmp, a.out)
    print(json.dumps(tot, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
