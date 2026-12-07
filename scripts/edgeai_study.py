#!/usr/bin/env python3
"""Edge-AI firmware study: carve / parse the models shipped in real, officially distributed edge-AI firmware
and packages, compare them with what the vendor declares, and run the full bomcheck pipeline on the unpacked
package trees.

Run with:  python3 -I -u scripts/edgeai_study.py [--data /data/safeiot/data/edgeai] [--out /data/safeiot/results/edgeai.json]

Inputs are downloaded beforehand (see /data/safeiot/data/edgeai/SOURCES.md); this script only reads bytes.
Nothing downloaded is executed. Debian packages are unpacked with the stdlib only (ar + tar, 'data' filter,
size caps)."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
from bomcheck import aibom, carve  # noqa: E402

MAX_MEMBER = 1 << 30          # 1 GiB per ar member
MAX_UNPACKED = 2 << 30        # 2 GiB decompressed per package
MAX_FILES = 20000


def sha256_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---- .deb (ar + tar), stdlib only ---------------------------------------------------------------------------

def ar_members(path: str) -> dict:
    """Return {name: (offset, size)} of a Debian ar archive, refusing anything malformed."""
    out = {}
    size_total = os.path.getsize(path)
    with open(path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise ValueError("not an ar archive")
        pos = 8
        while pos + 60 <= size_total and len(out) < 16:
            f.seek(pos)
            h = f.read(60)
            if h[58:60] != b"`\n":
                raise ValueError("bad ar header")
            name = h[:16].decode("ascii").strip().rstrip("/")
            size = int(h[48:58].decode("ascii").strip())
            if size < 0 or size > MAX_MEMBER or pos + 60 + size > size_total:
                raise ValueError("bad ar member size")
            out[name] = (pos + 60, size)
            pos += 60 + size + (size & 1)
    return out


def _open_member(path: str, off: int, size: int, name: str):
    with open(path, "rb") as f:
        f.seek(off)
        raw = f.read(size)
    if name.endswith(".gz"):
        return tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
    if name.endswith(".xz"):
        return tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz")
    if name.endswith(".tar"):
        return tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    if name.endswith(".zst"):   # Python >= 3.14: compression.zstd is stdlib
        return tarfile.open(fileobj=io.BytesIO(raw), mode="r:zst")
    raise ValueError(f"unknown member {name}")


def deb_control(path: str) -> dict:
    mem = ar_members(path)
    name = next(n for n in mem if n.startswith("control.tar"))
    with _open_member(path, *mem[name], name) as t:
        out = {}
        for m in t.getmembers():
            if m.isfile() and m.size < 1 << 20 and os.path.basename(m.name) in ("control", "md5sums", "conffiles"):
                out[os.path.basename(m.name)] = t.extractfile(m).read().decode("utf-8", "replace")
    fields = {}
    key = None
    for line in out.get("control", "").splitlines():
        if line[:1] in (" ", "\t") and key:
            fields[key] += "\n" + line.strip()
        elif ":" in line:
            key, v = line.split(":", 1)
            fields[key] = v.strip()
    md5 = {}
    for line in out.get("md5sums", "").splitlines():
        p = line.split(None, 1)
        if len(p) == 2:
            md5[p[1].strip()] = p[0]
    return {"fields": fields, "md5sums": md5}


def deb_extract(path: str, dest: str) -> int:
    """Extract data.tar.* into dest (a fresh dir). Caps total size and file count; 'data' filter blocks
    absolute paths, links escaping dest and device nodes. Returns bytes written."""
    mem = ar_members(path)
    name = next(n for n in mem if n.startswith("data.tar"))
    os.makedirs(dest, exist_ok=True)
    total = 0
    with _open_member(path, *mem[name], name) as t:
        members = t.getmembers()
        if len(members) > MAX_FILES:
            raise ValueError("too many files")
        for m in members:
            total += max(m.size, 0)
            if total > MAX_UNPACKED:
                raise ValueError("decompressed size cap exceeded")
        t.extractall(dest, filter="data")
    return total


def write_dpkg_status(debs_ctrl: list[dict], root: str) -> None:
    """Record the packages as installed (var/lib/dpkg/status + .list + .md5sums) so bomcheck's dpkg reader
    can attribute files to their owning package, exactly as on a device."""
    info = os.path.join(root, "var/lib/dpkg/info")
    os.makedirs(info, exist_ok=True)
    with open(os.path.join(root, "var/lib/dpkg/status"), "w") as st:
        for c in debs_ctrl:
            f = c["fields"]
            st.write("".join(f"{k}: {v}\n" for k, v in f.items() if k not in ("Status",)))
            st.write("Status: install ok installed\n\n")
            pkg = f["Package"]
            with open(os.path.join(info, f"{pkg}.list"), "w") as lf:
                for p in sorted(c["files"]):
                    lf.write("/" + p + "\n")
            with open(os.path.join(info, f"{pkg}.md5sums"), "w") as mf:
                for p, h in sorted(c["md5sums"].items()):
                    mf.write(f"{h}  {p}\n")


# ---- ESP-IDF application image --------------------------------------------------------------------------

ESP_APP_DESC_MAGIC = 0xABCD5432


def esp_image(b: bytes) -> dict:
    """ESP-IDF app image: 24-byte header (magic 0xE9), segments (load_addr, len, data); esp_app_desc_t at the
    start of the first segment. Returns the declared app identity and the segment map."""
    out = {"esp_magic_ok": len(b) > 24 and b[0] == 0xE9}
    if not out["esp_magic_ok"]:
        return out
    nseg = b[1]
    chip_id, = struct.unpack_from("<H", b, 12)
    out["chip_id"] = chip_id
    out["hash_appended"] = bool(b[23])
    pos, segs = 24, []
    for _ in range(min(nseg, 32)):
        if pos + 8 > len(b):
            break
        addr, ln = struct.unpack_from("<II", b, pos)
        if pos + 8 + ln > len(b):
            break
        segs.append({"file_offset": pos + 8, "load_addr": f"0x{addr:08x}", "size": ln})
        pos += 8 + ln
    out["segments"] = segs
    if segs:
        o = segs[0]["file_offset"]
        if struct.unpack_from("<I", b, o)[0] == ESP_APP_DESC_MAGIC:
            cstr = lambda a, n: b[a:a + n].split(b"\0")[0].decode("utf-8", "replace")  # noqa: E731
            out["app_desc"] = {"version": cstr(o + 16, 32), "project_name": cstr(o + 48, 32),
                               "time": cstr(o + 80, 16), "date": cstr(o + 96, 16), "idf_ver": cstr(o + 112, 32),
                               "app_elf_sha256": b[o + 144:o + 176].hex()}
    return out


def _segment_of(segs, off):
    for s in segs:
        if s["file_offset"] <= off < s["file_offset"] + s["size"]:
            return {"load_addr": f"0x{int(s['load_addr'], 16) + off - s['file_offset']:08x}",
                    "segment_load_addr": s["load_addr"]}
    return None


# display names of the official microWakeWord models, searched as NUL-terminated strings in the image
WAKE_WORDS = {"okay_nabu": "Okay Nabu", "hey_jarvis": "Hey Jarvis", "hey_mycroft": "Hey Mycroft", "alexa": "Alexa",
              "hey_home_assistant": "Hey Home Assistant", "choo_choo_homie": "Choo Choo Homie"}


def esphome_declared(b: bytes, manifest: dict) -> dict:
    ww = [k for k, v in WAKE_WORDS.items() if b"\0" + v.encode() + b"\0" in b]
    stop = b"activate_stop_word_once" in b or b"\0stop_word\0" in b
    return {
        "vendor_manifest": {"name": manifest.get("name"), "version": manifest.get("version"),
                            "models_declared": 0,
                            "fields": sorted(manifest.keys()),
                            "note": "manifest lists image paths + md5/sha256 + release notes only; no model inventory"},
        "device_strings": {"wake_words": ww, "stop_word": stop,
                           "vad_log_string": b"    - VAD Model" in b,
                           "runtime": "esp-tflite-micro" if b"espressif__esp-tflite-micro" in b else None},
        "declared_model_roles": ww + (["stop"] if stop else []),
    }


def study_esphome(src_dir: str, image: str, manifest_path: str, label: str) -> dict:
    p = os.path.join(src_dir, image)
    b = open(p, "rb").read()
    manifest = json.load(open(os.path.join(src_dir, manifest_path)))
    ota_decl = (manifest.get("builds") or [{}])[0].get("ota", {})
    esp = esp_image(b)
    models = carve.carve_tflite(b)
    for m in models:
        m["segment"] = _segment_of(esp.get("segments", []), m["offset"])
    decl = esphome_declared(b, manifest)
    roles = decl["declared_model_roles"]
    file_sha = sha256_file(p)
    return {
        "source": label, "kind": "esp32-app-image", "file": p, "file_sha256": file_sha, "size": len(b),
        "vendor_hash_ok": file_sha == ota_decl.get("sha256"),
        "device": manifest.get("name"), "version": manifest.get("version"),
        "esp_image": {k: v for k, v in esp.items() if k != "segments"} | {"n_segments": len(esp.get("segments", []))},
        "models": [_slim(m) for m in models],
        "declared": decl,
        "comparison": {
            "found": len(models), "declared_by_vendor_manifest": 0, "declared_roles_in_firmware": len(roles),
            "undeclared_in_vendor_manifest": len(models),
            "found_minus_declared_roles": len(models) - len(roles),
            "notes": [],
        },
    }


def _slim(m: dict) -> dict:
    keep = ("offset", "length", "sha256", "segment", "schema_version", "description", "ops", "operator_codes",
            "buffers", "weights_bytes", "tensors", "quantized_tensors", "quantisation", "constant_tensor_types",
            "metadata", "min_runtime_version", "signatures", "edgetpu", "aibom_meta")
    out = {k: m[k] for k in keep if k in m}
    out["format"] = "tflite"
    out["subgraphs"] = m["subgraphs"]
    return out


# ---- Debian packages --------------------------------------------------------------------------------------

def dep5(text: str) -> list[dict]:
    """Parse a DEP-5 copyright file into stanzas; also return stanzas that are commented out ('#Files:')."""
    out = []
    for active, chunk in ((True, text), (False, "\n".join(l[1:] for l in text.splitlines() if l.startswith("#")))):
        for blk in re.split(r"\n\s*\n", chunk):
            files, lic, cr, key = [], None, None, None
            for line in blk.splitlines():
                if line.startswith(("Files:", "License:", "Copyright:")):
                    key, val = line.split(":", 1)
                    val = val.strip()
                    if key == "Files":
                        files += val.split()
                    elif key == "License":
                        lic = val.split("\n")[0] or lic
                    else:
                        cr = val
                elif line[:1] in (" ", "\t") and key == "Files":
                    files += line.split()
                elif line[:1] not in (" ", "\t"):
                    key = None
            if files:
                out.append({"files": files, "license": lic, "copyright": cr, "active": active})
    return out


def license_for(name: str, stanzas: list[dict]) -> tuple[str | None, list]:
    import fnmatch
    best, hits = None, []
    for st in stanzas:
        if any(fnmatch.fnmatch(name, pat) for pat in st["files"]):
            hits.append({"license": st["license"], "active": st["active"], "patterns": st["files"]})
            if st["active"] and st["files"] != ["*"] or (best is None and st["active"]):
                best = st["license"]   # DEP-5: the last matching (most specific) active stanza wins
    return best, hits


# Licences of the upstream reference implementations / weights of some architectures. Used only to raise a
# "needs-review" note when a package declares a different licence for a compiled derivative.
UPSTREAM_LICENSE_HINT = [
    (re.compile(r"^yolov5"), "AGPL-3.0 (Ultralytics YOLOv5; before mid-2020: GPL-3.0)"),
    (re.compile(r"^yolov8"), "AGPL-3.0 (Ultralytics YOLOv8)"),
    (re.compile(r"^yolov11|^yolo11"), "AGPL-3.0 (Ultralytics YOLO11)"),
    (re.compile(r"^yolov6"), "GPL-3.0 (Meituan YOLOv6)"),
]


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def study_deb_set(debs: list[str], unpack_root: str, label: str) -> dict:
    res = {"source": label, "kind": "debian-packages", "packages": [], "models": [], "comparison": {}}
    tree = os.path.join(unpack_root, "rootfs")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    ctrls = []
    for deb in debs:
        ctl = deb_control(deb)
        fields = ctl["fields"]
        dest = os.path.join(unpack_root, os.path.basename(deb)[:-4])
        if os.path.exists(dest):
            shutil.rmtree(dest)
        nbytes = deb_extract(deb, dest)
        files = []
        for dp, _dn, fn in os.walk(dest):
            for f in fn:
                files.append(os.path.relpath(os.path.join(dp, f), dest))
        # md5sums integrity (what dpkg itself would verify)
        bad = [f for f, h in ctl["md5sums"].items()
               if not os.path.isfile(os.path.join(dest, f)) or hashlib.md5(open(os.path.join(dest, f), "rb").read()).hexdigest() != h]
        doc = os.path.join(dest, "usr/share/doc", fields["Package"])
        cr_text = open(os.path.join(doc, "copyright"), errors="replace").read() if os.path.exists(os.path.join(doc, "copyright")) else ""
        chlog = ""
        for cn in ("changelog.Debian.gz", "changelog.gz"):
            if os.path.exists(os.path.join(doc, cn)):
                with gzip.open(os.path.join(doc, cn), "rt", errors="replace") as g:
                    chlog = g.read(4096).split("\n\n -- ")[0]
                break
        stanzas = dep5(cr_text)
        pkg = {"package": fields.get("Package"), "version": fields.get("Version"), "file": deb,
               "file_sha256": sha256_file(deb), "unpacked_bytes": nbytes, "files": len(files),
               "control": {k: fields[k] for k in ("Architecture", "Maintainer", "Depends", "Breaks", "Replaces",
                                                  "Section", "Description", "Homepage") if k in fields},
               "md5sums_entries": len(ctl["md5sums"]), "md5sums_mismatch": bad,
               "copyright_stanzas": stanzas, "changelog_head": chlog[:600]}
        res["packages"].append(pkg)
        ctrls.append({"fields": fields, "files": files, "md5sums": ctl["md5sums"]})
        # models: vendor containers + any TFLite inside any file
        for f in sorted(files):
            fp = os.path.join(dest, f)
            if os.path.islink(fp) or os.path.getsize(fp) > 512 << 20:
                continue
            with open(fp, "rb") as fh:
                b = fh.read()
            info = carve.identify_container(f, b)
            if info is None:
                whole = aibom.detect_model(f, b)
                tfl = carve.carve_tflite(b) if b"TFL3" in b else []
                if whole:
                    info = dict(whole, size=len(b), sha256=hashlib.sha256(b).hexdigest())
                elif tfl:
                    info = {"format": "tflite-embedded", "size": len(b), "embedded": [_slim(m) for m in tfl]}
            if info is None:
                continue
            base = os.path.basename(f)
            lic, hits = license_for(base, stanzas)
            info.update({"package": fields["Package"], "path": f, "declared_in_md5sums": f in ctl["md5sums"],
                         "declared_license": lic, "license_stanzas_matched": hits})
            res["models"].append(info)
        for f in files:
            os.makedirs(os.path.dirname(os.path.join(tree, f)), exist_ok=True)
            os.link(os.path.join(dest, f), os.path.join(tree, f))
    write_dpkg_status(ctrls, tree)
    res["rootfs"] = tree
    res["comparison"] = compare_deb_models(res)
    return res


def compare_deb_models(res: dict) -> dict:
    models = [m for m in res["models"] if m["format"] in ("imx500-rpk", "hailo-hef", "tflite", "onnx")]
    cmp = {"found": len(models), "found_by_format": {}, "declared_in_package_lists": 0,
           "found_but_undeclared_license": [], "declared_but_not_found": [], "name_mismatch": [],
           "input_size_mismatch": [], "integrity": {}, "license_needs_review": [], "runtime": {}, "notes": []}
    for m in models:
        cmp["found_by_format"][m["format"]] = cmp["found_by_format"].get(m["format"], 0) + 1
        cmp["declared_in_package_lists"] += bool(m["declared_in_md5sums"])
        base = os.path.basename(m["path"])
        if not m["declared_license"]:
            cmp["found_but_undeclared_license"].append(m["path"])
        stem = re.sub(r"\.(rpk|hef)$", "", base)
        if m["format"] == "imx500-rpk":
            stem2 = stem.replace("imx500_network_", "")
            nn = m.get("network_name") or ""
            if not nn or _norm(stem2.split("_")[0]) not in _norm(nn):
                cmp["name_mismatch"].append({"path": m["path"], "file_stem": stem2, "embedded_network_name": nn})
            mm = re.search(r"(\d{3})x(\d{3})", stem2)
            ni = m.get("network_info", {})
            if mm and ni and (mm.group(1), mm.group(2)) != (ni.get("inputTensorWidth"), ni.get("inputTensorHeight")):
                cmp["input_size_mismatch"].append({"path": m["path"], "name_says": mm.group(0),
                                                   "network_info": f"{ni.get('inputTensorWidth')}x{ni.get('inputTensorHeight')}"})
        if m["format"] == "hailo-hef":
            integ = m.get("integrity", {})
            k = f"{integ.get('alg')}:{integ.get('ok')}"
            cmp["integrity"][k] = cmp["integrity"].get(k, 0) + 1
            nn = (m.get("network_names") or [""])[0]
            model_stem = re.sub(r"_(h8l|h8|h10)(_\w+)?$", "", stem)
            if nn and _norm(model_stem.split("_")[0]) not in _norm(nn):
                cmp["name_mismatch"].append({"path": m["path"], "file_stem": stem, "embedded_network_name": nn})
            for rx, hint in UPSTREAM_LICENSE_HINT:
                if rx.search(stem) and m["declared_license"] and "GPL" not in m["declared_license"]:
                    cmp["license_needs_review"].append({"path": m["path"], "declared": m["declared_license"],
                                                        "upstream_reference": hint})
    # HEF: target-accelerator suffix vs embedded hw_arch, and compiler SDK versions
    arch = {}
    for m in models:
        if m["format"] == "hailo-hef":
            suf = re.search(r"_(h8l|h8|h10)(?:_|$)", re.sub(r"\.hef$", "", os.path.basename(m["path"])))
            arch.setdefault(suf.group(1) if suf else "?", set()).add(m.get("hw_arch"))
    cmp["hef_suffix_to_hw_arch"] = {k: sorted(v, key=str) for k, v in arch.items()}
    cmp["hef_suffix_arch_consistent"] = all(len(v) == 1 for v in arch.values()) and \
        len({next(iter(v)) for v in arch.values()}) == len(arch)
    cmp["hef_sdk_versions"] = sorted({(m.get("sdk_version") or "")[:40] for m in models if m["format"] == "hailo-hef"})
    pk = {p["package"]: p for p in res["packages"]}
    for name in ("hailo-models", "imx500-models"):
        if name in pk:
            cmp["runtime"][name] = {"Depends": pk[name]["control"].get("Depends"),
                                    "Breaks": pk[name]["control"].get("Breaks")}
    # md5sums: everything the package lists must exist with the listed digest
    for p in res["packages"]:
        if p["md5sums_mismatch"]:
            cmp["declared_but_not_found"] += p["md5sums_mismatch"]
    return cmp


# ---- full bomcheck run (existing tool, unchanged) ---------------------------------------------------------

def run_bomcheck(image: str, out_dir: str, extra: list | None = None) -> dict:
    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    code = ("import sys; sys.path.insert(0, %r); from bomcheck.cli import main; sys.exit(main(sys.argv[1:]))" % HERE)
    cp = subprocess.run([sys.executable, "-I", "-c", code, "verify", "--image", image, "--out", out_dir,
                         "--workdir", os.path.join(out_dir, "work")] + (extra or []),
                        capture_output=True, text=True, timeout=1800)
    rep = {"rc": cp.returncode, "stdout": cp.stdout.strip()[-800:], "stderr": cp.stderr.strip()[-800:]}
    rj = os.path.join(out_dir, "report.json")
    if os.path.exists(rj):
        r = json.load(open(rj))
        fs = r.get("findings", [])
        rep["findings_total"] = len(fs)
        rep["aibom_findings"] = [f for f in fs if str(f.get("cls", f.get("rule", ""))).startswith("AIBOM")]
    ab = os.path.join(out_dir, "evidence.aibom.cdx.json")
    if os.path.exists(ab):
        comps = json.load(open(ab)).get("components", [])
        rep["aibom_components"] = [{"type": c["type"], "name": c["name"], "version": c.get("version")} for c in comps]
    return rep


# ---- vendor-declared microWakeWord models (official files + manifests, fetched by the coordinator) ----------

# What the HA Voice PE device YAML (dev branch) pins for each model id; the YAML is not necessarily the exact
# 26.9.0 build config. Versions: the release tag where the YAML names one, else the manifest format version.
PE_YAML_MODELS = {"okay_nabu": "okay_nabu_20241226.3 (kahrendt/microWakeWord release)",
                  "hey_jarvis": "v2 (esphome/micro-wake-word-models main)",
                  "hey_mycroft": "v2 (esphome/micro-wake-word-models main)",
                  "stop": "stop (kahrendt/microWakeWord release), internal",
                  "vad": "v2 (esphome/micro-wake-word-models main)"}


def official_mww(declared_dir: str) -> list[dict]:
    out = []
    tdir = os.path.join(declared_dir, "tflite")
    for mid in PE_YAML_MODELS:
        tf = os.path.join(tdir, mid + ".tflite")
        if not os.path.isfile(tf) or os.path.islink(tf):
            continue
        man = None
        for cand in (os.path.join(tdir, mid + ".json"), os.path.join(declared_dir, mid + ".json")):
            if os.path.isfile(cand) and os.path.getsize(cand) < 65536:
                try:
                    man = json.load(open(cand))
                    break
                except ValueError:
                    pass
        b = open(tf, "rb").read()
        try:
            parsed = carve.parse_tflite(b)
            ok = parsed["length"] == len(b)
        except carve.Bad:
            ok = False
        out.append({"id": mid, "file": tf, "sha256": hashlib.sha256(b).hexdigest(), "size": len(b),
                    "parses_as_tflite_full_length": ok, "manifest": man, "yaml_pin": PE_YAML_MODELS[mid]})
    return out


def declared_aibom(official: list[dict], subject: dict, path: str) -> dict:
    import datetime as dt
    import uuid
    comps, deps = [], []
    for o in official:
        man = o["manifest"] or {}
        micro = man.get("micro") or {}
        ver = o["yaml_pin"].split(" ")[0]
        props = [{"name": "bomcheck:format", "value": "tflite"},
                 {"name": "mww:id", "value": o["id"]},
                 {"name": "mww:yaml_pin", "value": o["yaml_pin"]}]
        for k, v in (("wake_word", man.get("wake_word")), ("author", man.get("author")),
                     ("manifest_version", man.get("version")),
                     ("trained_languages", ",".join(man.get("trained_languages") or []) or None),
                     ("probability_cutoff", micro.get("probability_cutoff")),
                     ("sliding_window_size", micro.get("sliding_window_size")),
                     ("feature_step_size", micro.get("feature_step_size")),
                     ("tensor_arena_size", micro.get("tensor_arena_size")),
                     ("minimum_esphome_version", micro.get("minimum_esphome_version"))):
            if v is not None:
                props.append({"name": f"mww:{k}", "value": str(v)})
        c = {"type": "machine-learning-model", "bom-ref": f"model/{o['id']}", "name": os.path.basename(o["file"]),
             "version": ver, "hashes": [{"alg": "SHA-256", "content": o["sha256"]}], "properties": props}
        if man.get("author"):
            c["supplier"] = {"name": man["author"]}
        if o["id"] != "vad":
            c["modelCard"] = {"modelParameters": {"task": "wake-word detection" if o["id"] != "stop" else "stop-word detection"}}
        else:
            c["modelCard"] = {"modelParameters": {"task": "voice activity detection"}}
        comps.append(c)
        deps.append({"ref": c["bom-ref"], "dependsOn": ["ai-runtime/tensorflow-lite"]})
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "tools": {"components": [{"type": "application", "name": "edgeai_study.py"}]},
                        "component": {"type": "firmware", "name": subject.get("device") or "firmware",
                                      "version": subject.get("version"),
                                      "hashes": [{"alg": "SHA-256", "content": subject["file_sha256"]}]},
                        "properties": [{"name": "bomcheck:declared_from",
                                        "value": "device YAML (dev branch) + official micro-wake-word model manifests"}]},
           "components": comps, "dependencies": deps}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(doc, f, indent=1)
    return doc


def compare_official(src: dict, official: list[dict]) -> dict:
    by_hash = {o["sha256"]: o for o in official}
    by_size = {}
    for o in official:
        by_size.setdefault(o["size"], []).append(o["id"])
    rows, used = [], set()
    for m in src["models"]:
        o = by_hash.get(m["sha256"])
        row = {"offset": m["offset"], "length": m["length"], "sha256": m["sha256"],
               "matches_official": o["id"] if o else None}
        if o:
            used.add(o["id"])
            man = (o["manifest"] or {}).get("micro") or {}
            row["official_tensor_arena_size"] = man.get("tensor_arena_size")
        elif m["length"] in by_size:
            row["same_size_as"] = by_size[m["length"]]
        rows.append(row)
    return {"per_model": rows, "matched": sorted(used),
            "official_not_found_in_image": sorted(o["id"] for o in official if o["id"] not in used),
            "carved_not_matching_any_official": [r["sha256"] for r in rows if not r["matches_official"]]}


def carved_tree(src: dict, image: str, dest: str) -> str:
    """Write each carved model as its own file so the unchanged bomcheck pipeline can check a declared AI-BOM
    against it (stand-in for the proposed cli integration). Files are named by offset only."""
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(os.path.join(dest, "carved"))
    b = open(image, "rb").read()
    for m in src["models"]:
        with open(os.path.join(dest, "carved", f"tflite@0x{m['offset']:x}.tflite"), "wb") as f:
            f.write(b[m["offset"]:m["offset"] + m["length"]])
    return dest


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="/data/safeiot/data/edgeai")
    ap.add_argument("--work", default="/data/safeiot/edgeai/work")
    ap.add_argument("--out", default="/data/safeiot/results/edgeai.json")
    a = ap.parse_args(argv)
    os.makedirs(a.work, exist_ok=True)
    results = {"generated_by": "scripts/edgeai_study.py", "sources": []}

    pe = study_esphome(os.path.join(a.data, "esphome-ha-voice-pe"), "home-assistant-voice-esp32s3.ota.bin",
                       "manifest.json", "ESPHome firmware host: Home Assistant Voice Preview Edition")
    print(f"[pe] {len(pe['models'])} TFLite models carved", flush=True)
    fac = os.path.join(a.data, "esphome-ha-voice-pe", "home-assistant-voice-esp32s3.factory.bin")
    if os.path.exists(fac):
        fb = open(fac, "rb").read()
        fm = carve.carve_tflite(fb)
        pe["factory_image_crosscheck"] = {
            "file_sha256": sha256_file(fac), "models": len(fm),
            "same_hashes_as_ota": sorted(m["sha256"] for m in fm) == sorted(m["sha256"] for m in pe["models"]),
            "offset_delta": sorted({m["offset"] for m in fm}.__len__() and
                                   [f["offset"] - o["offset"] for f, o in zip(fm, pe["models"])])[:1]}
    box = study_esphome(os.path.join(a.data, "esphome-s3-box-3"), "esp32-s3-box-3-esp32s3.ota.bin",
                        "manifest.json", "ESPHome firmware host: ESP32-S3-BOX-3 wake-word voice assistant")
    print(f"[box3] {len(box['models'])} TFLite models carved", flush=True)
    pe_h = {m["sha256"] for m in pe["models"]}
    box_h = {m["sha256"] for m in box["models"]}
    shared = sorted(pe_h & box_h)
    common_ww = sorted(set(pe["declared"]["device_strings"]["wake_words"]) & set(box["declared"]["device_strings"]["wake_words"]))
    cross = {"shared_model_sha256": shared, "pe_only": len(pe_h - box_h), "box3_only": len(box_h - pe_h),
             "common_declared_wake_words": common_ww}
    if len(box["models"]) == len(box["declared"]["declared_model_roles"]) and len(shared) < len(common_ww):
        cross["finding"] = (f"both images declare the wake words {common_ww}; the BOX-3 image holds exactly one model per "
                            f"declared wake word ({len(box['models'])}), but only {len(shared)} of them occur byte-identically "
                            f"in the Voice PE image: at least {len(common_ww) - len(shared)} wake word ships as different "
                            f"model bytes under the same declared name, and neither manifest carries a model version or hash")
    for s in (pe, box):
        n_extra = s["comparison"]["found_minus_declared_roles"]
        if n_extra > 0:
            s["comparison"]["notes"].append(
                f"{n_extra} carved model(s) map to no declared wake word / stop word; "
                f"the image has the micro_wake_word VAD log string: {s['declared']['device_strings']['vad_log_string']}")
        s["comparison"]["notes"].append("vendor manifest declares no models: all carved models are undeclared there")
    # vendor-declared side: official model files + manifests (coordinator-fetched, read as data)
    ddir = os.path.join(a.data, "declared")
    official = official_mww(ddir) if os.path.isdir(ddir) else []
    if official:
        results["official_mww_models"] = [{k: v for k, v in o.items() if k != "file"} | {"file": o["file"]}
                                          for o in official]
        pe["declared"]["official_models"] = compare_official(pe, official)
        box["declared"]["official_models"] = compare_official(box, official)
        ab_path = os.path.join(ddir, "ha-voice-pe.aibom.cdx.json")
        declared_aibom(official, pe, ab_path)
        pe["declared"]["aibom_path"] = ab_path
        pe["declared"]["note"] = "declared side = device YAML (dev branch, not necessarily the 26.9.0 build config) + official model manifests"
        # the shipped flat image itself, checked against the declared AI-BOM (models carved in place, matched by hash)
        pe["bomcheck_with_declared_aibom"] = run_bomcheck(pe["file"], os.path.join(a.work, "bomcheck-pe-declared"),
                                                          extra=["--aibom", ab_path])
        print(f"[pe] declared AI-BOM check rc={pe['bomcheck_with_declared_aibom']['rc']}", flush=True)
        if box["declared"]["official_models"]["carved_not_matching_any_official"]:
            cross["finding_official"] = (
                "BOX-3 26.6.1: " + ", ".join(box["declared"]["official_models"]["matched"]) +
                " match the official files byte for byte; " +
                str(len(box["declared"]["official_models"]["carved_not_matching_any_official"])) +
                " carved model(s) match no official file (by elimination the BOX-3 'Okay Nabu' model, which differs "
                "from the okay_nabu_20241226.3 release used by the Voice PE)")
    results["sources"] += [pe, box]
    results["cross_device"] = cross

    D = os.path.join(a.data, "rpi-apt")
    names = ["imx500-models_1.0.0-1_all.deb", "imx500-firmware_0.FF23+3_all.deb",
             "rpicam-apps-imx500-postprocess_1.15.0-1_arm64.deb", "hailo-models_1.0.0-2_all.deb", "hailort_4.23.0_arm64.deb"]
    rpi = study_deb_set([os.path.join(D, n) for n in names], os.path.join(a.work, "rpi"),
                        "Raspberry Pi apt (archive.raspberrypi.com, trixie): AI Camera + AI Kit packages")
    print(f"[rpi] {rpi['comparison']['found']} model containers", flush=True)
    # vendor's own consumers: rpicam-apps asset JSONs reference network files
    refs = []
    for dp, _d, fn in os.walk(rpi["rootfs"]):
        for f in fn:
            if f.endswith(".json") and "rpi-camera-assets" in dp:
                t = open(os.path.join(dp, f), errors="replace").read()
                for r in re.findall(r'"(/usr/share/[\w\-./]+\.(?:rpk|hef))"', t):
                    refs.append({"asset": f, "references": r,
                                 "exists": os.path.exists(os.path.join(rpi["rootfs"], r.lstrip("/")))})
    rpi["comparison"]["asset_json_references"] = refs
    rpi["bomcheck_full_run"] = run_bomcheck(rpi["rootfs"], os.path.join(a.work, "bomcheck-rpi"))
    print(f"[rpi] bomcheck rc={rpi['bomcheck_full_run']['rc']}", flush=True)
    pe["bomcheck_full_run"] = run_bomcheck(os.path.join(a.data, "esphome-ha-voice-pe", "home-assistant-voice-esp32s3.ota.bin"),
                                           os.path.join(a.work, "bomcheck-pe"))
    print(f"[pe] bomcheck rc={pe['bomcheck_full_run']['rc']}", flush=True)
    results["sources"].append(rpi)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    tmp = a.out + ".tmp"
    with open(tmp, "w") as f:
        json.dump(results, f, indent=1, default=lambda o: sorted(o) if isinstance(o, set) else str(o))
    os.replace(tmp, a.out)
    print(f"wrote {a.out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
