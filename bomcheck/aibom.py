"""AI-BOM: detect AI models and inference runtimes in firmware, read model
metadata from the files themselves (ONNX protobuf, TFLite flatbuffer, GGUF
header, safetensors header), and check a declared CycloneDX ML-BOM against it."""
from __future__ import annotations

import json
import os
import re
import struct

from .evidence import Evidence
from .findings import Finding
from .sbomcheck import upstream

RUNTIMES = {
    "onnxruntime": re.compile(r"libonnxruntime\.so"),
    "tensorflow-lite": re.compile(r"libtensorflow-?lite.*\.so|libtflite.*\.so"),
    "ggml": re.compile(r"libggml(-base)?\.so"),
    "llama.cpp": re.compile(r"libllama\.so"),
    "edgetpu": re.compile(r"libedgetpu\.so"),
    "rknn-runtime": re.compile(r"librknnrt\.so|librknn_api\.so"),
    "ncnn": re.compile(r"libncnn\.so"),
    "openvino": re.compile(r"libopenvino\.so"),
    "hailort": re.compile(r"libhailort\.so"),
}
FORMAT_RUNTIME = {"onnx": ["onnxruntime", "openvino"], "tflite": ["tensorflow-lite", "edgetpu"],
                  "gguf": ["ggml", "llama.cpp"], "rknn": ["rknn-runtime"], "ncnn": ["ncnn"], "safetensors": [],
                  "hailo-hef": ["hailort"], "ggml": ["ggml"]}
# minimum onnxruntime release that implements a default-domain opset (ORT compatibility table)
ORT_OPSET = {7: "0.1", 8: "0.2", 9: "0.3", 10: "1.0", 11: "1.1", 12: "1.3", 13: "1.6", 14: "1.8", 15: "1.9", 16: "1.11",
             17: "1.12", 18: "1.14", 19: "1.16", 20: "1.17", 21: "1.18", 22: "1.20", 23: "1.22", 24: "1.23"}
MODEL_CARD_FIELDS = ["modelParameters.task", "modelParameters.architectureFamily", "modelParameters.datasets",
                     "modelParameters.inputs", "modelParameters.outputs", "considerations"]


def _varint(b, i):
    r = s = 0
    while True:
        x = b[i]
        i += 1
        r |= (x & 0x7F) << s
        s += 7
        if x < 0x80:
            return r, i


def _pb_fields(b, start=0, end=None, depth=0):
    end = len(b) if end is None else end
    i = start
    while i < end:
        key, i = _varint(b, i)
        fn, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(b, i)
            yield fn, wt, v
        elif wt == 2:
            ln, i = _varint(b, i)
            yield fn, wt, (i, i + ln)
            i += ln
        elif wt == 5:
            i += 4
        elif wt == 1:
            i += 8
        else:
            return


def onnx_meta(b: bytes) -> dict:
    m = {"format": "onnx", "opsets": {}}
    try:
        for fn, wt, v in _pb_fields(b):
            if fn == 1 and wt == 0:
                m["ir_version"] = v
            elif fn == 2 and wt == 2:
                m["producer_name"] = b[v[0]:v[1]].decode("utf-8", "replace")
            elif fn == 3 and wt == 2:
                m["producer_version"] = b[v[0]:v[1]].decode("utf-8", "replace")
            elif fn == 5 and wt == 0:
                m["model_version"] = v
            elif fn == 8 and wt == 2:
                dom, ver = "", None
                for f2, w2, v2 in _pb_fields(b, v[0], v[1]):
                    if f2 == 1 and w2 == 2:
                        dom = b[v2[0]:v2[1]].decode()
                    elif f2 == 2 and w2 == 0:
                        ver = v2
                m["opsets"][dom or "ai.onnx"] = ver
    except (IndexError, UnicodeDecodeError):
        m["parse_error"] = True
    return m


def is_onnx(b: bytes) -> bool:
    if len(b) < 16 or b[0] != 0x08:
        return False
    m = onnx_meta(b[:1 << 20] if len(b) > 1 << 20 else b)
    return 3 <= m.get("ir_version", 0) <= 12 and bool(m.get("opsets") or m.get("producer_name"))


def tflite_meta(b: bytes) -> dict:
    m = {"format": "tflite"}
    try:
        root, = struct.unpack_from("<I", b, 0)
        vt_off, = struct.unpack_from("<i", b, root)
        vt = root - vt_off
        vt_len, = struct.unpack_from("<H", b, vt)
        if vt_len >= 6:
            f0, = struct.unpack_from("<H", b, vt + 4)
            if f0:
                m["schema_version"] = struct.unpack_from("<I", b, root + f0)[0]
    except struct.error:
        pass
    mv = re.search(rb"min_runtime_version.{0,64}?(\d+\.\d+\.\d+)", b[-4096:] if len(b) > 4096 else b, re.S)
    if b"min_runtime_version" in b:
        idx = b.find(b"min_runtime_version")
        mv = re.search(rb"(\d+\.\d+\.\d+)\x00", b[max(0, idx - 4096):idx + 4096])
    if mv:
        m["min_runtime_version"] = mv.group(1).decode()
    try:   # the flatbuffer parser reads the metadata buffer itself; the string search above can pick the converter's
        from . import carve   # version from CONVERSION_METADATA (2.15.1 instead of 2.6.0 on the ESPHome wake-word models)
        exact = carve.parse_tflite(b).get("min_runtime_version")
        if exact:
            m["min_runtime_version"] = exact
    except Exception:  # noqa: BLE001  (malformed model: keep the heuristic value)
        pass
    m["edgetpu"] = b"edgetpu-custom-op" in b
    return m


GGUF_FIXED = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}


def _gguf_val(b, i, t):
    if t in GGUF_FIXED:
        n = GGUF_FIXED[t]
        fmt = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}[t]
        return struct.unpack_from(fmt, b, i)[0], i + n
    if t == 8:
        vl, = struct.unpack_from("<Q", b, i)
        return b[i + 8:i + 8 + vl].decode("utf-8", "replace"), i + 8 + vl
    if t == 9:
        et, cnt = struct.unpack_from("<IQ", b, i)
        i += 12
        if et in GGUF_FIXED:
            return None, i + cnt * GGUF_FIXED[et]
        for _ in range(cnt):
            _v, i = _gguf_val(b, i, et)
        return None, i
    raise ValueError(t)


def gguf_meta(b: bytes) -> dict:
    m = {"format": "gguf"}
    try:
        ver, = struct.unpack_from("<I", b, 4)
        m["gguf_version"] = ver
        nt, nkv = struct.unpack_from("<QQ", b, 8)
        i = 24
        for _ in range(min(nkv, 256)):
            kl, = struct.unpack_from("<Q", b, i); i += 8
            k = b[i:i + kl].decode("utf-8", "replace"); i += kl
            t, = struct.unpack_from("<I", b, i); i += 4
            val, i = _gguf_val(b, i, t)
            if k.startswith("general.") and val is not None:
                m[k] = val
    except (struct.error, ValueError, UnicodeDecodeError):
        pass
    return m


def ggml_meta(b: bytes) -> dict:
    """Legacy (pre-GGUF) ggml container as written by whisper.cpp converters, e.g. the Silero VAD model
    'ggml-silero-v6.2.0.bin': magic 'lmgg', then (VAD files) a u32-length model-type string and u32 major/minor/patch."""
    m = {"format": "ggml", "ggml_magic": "lmgg"}
    try:
        n, = struct.unpack_from("<I", b, 4)
        if 0 < n <= 64 and len(b) >= 8 + n + 12:
            name = b[8:8 + n]
            if all(32 <= c < 127 for c in name):
                m["model_type"] = name.decode()
                ver = struct.unpack_from("<III", b, 8 + n)
                if all(v < 1000 for v in ver):
                    m["model_version"] = ".".join(map(str, ver))
    except struct.error:
        pass
    return m


def detect_model(path: str, b: bytes) -> dict | None:
    if len(b) >= 8 and b[4:8] == b"TFL3":
        return tflite_meta(b)
    if b[:4] == b"GGUF":
        return gguf_meta(b)
    if b[:4] == b"RKNN":
        return {"format": "rknn"}
    if b[:4] == b"lmgg":
        return ggml_meta(b)
    if b[:7] == b"7767517":
        return {"format": "ncnn"}
    if len(b) > 16:
        n, = struct.unpack_from("<Q", b, 0)
        if 2 < n < min(len(b), 100 << 20) and b[8:10] == b'{"':
            try:
                hdr = json.loads(b[8:8 + n])
                return {"format": "safetensors", "metadata": hdr.get("__metadata__", {})}
            except ValueError:
                pass
    if path.endswith(".onnx") or is_onnx(b):
        if is_onnx(b):
            return onnx_meta(b)
    return None


def discover(ev: Evidence) -> dict:
    out = {"models": [], "runtimes": {}}
    import hashlib
    for path, rec in ev.files.items():
        if rec["size"] < 64 or rec["kind"] == "elf" or rec["size"] > 512 << 20:
            continue
        if rec["kind"] not in ("model", "data"):
            continue
        full = os.path.join(ev.root, path)
        with open(full, "rb") as f:
            head = f.read(16)
            if not (head[4:8] == b"TFL3" or head[:4] in (b"GGUF", b"RKNN", b"lmgg") or head[:1] == b"\x08"
                    or head[8:10] == b'{"' or head[:7] == b"7767517" or rec["kind"] == "model"):
                continue
            f.seek(0)
            b = f.read()
        m = detect_model(path, b)
        if m:
            m.update({"path": path, "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)})
            out["models"].append(m)
    for path, info in ev.elfs.items():
        for rt, rx in RUNTIMES.items():
            if rx.search(os.path.basename(path)):
                r = out["runtimes"].setdefault(rt, {"files": [], "version": None})
                r["files"].append(path)
    for h in ev.versions:
        key = {"tensorflow-lite": "tensorflow-lite", "onnxruntime": "onnxruntime"}.get(h.component)
        if key and key in out["runtimes"] and h.version:
            out["runtimes"][key]["version"] = out["runtimes"][key]["version"] or h.version
    for rt, r in out["runtimes"].items():
        if not r["version"]:
            for f in r["files"]:
                mm = re.search(r"\.so\.(\d+(?:\.\d+)+)$", f)
                if mm:
                    r["version"] = mm.group(1)
                    break
    return out


def to_cyclonedx(ai: dict) -> list[dict]:
    comps = []
    for m in ai["models"]:
        props = [{"name": "bomcheck:format", "value": m["format"]}]
        for k in ("ir_version", "producer_name", "producer_version", "min_runtime_version", "general.architecture",
                  "general.name", "general.license"):
            if k in m:
                props.append({"name": f"bomcheck:{k}", "value": str(m[k])})
        if m.get("opsets"):
            props.append({"name": "bomcheck:opsets", "value": json.dumps(m["opsets"])})
        comps.append({"type": "machine-learning-model", "bom-ref": f"model/{m['path']}", "name": os.path.basename(m["path"]),
                      "hashes": [{"alg": "SHA-256", "content": m["sha256"]}],
                      "evidence": {"occurrences": [{"location": m["path"]}]}, "properties": props})
    for rt, r in sorted(ai["runtimes"].items()):
        comps.append({"type": "library", "bom-ref": f"ai-runtime/{rt}", "name": rt, "version": r["version"],
                      "evidence": {"occurrences": [{"location": f} for f in r["files"][:5]]},
                      "properties": [{"name": "bomcheck:role", "value": "ai-runtime"}]})
    return comps


def _get(d, dotted):
    for p in dotted.split("."):
        if not isinstance(d, dict) or p not in d:
            return None
        d = d[p]
    return d


def _vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3]) or (0,)


def check(ai: dict, sbom_bom, declared=None) -> list[Finding]:
    F: list[Finding] = []
    sb = {c.name: c for c in sbom_bom.components} if sbom_bom is not None else {}
    if declared is not None:
        sb.update({c.name: c for c in declared.components if c.ctype != "machine-learning-model"})
    # runtimes must be declared
    for rt, r in ai["runtimes"].items():
        c = sb.get(rt) or next((sb[n] for n in sb if rt in n), None)
        if c is None:
            F.append(Finding("AIBOM-UNDECLARED-RUNTIME", rt, f"AI runtime {rt} {r['version'] or ''} ({r['files'][0]}) not declared",
                             evidence=r["files"][:3]))
        elif r["version"] and c.version and not upstream(c.version).startswith(".".join(r["version"].split(".")[:2])):
            F.append(Finding("AIBOM-RUNTIME-INCONSISTENT", rt, f"declared {rt} {c.version}, evidence {r['version']}",
                             evidence=r["files"][:3]))
    # every model needs a runtime that can execute it
    for m in ai["models"]:
        need = FORMAT_RUNTIME.get(m["format"], [])
        have = [rt for rt in need if rt in ai["runtimes"]]
        if need and not have:
            F.append(Finding("AIBOM-RUNTIME-INCONSISTENT", m["path"], f"{m['format']} model but no {'/'.join(need)} runtime in image",
                             evidence=[m["path"]], verification="needs-review"))
        if m["format"] == "onnx" and "onnxruntime" in ai["runtimes"]:
            op = m.get("opsets", {}).get("ai.onnx")
            rv = ai["runtimes"]["onnxruntime"]["version"]
            if op and rv and op in ORT_OPSET and _vtuple(rv) < _vtuple(ORT_OPSET[op]):
                F.append(Finding("AIBOM-RUNTIME-INCONSISTENT", m["path"],
                                 f"opset {op} needs onnxruntime >= {ORT_OPSET[op]}, image has {rv}", evidence=[m["path"]]))
        if m["format"] == "tflite" and m.get("min_runtime_version") and "tensorflow-lite" in ai["runtimes"]:
            rv = ai["runtimes"]["tensorflow-lite"]["version"]
            if rv and _vtuple(rv) < _vtuple(m["min_runtime_version"]):
                F.append(Finding("AIBOM-RUNTIME-INCONSISTENT", m["path"],
                                 f"model needs TFLite >= {m['min_runtime_version']}, image has {rv}", evidence=[m["path"]]))
    if declared is None:
        for m in ai["models"]:
            F.append(Finding("AIBOM-UNDECLARED-MODEL", m["path"], f"{m['format']} model ({m['size']} B) and no AI-BOM supplied",
                             evidence=[m["path"]]))
        return F
    dm = [c for c in declared.components if c.ctype == "machine-learning-model"]
    by_hash = {c.hashes.get("SHA256"): c for c in dm if c.hashes.get("SHA256")}
    by_name = {c.name: c for c in dm}
    matched = set()
    for m in ai["models"]:
        base = os.path.basename(m["path"])
        c = by_hash.get(m["sha256"])
        if c is None and base in by_name:
            c = by_name[base]
            if c.hashes.get("SHA256") and c.hashes["SHA256"] != m["sha256"]:
                F.append(Finding("AIBOM-MODEL-HASH-MISMATCH", m["path"], f"declared {c.hashes['SHA256'][:16]}..., file {m['sha256'][:16]}...",
                                 evidence=[m["path"]]))
        if c is None:
            F.append(Finding("AIBOM-UNDECLARED-MODEL", m["path"], f"{m['format']} model not in AI-BOM", evidence=[m["path"]]))
            continue
        matched.add(id(c))
        missing = [f for f in MODEL_CARD_FIELDS if not _get(c.model_card or {}, f)]
        if not c.licenses:
            missing.append("license")
        if not c.version:
            missing.append("version")
        if not c.supplier:
            missing.append("supplier")
        if missing:
            F.append(Finding("AIBOM-MISSING-METADATA", m["path"], "missing: " + ", ".join(missing)))
        # declared model->runtime dependency must point at a runtime that is present and fits
        deps = declared.dependencies.get(c.bom_ref, [])
        rts = [d.split("/")[-1] for d in deps]
        for rt in rts:
            if rt in RUNTIMES and rt not in ai["runtimes"]:
                F.append(Finding("AIBOM-RUNTIME-INCONSISTENT", m["path"], f"AI-BOM says model runs on {rt}; {rt} not in image"))
            if rt in RUNTIMES and rt not in FORMAT_RUNTIME.get(m["format"], [rt]):
                F.append(Finding("AIBOM-RUNTIME-INCONSISTENT", m["path"], f"AI-BOM pairs {m['format']} model with {rt}"))
        fmt_decl = next((v for k, v in c.properties.items() if k.endswith(":format")), None)
        if fmt_decl and fmt_decl != m["format"]:
            F.append(Finding("AIBOM-RUNTIME-INCONSISTENT", m["path"], f"declared format {fmt_decl}, file is {m['format']}"))
    for c in dm:
        if id(c) not in matched:
            F.append(Finding("AIBOM-PHANTOM-MODEL", c.name, "declared model not found in image"))
    return F


KNOWN_MAGIC = (b"\x1f\x8b", b"\xfd7zXZ", b"\x28\xb5\x2f\xfd", b"BZh", b"PK\x03\x04", b"hsqs", b"\x89PNG", b"\xff\xd8\xff",
               b"GIF8", b"RIFF", b"OggS", b"ID3", b"\x00\x00\x01\xba", b"\xd0\x0d\xfe\xed", b"UBI#", b"\x85\x19")


def opaque_blobs(ev: Evidence, ai: dict, min_size: int = 64 << 10, min_entropy: float = 7.9) -> list[Finding]:
    """Unowned, non-ELF files with near-random content and no known magic: evidence is missing, so we say so
    (an encrypted or obfuscated model, or any other opaque payload) instead of guessing."""
    import math
    seen = {m["path"] for m in ai.get("models", [])}
    out = []
    for path in sorted(ev.unowned):
        rec = ev.files.get(path, {})
        if path in seen or rec.get("kind") not in ("data", "model") or rec.get("size", 0) < min_size:
            continue
        with open(os.path.join(ev.root, path), "rb") as f:
            b = f.read(1 << 20)
        if b.startswith(KNOWN_MAGIC):
            continue
        cnt = [0] * 256
        for x in b:
            cnt[x] += 1
        n = len(b)
        h = -sum(c / n * math.log2(c / n) for c in cnt if c)
        if h >= min_entropy:
            out.append(Finding("AIBOM-OPAQUE-BLOB", path,
                               f"{rec['size']} bytes, entropy {h:.2f} bit/byte, no known format, owned by no package: "
                               f"contents (e.g. an encrypted model) cannot be verified", evidence=[path]))
    return out
