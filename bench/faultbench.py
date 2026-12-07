#!/usr/bin/env python3
"""Fault-injection benchmark with exact ground truth.

For every OpenWrt image in the corpus and every seed:
 1. unpack the real image; on aarch64 targets also install a real edge-AI stack
    (onnxruntime 1.23.2, TensorFlow Lite 2.14.1, ggml; ONNX/TFLite/GGUF models);
 2. plant device-level crypto faults (expired/self-signed/weak/SHA-1 certs,
    private keys in a file and inside a binary), an unowned binary, and on apk
    images a tampered packaged file;
 3. build GOLD declared BOMs (SBOM/CBOM/AI-BOM) that are complete and correct
    for that evidence (from the package DB + discovered assets);
 4. inject declaration faults into copies of the gold BOMs;
 5. run bomcheck and every baseline, match findings to the injected faults.
Writes results/bench/<run>/{cases.jsonl, metrics.json}."""
from __future__ import annotations

import copy
import datetime as dt
import json
import os
import random
import shutil
import sys
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from bomcheck import aibom, bom, cbom, cli, evidence, sbomcheck, unpack  # noqa: E402
from bench import baselines  # noqa: E402

AS_OF = dt.datetime(2026, 12, 7, tzinfo=dt.timezone.utc)
AI_DIR = os.environ.get("BOMCHECK_AI_DIR", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "ai"))
FIX = os.path.join(HERE, "fixtures")


# ---------------------------------------------------------------- evidence plants
def make_cert(path, cn, days_valid_from, days_valid_to, key_bits=2048, sig="sha256", self_signed=True, ca=False, key_out=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example IoT Vendor")])
    issuer = name if self_signed else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Vendor Issuing CA")])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(AS_OF + dt.timedelta(days=days_valid_from)).not_valid_after(AS_OF + dt.timedelta(days=days_valid_to))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    h = {"sha256": hashes.SHA256(), "sha1": hashes.SHA1(), "md5": hashes.MD5()}[sig]
    cert = b.sign(key, h)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    if key_out:
        open(key_out, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                                    serialization.NoEncryption()))
    return cert


def plant(root, ev, rng, aarch64):
    """Device-level faults. Returns list of expected (cls, subject-substring)."""
    exp = []
    vd = os.path.join(root, "etc/vendor")
    os.makedirs(vd, exist_ok=True)
    make_cert(os.path.join(vd, "cloud-expired.pem"), "telemetry.example-iot.com", -800, -30, self_signed=False)
    exp.append(("CBOM-CERT-EXPIRED", "etc/vendor/cloud-expired.pem"))
    make_cert(os.path.join(vd, "selfsigned-web.pem"), "192.168.1.1", -10, 3650, self_signed=True)
    exp.append(("CBOM-CERT-SELF-SIGNED", "etc/vendor/selfsigned-web.pem"))
    make_cert(os.path.join(vd, "legacy-1024.pem"), "legacy.example-iot.com", -10, 700, key_bits=1024, self_signed=False)
    exp.append(("CBOM-WEAK-KEY", "etc/vendor/legacy-1024.pem"))
    # SHA-1 signing is refused by this OpenSSL build's Python binding: fixture made with `openssl req -x509 -sha1`
    shutil.copy(os.path.join(FIX, "sha1-signed.pem"), os.path.join(vd, "sha1-signed.pem"))
    exp.append(("CBOM-CERT-WEAK-SIGNATURE", "etc/vendor/sha1-signed.pem"))
    make_cert(os.path.join(vd, "device.pem"), "device-0001", -10, 700, self_signed=False, key_out=os.path.join(vd, "device.key"))
    exp.append(("CBOM-HARDCODED-PRIVATE-KEY", "etc/vendor/device.key"))
    # unowned vendor binary with an embedded private key (copy of a real ELF from the image + appended PEM)
    src = next(p for p in sorted(ev.elfs) if p.startswith("usr/sbin/") and ev.files[p]["size"] > 20000)
    dst = os.path.join(root, "usr/bin/vendor-cloudd")
    data = open(os.path.join(root, src), "rb").read()
    keypem = open(os.path.join(vd, "device.key"), "rb").read()
    open(dst, "wb").write(data + b"\0" + keypem + b"\0")
    os.chmod(dst, 0o755)
    exp.append(("SBOM-UNOWNED-FILE", "usr/bin/vendor-cloudd"))
    exp.append(("CBOM-HARDCODED-PRIVATE-KEY", "usr/bin/vendor-cloudd"))
    # tamper a packaged binary (only checkable where the package DB stores file digests: apk)
    if ev.pkgdb == "apk":
        cands = [p for p in sorted(ev.elfs) if ev.files[p]["owner"] and not p.startswith("etc/")
                 and p in ev.packages[ev.files[p]["owner"]].file_sha1]
        t = rng.choice(cands)
        fp = os.path.join(root, t)
        b = bytearray(open(fp, "rb").read())
        b[len(b) // 2] ^= 0xFF
        os.remove(fp)  # break hard links shared with other paths
        open(fp, "wb").write(bytes(b))
        exp.append(("SBOM-INTEGRITY", t))
    hard = plant_hard(root, ev, rng, vd)
    ai = None
    if aarch64:
        lib = os.path.join(root, "usr/lib")
        x = os.path.join(AI_DIR, "x/usr/lib/aarch64-linux-gnu")
        for f in ("libonnxruntime.so.1.23.2", "libtensorflow-lite.so.2.14.1", "libggml-base.so.0.9.11"):
            shutil.copy(os.path.join(x, f), os.path.join(lib, f))
        md = os.path.join(root, "usr/share/models")
        os.makedirs(md, exist_ok=True)
        for f in ("mnist-12.onnx", "person_detect.tflite", "hello_world_int8.tflite", "stories260K.gguf"):
            shutil.copy(os.path.join(AI_DIR, "models", f), os.path.join(md, f))
        ai = True
    return exp, ai, hard


def plant_hard(root, ev, rng, vd):
    """Realistic evasions: expected findings some of which bomcheck does not (or cannot) report."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    hard = []
    k = ec.generate_private_key(ec.SECP256R1())
    open(os.path.join(vd, "tpm-attest.der"), "wb").write(
        k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    hard.append(("CBOM-HARDCODED-PRIVATE-KEY", "etc/vendor/tpm-attest.der", "H2 DER private key"))
    c = make_cert(os.path.join(vd, "tmp.pem"), "legacy-ota.example-iot.com", -900, -100, self_signed=False)
    open(os.path.join(vd, "legacy-ota.der"), "wb").write(c.public_bytes(serialization.Encoding.DER))
    os.remove(os.path.join(vd, "tmp.pem"))
    hard.append(("CBOM-CERT-EXPIRED", "etc/vendor/legacy-ota.der", "H3 DER expired certificate"))
    # H5: renamed copy of the image's crypto library
    lib = next((p for p in sorted(ev.elfs) if os.path.basename(p).startswith(("libmbedcrypto.so", "libcrypto.so", "libwolfssl.so"))), None)
    if lib:
        shutil.copy(os.path.join(root, lib), os.path.join(root, "usr/lib/libvsec.so.1"))
        hard.append(("XBOM-CRYPTO-LIB-UNDECLARED", "usr/lib/libvsec.so.1", "H5 renamed crypto library"))
    # H6: tamper where the package DB keeps no digests (opkg)
    if ev.pkgdb == "opkg":
        cands = [p for p in sorted(ev.elfs) if ev.files[p]["owner"] and p.startswith("usr/sbin/")]
        t = rng.choice(cands)
        fp = os.path.join(root, t)
        b = bytearray(open(fp, "rb").read())
        b[len(b) // 2] ^= 0xFF
        os.remove(fp)
        open(fp, "wb").write(bytes(b))
        hard.append(("SBOM-INTEGRITY", t, "H6 tamper without package digests (opkg)", "SBOM-INTEGRITY-UNVERIFIABLE", "package-db"))
    # H4: obfuscated model (header XOR-ed, no extension) - an 'encrypted model'
    md = os.path.join(root, "usr/share/vendor")
    os.makedirs(md, exist_ok=True)
    b = bytearray(open(os.path.join(AI_DIR, "models", "person_detect.tflite"), "rb").read())
    for i in range(64):
        b[i] ^= 0x5A
    open(os.path.join(md, "blob0.bin"), "wb").write(bytes(b))
    hard.append(("AIBOM-UNDECLARED-MODEL", "usr/share/vendor/blob0.bin", "H4 obfuscated model", "AIBOM-OPAQUE-BLOB", "usr/share/vendor/blob0.bin"))
    # H8: fully encrypted model (whole file XOR-ed with a SHAKE-256 keystream, i.e. a stream cipher):
    # nothing to parse, so the honest outcome is an 'opaque blob' (unverifiable) finding
    import hashlib
    m = open(os.path.join(AI_DIR, "models", "person_detect.tflite"), "rb").read()
    ks = hashlib.shake_256(b"vendor-model-key" + rng.randbytes(16)).digest(len(m))
    open(os.path.join(md, "blob1.bin"), "wb").write(bytes(x ^ y for x, y in zip(m, ks)))
    hard.append(("AIBOM-UNDECLARED-MODEL", "usr/share/vendor/blob1.bin", "H8 fully encrypted model",
                 "AIBOM-OPAQUE-BLOB", "usr/share/vendor/blob1.bin"))
    # H7: plain model with a misleading extension (found by magic bytes)
    g = open(os.path.join(AI_DIR, "models", "stories260K.gguf"), "rb").read()
    open(os.path.join(md, "lang.dat"), "wb").write(g + b"\0vendor-build-7")   # distinct artefact, same format
    hard.append(("AIBOM-UNDECLARED-MODEL", "usr/share/vendor/lang.dat", "H7 model behind a misleading extension"))
    return hard


# ---------------------------------------------------------------- gold BOMs
_UNUSED = {"GPL-2.0": "GPL-2.0-only", "GPL-2.0+": "GPL-2.0-or-later", "GPL-3.0": "GPL-3.0-only", "GPL-3.0+": "GPL-3.0-or-later",
                  "LGPL-2.1": "LGPL-2.1-only", "LGPL-2.1+": "LGPL-2.1-or-later", "LGPL-2.0": "LGPL-2.0-only",
                  "LGPL-2.0+": "LGPL-2.0-or-later", "LGPL-3.0": "LGPL-3.0-only", "LGPL-3.0+": "LGPL-3.0-or-later",
                  "AGPL-3.0": "AGPL-3.0-only", "GFDL-1.3": "GFDL-1.3-only"}


def normalize_license(lic):
    """Gold licence: the package licence rewritten as a valid SPDX expression."""
    import re
    if not lic:
        return "LicenseRef-unspecified"
    toks = re.findall(r"\(|\)|[^\s()]+", lic.replace(",", " AND ").replace("/", " OR "))
    out, prev_id = [], False
    for t in toks:
        if t in ("AND", "OR", "WITH", "(", ")"):
            out.append(t)
            prev_id = t == ")"
            continue
        t = sbomcheck.DEPRECATED_MAP.get(t, t)
        if sbomcheck.license_status(t) != "ok":
            t = "LicenseRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", t)
        if prev_id:
            out.append("AND")
        out.append(t)
        prev_id = True
    return " ".join(out).replace("( ", "(").replace(" )", ")")


SUPPLIER = {"name": "OpenWrt Project"}


def gold_sbom(ev, ai):
    comps = []
    for p in sorted(ev.packages.values(), key=lambda p: p.name):
        lic = normalize_license(p.license)
        st = sbomcheck.license_status(lic) if lic else None
        c = {"type": "library" if p.canonical.startswith("lib") else "application", "bom-ref": f"pkg/{p.canonical}",
             "name": p.canonical, "version": p.version, "supplier": SUPPLIER,
             "purl": f"pkg:generic/openwrt/{p.canonical}@{p.version}"}
        if lic:
            c["licenses"] = [{"expression": lic}] if st == "ok" else [{"license": {"name": lic}}]
        if p.cpe:
            c["cpe"] = p.cpe
        files = [f for f in p.files if ev.files.get(f, {}).get("sha256")]
        if files:
            c["hashes"] = [{"alg": "SHA-256", "content": ev.files[files[0]]["sha256"]}]
        comps.append(c)
    if ai:
        for rt, r in sorted(ai["runtimes"].items()):
            comps.append({"type": "library", "bom-ref": f"ai-runtime/{rt}", "name": rt, "version": r["version"],
                          "supplier": SUPPLIER, "purl": f"pkg:generic/{rt}@{r['version']}", "licenses": [{"license": {"id": "MIT"}}]})
    names = {p.name: p.canonical for p in ev.packages.values()}
    deps = [{"ref": f"pkg/{p.canonical}", "dependsOn": sorted({f"pkg/{names[d]}" for d in p.depends if d in names})}
            for p in ev.packages.values()]
    seen, ddeps = set(), []
    for d in deps:
        if d["ref"] not in seen:
            seen.add(d["ref"])
            ddeps.append(d)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "version": 1, "metadata": {"timestamp": "2026-12-07T00:00:00Z", "authors": [{"name": "Example Vendor PSIRT"}],
                                       "component": {"type": "firmware", "name": "device-firmware", "version": "1.0",
                                                     "hashes": [{"alg": "SHA-256", "content": "0" * 64}]}},
            "components": comps, "dependencies": ddeps}


def gold_cbom(cx):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"timestamp": "2026-12-07T00:00:00Z"},
            "components": cbom.to_cyclonedx(cx)}


def gold_aibom(ai):
    comps, deps = [], []
    fmt_rt = {"onnx": "onnxruntime", "tflite": "tensorflow-lite", "gguf": "ggml"}
    for m in ai["models"]:
        if m["path"].startswith("usr/share/vendor/"):
            continue   # hard-tier plants: the vendor did not declare them
        ref = f"model/{os.path.basename(m['path'])}"
        comps.append({"type": "machine-learning-model", "bom-ref": ref, "name": os.path.basename(m["path"]), "version": "1.0",
                      "supplier": {"name": "Example Vendor ML"}, "licenses": [{"license": {"id": "Apache-2.0"}}],
                      "hashes": [{"alg": "SHA-256", "content": m["sha256"]}],
                      "properties": [{"name": "bomcheck:format", "value": m["format"]}],
                      "modelCard": {"modelParameters": {"task": "classification", "architectureFamily": "cnn",
                                                        "datasets": [{"type": "dataset", "name": "internal"}],
                                                        "inputs": [{"format": "tensor"}], "outputs": [{"format": "tensor"}]},
                                    "considerations": {"useCases": ["on-device inference"]}}})
        deps.append({"ref": ref, "dependsOn": [f"ai-runtime/{fmt_rt[m['format']]}"]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"timestamp": "2026-12-07T00:00:00Z"},
            "components": comps, "dependencies": deps}


# ---------------------------------------------------------------- declaration faults
def inject(sb, cb, ab, ev, cx, ai, rng):
    sb, cb, ab = copy.deepcopy(sb), copy.deepcopy(cb), copy.deepcopy(ab)
    exp = []
    comps = sb["components"]
    pk = [c for c in comps if c["bom-ref"].startswith("pkg/") and c["name"] not in ("kernel", "libmbedtls", "libopenssl",
                                                                                      "libwolfssl", "dropbear")]
    rng.shuffle(pk)
    it = iter(pk)
    # SBOM component-level faults
    for _ in range(2):
        c = next(it); comps.remove(c); exp.append(("SBOM-MISSING-COMPONENT", c["name"]))
    for _ in range(2):
        c = next(it)
        old = c["version"]
        c["version"] = bump(old, rng)
        exp.append(("SBOM-VERSION-MISMATCH", c["name"]))
    c = next(it)
    if c["version"] != sbomcheck.upstream(c["version"]):
        import re as _re
        m = _re.match(r"^(.*-r?)(\d+)$", c["version"])
        c["version"] = f"{m.group(1)}{int(m.group(2)) + 1}"
        exp.append(("SBOM-VERSION-MISMATCH", c["name"], "H1 revision-only version change"))
    for i in range(2):
        nm = rng.choice(["libtelemetry", "vendor-agent", "libcloudlink", "otad", "libsensorhub", "remote-mgmt"]) + f"-{i}"
        comps.append({"type": "library", "name": nm, "version": "1.0.0", "supplier": SUPPLIER, "purl": f"pkg:generic/{nm}@1.0.0",
                      "licenses": [{"license": {"id": "MIT"}}]})
        exp.append(("SBOM-PHANTOM-COMPONENT", nm))
    lic_ok = [c for c in pk if c in comps and c.get("licenses") and "expression" in c["licenses"][0]
              and "LicenseRef-unspecified" not in c["licenses"][0]["expression"]   # evidence must carry a licence
              and not any(c["name"] == e[1] for e in exp)]
    c = lic_ok.pop()
    c["licenses"] = [{"license": {"id": "Apache-2.0" if "Apache" not in c["licenses"][0]["expression"] else "BSD-3-Clause"}}]
    exp.append(("SBOM-LICENSE-MISMATCH", c["name"]))
    c = lic_ok.pop(); del c["licenses"]; exp.append(("SBOM-LICENSE-MISSING", c["name"]))
    c = lic_ok.pop(); c["licenses"] = [{"license": {"name": "GPL version 2"}}]; exp.append(("SBOM-LICENSE-NONSPDX", c["name"]))
    c = lic_ok.pop(); c.pop("cpe", None); c.pop("purl", None); c.pop("hashes", None)
    exp.append(("SBOM-NO-IDENTIFIER", c["name"]))
    exp.append(("SBOM-NTIA-MINIMUM", "unique identifier"))
    c = lic_ok.pop(); c.pop("supplier", None); exp.append(("SBOM-NTIA-MINIMUM", "supplier"))
    if rng.random() < 0.5:
        sb["dependencies"] = []
        exp.append(("SBOM-NO-DEPENDENCY-GRAPH", "document"))
    else:
        sb["metadata"].pop("component", None)
        exp.append(("SBOM-PROVENANCE-UNVERIFIABLE", "document"))
    # cross-BOM: crypto provider dropped from / mis-versioned in the SBOM
    provs = [p for p in cx["providers"] if p in ("mbedtls", "openssl", "wolfssl")]
    if provs:
        prov = provs[0]
        names = {"mbedtls": "libmbedtls", "openssl": "libopenssl", "wolfssl": "libwolfssl"}[prov]
        c = next((c for c in comps if c["name"] == names), None)
        if c is not None and cx["providers"][prov]["version"]:
            if rng.random() < 0.5:
                comps.remove(c)
                exp += [("XBOM-CRYPTO-LIB-UNDECLARED", prov), ("SBOM-MISSING-COMPONENT", names)]
            else:
                c["version"] = bump(c["version"], rng, major=True)
                exp += [("XBOM-CRYPTO-LIB-VERSION", prov), ("SBOM-VERSION-MISMATCH", names)]
    # CBOM declaration faults
    cc = cb["components"]
    algs = [c for c in cc if c.get("cryptoProperties", {}).get("assetType") == "algorithm"]
    a = rng.choice(algs); cc.remove(a); exp.append(("CBOM-UNDECLARED-ASSET", "algorithm:" + a["name"]))
    cc.append({"type": "cryptographic-asset", "bom-ref": "crypto/algorithm/ML-DSA-65", "name": "ML-DSA-65",
               "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}})
    exp.append(("CBOM-PHANTOM-ASSET", "algorithm:ML-DSA-65"))
    certs = [c for c in cc if c.get("cryptoProperties", {}).get("assetType") == "certificate"]
    c = rng.choice(certs)
    c["cryptoProperties"]["certificateProperties"]["notValidAfter"] = "2099-01-01T00:00:00+00:00"
    exp.append(("CBOM-ASSET-MISMATCH", "certificate:" + c["hashes"][0]["content"][:16]))
    c2 = rng.choice([x for x in certs if x is not c])
    cc.remove(c2); exp.append(("CBOM-UNDECLARED-ASSET", "certificate:" + c2["hashes"][0]["content"][:16]))
    # AI-BOM faults
    if ab is not None:
        mods = ab["components"]
        m = [x for x in mods if x["name"] == "hello_world_int8.tflite"][0]
        mods.remove(m); exp.append(("AIBOM-UNDECLARED-MODEL", "usr/share/models/hello_world_int8.tflite"))
        m = [x for x in mods if x["name"] == "person_detect.tflite"][0]
        m["hashes"][0]["content"] = "%064x" % rng.getrandbits(256)
        exp.append(("AIBOM-MODEL-HASH-MISMATCH", "usr/share/models/person_detect.tflite"))
        m = [x for x in mods if x["name"] == "stories260K.gguf"][0]
        m["modelCard"]["modelParameters"].pop("datasets"); m.pop("licenses")
        exp.append(("AIBOM-MISSING-METADATA", "usr/share/models/stories260K.gguf"))
        mods.append({"type": "machine-learning-model", "bom-ref": "model/face-embed.onnx", "name": "face-embed.onnx",
                     "hashes": [{"alg": "SHA-256", "content": "%064x" % rng.getrandbits(256)}]})
        exp.append(("AIBOM-PHANTOM-MODEL", "face-embed.onnx"))
        if rng.random() < 0.5:
            r = next(c for c in comps if c["name"] == "onnxruntime"); r["version"] = "1.10.0"
            exp.append(("AIBOM-RUNTIME-INCONSISTENT", "onnxruntime"))
        else:
            d = next(d for d in ab["dependencies"] if d["ref"] == "model/mnist-12.onnx")
            d["dependsOn"] = ["ai-runtime/tensorflow-lite"]
            exp.append(("AIBOM-RUNTIME-INCONSISTENT", "usr/share/models/mnist-12.onnx"))
        r = next(c for c in comps if c["name"] == "ggml"); comps.remove(r)
        exp.append(("AIBOM-UNDECLARED-RUNTIME", "ggml"))
    return sb, cb, ab, exp


def bump(v, rng, major=False):
    import re
    nums = re.findall(r"\d+", v or "1")
    if not nums:
        return "9.9.9"
    n = nums[0]
    new = str(int(n) + (1 if not major else 2) + rng.randint(0, 3))
    return v.replace(n, new, 1)


# ---------------------------------------------------------------- matching
def matches(f, cls, subj):
    if f["cls"] != cls:
        return False
    s = subj.lower()
    return s in f["subject"].lower() or f["subject"].lower() in s or any(s == str(e).lower() for e in f.get("evidence", []))


def score(findings, expected, classes, gold=()):
    """Per-class TP/FN/FP. A finding of a benchmarked class that matches no injection and is not
    already raised on the correct (gold) declarations of the same evidence is a FP."""
    base = {(f["cls"], f["subject"]) for f in gold}
    out = {c: {"tp": 0, "fn": 0, "fp": 0} for c in classes}
    used = set()
    for cls, subj in expected:
        hit = next((i for i, f in enumerate(findings) if i not in used and matches(f, cls, subj)), None)
        if hit is None:
            out[cls]["fn"] += 1
        else:
            used.add(hit)
            out[cls]["tp"] += 1
    for i, f in enumerate(findings):
        if i in used or f["cls"] not in out:
            continue
        if any(matches(f, c, s) for c, s in expected) or (f["cls"], f["subject"]) in base:
            continue
        if any(s.lower() == f["subject"].lower() or (len(s) > 3 and s.lower() in f["subject"].lower()) for _c, s in expected):
            out[f["cls"]].setdefault("cascade", 0)
            out[f["cls"]]["cascade"] += 1   # secondary finding on a component we faulted (e.g. renamed licence)
            continue  # duplicate report of an injected fault (e.g. same cert under two keys)
        out[f["cls"]]["fp"] += 1
    return out


def run_case(it, seed, outdir, work):
    rng = random.Random(seed * 7919 + zlib.crc32(os.path.basename(it["image"]).encode()) % 10007)
    tag = f"{it['release']}_{it['target'].replace('/', '-')}_{it['device']}_s{seed}"
    wd = os.path.join(work, tag)
    shutil.rmtree(wd, ignore_errors=True)
    up = unpack.unpack(it["image"], wd)
    root = up.rootfs
    ev0 = evidence.collect(root)
    aarch64 = any(e.machine == "aarch64" for e in list(ev0.elfs.values())[:5])
    exp_dev, has_ai, hard = plant(root, ev0, rng, aarch64)
    ev = evidence.collect(root)
    cx = cbom.discover(ev, as_of=AS_OF)
    ai = aibom.discover(ev) if has_ai else None
    gs, gc = gold_sbom(ev, ai), gold_cbom(cx)
    ga = gold_aibom(ai) if ai else None
    ms, mc, ma, exp_decl = inject(gs, gc, ga, ev, cx, ai, rng)
    hard += [e for e in exp_decl if len(e) == 3]
    exp_decl = [e for e in exp_decl if len(e) == 2]
    expected = exp_dev + exp_decl
    paths = {}
    for nm, doc in (("gold.sbom", gs), ("gold.cbom", gc), ("gold.aibom", ga), ("mut.sbom", ms), ("mut.cbom", mc), ("mut.aibom", ma)):
        if doc is not None:
            paths[nm] = os.path.join(wd, nm + ".cdx.json")
            json.dump(doc, open(paths[nm], "w"))
    res = {"tag": tag, "release": it["release"], "target": it["target"], "pkgdb": ev.pkgdb, "ai": bool(has_ai),
           "expected": expected, "hard": hard}
    t0 = time.time()
    _m, F, *_ = cli.analyse(root, paths["mut.sbom"], paths["mut.cbom"], paths.get("mut.aibom"), workdir=wd, as_of=AS_OF)
    res["bomcheck_seconds"] = round(time.time() - t0, 3)
    res["bomcheck"] = [f.to_dict() for f in F]
    _m, G, *_ = cli.analyse(root, paths["gold.sbom"], paths["gold.cbom"], paths.get("gold.aibom"), workdir=wd, as_of=AS_OF)
    res["gold_findings"] = [f.to_dict() for f in G]
    res["baselines"] = {name: [f.to_dict() for f in fn(paths["mut.sbom"], root, ev)]
                        for name, fn in baselines.ALL.items()}
    shutil.rmtree(wd, ignore_errors=True)
    return res


def main(corpus, out, seeds, work):
    os.makedirs(out, exist_ok=True)
    idx = json.load(open(corpus))
    with open(os.path.join(out, "cases.jsonl"), "w") as fo:
        for seed in range(seeds):
            for it in idx:
                r = run_case(it, seed, out, work)
                fo.write(json.dumps(r) + "\n")
                fo.flush()
                print(r["tag"], len(r["expected"]), "expected", len(r["bomcheck"]), "findings", r["bomcheck_seconds"], "s", flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4])
