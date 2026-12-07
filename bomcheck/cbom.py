"""CBOM: discover cryptographic assets in firmware (algorithms per consuming
binary, providers, certificates, keys), emit CycloneDX 1.6 cryptographic-asset
components, and check a declared CBOM and the SBOM against that evidence."""
from __future__ import annotations

import datetime as dt
import warnings
import json
import os
import re

from . import cbom_ext as X
from .evidence import Evidence, RULES
from .findings import Finding
from .sbomcheck import upstream

warnings.filterwarnings("ignore", module="cryptography")
warnings.filterwarnings("ignore", message=".*serial number.*")
PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n((?:[A-Za-z0-9+/=:,\- ]*\r?\n){2,}?)-----END \1-----")


def _const_patterns(consts):
    pats = {}
    for alg, c in consts.items():
        alts = []
        if "bytes" in c:
            alts.append(bytes.fromhex(c["bytes"]))
        if "ascii" in c:
            alts.append(c["ascii"].encode())
        for key, n in (("words32", 4), ("words64", 8)):
            if key in c:
                be = b"".join(bytes.fromhex(w) for w in c[key])
                le = b"".join(bytes.fromhex(w)[::-1] for w in c[key])
                alts += [be, le]
                if n == 4 and len(c[key]) > 1:  # constants may be interleaved in 64-bit slots
                    pass
        pats[alg] = alts
    return pats


def load_rules():
    r = json.load(open(os.path.join(RULES, "crypto.json")))
    r["_consts"] = _const_patterns(r.get("constants", {}))
    r["_strings"] = {k.encode(): v for k, v in r["strings"].items()}
    r["_str_re"] = re.compile(rb"(?<=\x00)(" + b"|".join(re.escape(k) for k in sorted(r["_strings"], key=len, reverse=True))
                              + rb")(?=[\x00,])")
    return r


def _key_info(pub):
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "EC", pub.curve.key_size
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 456
    return type(pub).__name__, 0


def parse_pem_blobs(data: bytes, path: str, as_of: dt.datetime, out: dict):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    for m in PEM_RE.finditer(data):
        label = m.group(1).decode()
        blob = m.group(0)
        if label == "CERTIFICATE":
            try:
                c = x509.load_pem_x509_certificate(blob)
            except Exception:  # noqa: BLE001
                continue
            alg, bits = _key_info(c.public_key())
            try:
                sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else "none"
            except Exception:  # noqa: BLE001
                sig = "unknown"
            try:
                bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            except Exception:  # noqa: BLE001
                bc = None
            out["certs"].append({
                "path": path, "subject": c.subject.rfc4514_string()[:200], "issuer": c.issuer.rfc4514_string()[:200],
                "not_after": c.not_valid_after_utc.isoformat(), "expired": c.not_valid_after_utc < as_of,
                "self_signed": c.subject == c.issuer, "ca": bc, "key_alg": alg, "key_bits": bits, "sig_hash": sig,
                "serial": format(c.serial_number, "x"), "fingerprint": c.fingerprint(__import__("cryptography").hazmat.primitives.hashes.SHA256()).hex()})
        elif "PRIVATE KEY" in label:
            info = {"path": path, "label": label, "key_alg": "?", "key_bits": 0}
            try:
                k = serialization.load_pem_private_key(blob, password=None)
                info["key_alg"], info["key_bits"] = _key_info(k.public_key())
            except Exception:  # noqa: BLE001
                info["encrypted_or_unparsed"] = True
            out["keys"].append(info)


def parse_der(data: bytes, path: str, as_of, out: dict):
    """DER certificate or unencrypted private key (PKCS#1/PKCS#8/SEC1)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    if not data or data[0] != 0x30:
        return
    try:
        c = x509.load_der_x509_certificate(data)
        pem = c.public_bytes(serialization.Encoding.PEM)
        parse_pem_blobs(pem, path, as_of, out)
        return
    except Exception:  # noqa: BLE001
        pass
    try:
        k = serialization.load_der_private_key(data, password=None)
        alg, bits = _key_info(k.public_key())
        out["keys"].append({"path": path, "label": "DER PRIVATE KEY", "key_alg": alg, "key_bits": bits})
    except Exception:  # noqa: BLE001
        pass


SYMBOL_PROVIDERS = {"mbedtls": ("mbedtls_aes_", "mbedtls_md_", "mbedtls_sha256"), "openssl": ("EVP_EncryptInit", "EVP_DigestInit"),
                    "wolfssl": ("wc_InitSha256", "wolfSSL_Init")}


def discover(ev: Evidence, as_of: dt.datetime | None = None, rules=None) -> dict:
    """Return crypto evidence: algorithms{name: {users, sources}}, providers, certs, keys."""
    rules = rules or load_rules()
    as_of = as_of or dt.datetime.now(dt.timezone.utc)
    out = {"algorithms": {}, "providers": {}, "certs": [], "keys": [], "embedded": {}}

    def add(alg, user, src, role="uses"):
        a = out["algorithms"].setdefault(alg, {"occ": {}})
        cur = a["occ"].get(user)
        if cur is None or (cur[1] == "provides" and role == "uses"):
            a["occ"][user] = (src, role)

    sym_rules = sorted(rules["symbols"].items(), key=lambda kv: -len(kv[0]))
    v2 = rules.get("v2")
    if v2:
        tokmap = v2["symbol_tokens"]["map"]
        tokstop = set(v2["symbol_tokens"].get("stop", []))
        kleaves = {k.encode(): a for k, a in v2["kernel_api_leaves"].items() if not k.startswith("_")}
        ksyms = {k: a for k, a in v2["kernel_lib_symbols"].items() if not k.startswith("_")}
        suite_rx = [(re.compile(k.encode()), a) for k, a in v2["tls_suite_names"].items() if not k.startswith("_")]
        tables = {a: [b"".join(bytes.fromhex(w) for w in ws), b"".join(bytes.fromhex(w)[::-1] for w in ws)]
                  for a, ws in v2["tables"].items() if not a.startswith("_")}
        imm = {a: spec for a, spec in v2["immediate_constants"].items() if not a.startswith("_")}
        exec_tools = {b"\0" + k.encode() + b"\0": a for k, a in v2["exec_tools"]["tools"].items()}
        exec_imports = set(v2["exec_tools"]["exec_imports"])
        script_rx = [(re.compile(k.encode()), a) for k, a in v2["script_rules"].items() if not k.startswith("_")]
        ctx_rules = [(re.compile(c["token"]), re.compile(c["context"]), c["lines"], c["alg"]) for c in v2["script_context_rules"]]
    str_paths = re.compile(rules.get("string_paths", "."))
    for path, info in ev.elfs.items():
        for role, syms in (("uses", info.imported), ("provides", info.defined)):
            for s in syms:
                for pre, alg in sym_rules:
                    if s.startswith(pre):
                        add(alg, path, "symbol:" + pre, role)
                        break
                else:
                    if v2:
                        alg = X.symbol_token_alg(s, tokmap, tokstop)
                        if alg:
                            add(alg, path, "symbol-token:" + s, role)
        if v2:
            for ss in v2.get("symbol_sets", []):
                for role, syms in (("uses", info.imported), ("provides", info.defined)):
                    if all(n in syms for n in ss["all"]):
                        add(ss["alg"], path, "symbol-set:" + "+".join(ss["all"]), role)
    root = ev.root
    for path, rec in ev.files.items():
        full = os.path.join(root, path)
        kind = rec["kind"]
        if kind == "elf":
            data = open(full, "rb").read()
            prov_like = any(re.search(spec["files"], path) for k, spec in rules["providers"].items()
                            if k not in ("libtomcrypt",))
            linked = ev.elfs.get(path)
            links_provider = linked is not None and any(
                re.search(r"libcrypto|libmbedcrypto|libwolfssl|libgcrypt|libnettle|libsodium", n) for n in linked.needed)
            if not prov_like and not links_provider and not base_is_kmod(path):
                emb = [alg for alg, alts in rules["_consts"].items() if any(a in data for a in alts)]
                if len(emb) >= 2:   # >= 2 independent primitives = a crypto implementation, not a lone checksum
                    for alg in emb:
                        add(alg, path, "constant", "uses")
                    out["embedded"][path] = emb
            if str_paths.search(path):
                for m in rules["_str_re"].finditer(data):
                    add(rules["_strings"][m.group(1)], path, "string:" + m.group(1).decode())
                for msg, alg in rules.get("messages", {}).items():
                    if msg.encode() in data:
                        add(alg, path, "message:" + msg)
            if b"-----BEGIN" in data:
                parse_pem_blobs(data, path, as_of, out)
            base = os.path.basename(path)
            if base.endswith(".ko") and base[:-3] in rules["kmods"]:
                km = rules["kmods"][base[:-3]]
                for alg in (km if isinstance(km, list) else [km]):
                    add(alg, path, "kmod", "provides")
            if v2:
                if base.endswith(".ko"):
                    for alg, nm in X.kernel_api_algs(data, kleaves).items():
                        add(alg, path, "kernel-api:" + nm, "provides" if b"alias=crypto-" in data else "uses")
                    for alg, nm in X.kernel_symbol_algs(data, ksyms).items():
                        add(alg, path, "kernel-sym:" + nm, "provides")
                mach = linked.machine if linked is not None else "?"
                endian = linked.endian if linked is not None else "<"
                for alg, spec in imm.items():
                    if X.windowed_constants(data, spec, mach, endian):
                        add(alg, path, "round-constants", "uses")
                for alg, alts in tables.items():
                    if any(a in data for a in alts):
                        add(alg, path, "table", "uses")
                for rx, alg in suite_rx:
                    m = rx.search(data)
                    if m:
                        add(alg, path, "tls-suite:" + m.group(0).decode("latin-1"), "provides")
                if linked is not None and exec_imports & linked.imported:
                    for needle, alg in exec_tools.items():
                        if needle in data:
                            add(alg, path, "exec:" + needle.strip(b"\0").decode(), "uses")
            for oid, alg in rules.get("oid_names", {}).items():
                if oid.encode() in data:
                    add(alg, path, "oid:" + oid, "provides")
            if linked is not None and "crypt" in linked.imported:
                for cs, alg in rules.get("crypt_strings", {}).items():
                    if b"\0" + cs.encode() in data or (b'"' + cs.encode()) in data:
                        add(alg, path, "crypt:" + cs)
        elif kind == "script" and rec["size"] < 1 << 20:
            sc = rules.get("script_ciphers")
            data = open(full, "rb").read()
            if v2 and v2.get("script_for_list_excluded"):
                lines = X.logical_lines(data.decode("latin-1"))
                for rx, alg in rules.get("script_tools", {}).items():
                    r_ = re.compile(rx)
                    if any(not X.in_for_wordlist(ln, m.start()) for ln in lines for m in r_.finditer(ln)):
                        add(alg, path, "script-tool:" + rx)
                for r_, alg in script_rx:
                    m = r_.search(data)
                    if m:
                        add(alg, path, "script-rule:" + m.group(0).decode("latin-1"))
                for tok, ctx, k, alg in ctx_rules:
                    for i, ln in enumerate(lines):
                        if tok.search(ln) and X.near_lines(lines, i, ctx, k):
                            add(alg, path, "script-context:" + ln.strip()[:60])
                            break
            else:
                for rx, alg in rules.get("script_tools", {}).items():
                    if re.search(rx.encode(), data):
                        add(alg, path, "script-tool:" + rx)
            if sc:
                for m in re.finditer(sc["regex"].encode(), data):
                    ciph = (m.group(1) or m.group(2) or b"").decode().lower()
                    for pre, alg in sorted(sc["map"].items(), key=lambda kv: -len(kv[0])):
                        if pre != "_doc" and ciph.startswith(pre):
                            add(alg, path, "script:" + ciph)
                            break
            if b"-----BEGIN" in data:
                parse_pem_blobs(data, path, as_of, out)
        elif kind == "pem" or (rec["size"] < 2 << 20 and path.startswith(("etc/", "www/", "usr/share/", "lib/", "root/"))
                               and kind in ("data", "script")):
            if rec["size"] > 4 << 20:
                continue
            data = open(full, "rb").read()
            if b"-----BEGIN" in data:
                parse_pem_blobs(data, path, as_of, out)
            elif path.endswith((".der", ".crt", ".cer", ".key", ".p8")) or (data[:2] in (b"\x30\x82", b"\x30\x81") and rec["size"] < 16384):
                parse_der(data, path, as_of, out)
    for prov, spec in rules["providers"].items():
        rx = re.compile(spec["files"])
        files = [p for p in ev.files if rx.search(p) and ev.files[p]["kind"] == "elf"]
        if prov == "linux-crypto":
            files = [p for p in files if os.path.basename(p)[:-3] in rules["kmods"]]
        if prov == "libtomcrypt":
            files = [p for p in files if p in out["embedded"]]
        if prov in SYMBOL_PROVIDERS:   # a library that DEFINES the provider API is that provider, whatever its file name
            pres = SYMBOL_PROVIDERS[prov]
            files = sorted(set(files) | {p for p, i in ev.elfs.items()
                                         if any(s.startswith(pres) for s in i.defined)})
        if files:
            ver = None
            for h in ev.versions:
                if h.component == prov and h.version:
                    ver = h.version
            out["providers"][prov] = {"files": files, "version": ver,
                                      "unowned": [f for f in files if ev.files.get(f, {}).get("owner") is None]}
    if v2:
        ko_algs = {}
        for alg, a in out["algorithms"].items():
            for user in a["occ"]:
                if user.endswith(".ko") and user.startswith("lib/modules/"):
                    ko_algs.setdefault(X.ko_name(user), set()).add(alg)
        for path, rec in ev.files.items():
            if path.startswith(tuple(v2["modules_d"]["dirs"])) and rec["size"] < 1 << 16:
                for name in X.modules_d_names(open(os.path.join(root, path), "rb").read()):
                    for alg in sorted(ko_algs.get(name, ())):
                        add(alg, path, "modules.d:" + name, "uses")
    for alg, a in list(out["algorithms"].items()):
        for user, (src, role) in list(a["occ"].items()):
            if alg in rules.get("implies_uses_only", []) and role != "uses":
                continue
            for imp in rules.get("implies", {}).get(alg, []):
                b = out["algorithms"].setdefault(imp, {"occ": {}})
                if user not in b["occ"]:
                    b["occ"][user] = (f"implied-by:{alg}", role)
    for a in out["algorithms"].values():
        a["users"] = sorted(u for u, (s, r) in a["occ"].items() if r == "uses")
        a["providers"] = sorted(u for u, (s, r) in a["occ"].items() if r == "provides")
        a["occ"] = {u: list(v) for u, v in sorted(a["occ"].items())}
    return out


def base_is_kmod(path):
    return path.endswith(".ko")


def _contains(path, needle):
    try:
        return needle in open(path, "rb").read()
    except OSError:
        return False


def to_cyclonedx(cx: dict, rules=None) -> list[dict]:
    """CycloneDX 1.6 cryptographic-asset components."""
    rules = rules or load_rules()
    comps = []
    for name, a in sorted(cx["algorithms"].items()):
        meta = rules["algorithms"].get(name, {})
        comps.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto/algorithm/{name}", "name": name,
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": dict({"primitive": meta.get("primitive", "other")},
                                                             **({"nistQuantumSecurityLevel": 0} if meta.get("quantum_vulnerable") else {}))},
            "evidence": {"occurrences": [{"location": u, "additionalContext": f"{r} ({s})"} for u, (s, r) in list(a["occ"].items())[:20]]},
            "properties": [{"name": "bomcheck:deprecated", "value": str(bool(meta.get("deprecated"))).lower()},
                           {"name": "bomcheck:in-use", "value": str(bool(a["users"])).lower()}]})
    for c in cx["certs"]:
        comps.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto/certificate/{c['fingerprint'][:16]}", "name": c["subject"][:120],
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                "subjectName": c["subject"], "issuerName": c["issuer"], "notValidAfter": c["not_after"],
                "signatureAlgorithmRef": c["sig_hash"], "certificateFormat": "X.509"}},
            "hashes": [{"alg": "SHA-256", "content": c["fingerprint"]}],
            "evidence": {"occurrences": [{"location": c["path"]}]},
            "properties": [{"name": "bomcheck:key", "value": f"{c['key_alg']}-{c['key_bits']}"}]})
    for k in cx["keys"]:
        comps.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto/key/{k['path']}", "name": f"{k['key_alg']} private key",
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": {"type": "private-key", "size": k["key_bits"]}},
            "evidence": {"occurrences": [{"location": k["path"]}]}})
    for p, v in sorted(cx["providers"].items()):
        comps.append({"type": "library", "bom-ref": f"crypto/provider/{p}", "name": p, "version": v["version"],
                      "evidence": {"occurrences": [{"location": f} for f in v["files"][:10]]},
                      "properties": [{"name": "bomcheck:role", "value": "crypto-provider"}]})
    return comps


def check(cx: dict, sbom_bom, declared_cbom=None, trust_store_globs=("etc/ssl/certs/",), rules=None) -> list[Finding]:
    rules = rules or load_rules()
    F: list[Finding] = []
    algs = rules["algorithms"]
    for name, a in sorted(cx["algorithms"].items()):
        meta = algs.get(name, {})
        if meta.get("deprecated") and a["users"]:
            F.append(Finding("CBOM-DEPRECATED-PRIMITIVE", name, f"{name}: {meta.get('why','')}; used by {len(a['users'])} file(s)",
                             evidence=a["users"][:8]))
        if meta.get("quantum_vulnerable") and a["users"]:
            F.append(Finding("CBOM-QUANTUM-VULNERABLE", name, f"{name} is not post-quantum safe", evidence=a["users"][:4]))
    mins = rules["min_key_bits"]
    for c in cx["certs"]:
        in_store = c["path"].startswith(trust_store_globs)
        subj = f"{c['path']}#{c['serial'][:16]}"
        kb = mins.get(c["key_alg"])
        if kb and c["key_bits"] < kb:
            F.append(Finding("CBOM-WEAK-KEY", subj, f"{c['key_alg']}-{c['key_bits']} certificate key ({c['subject'][:60]})", evidence=[c["path"]]))
        if c["expired"]:
            F.append(Finding("CBOM-CERT-EXPIRED", subj, f"expired {c['not_after'][:10]} ({c['subject'][:60]})"
                             + (" in trust store" if in_store else ""), evidence=[c["path"]],
                             severity="medium" if in_store else "high"))
        if c["sig_hash"] in ("md5", "sha1") and not (in_store and c["self_signed"]):
            F.append(Finding("CBOM-CERT-WEAK-SIGNATURE", subj, f"signed with {c['sig_hash']}", evidence=[c["path"]]))
        if c["self_signed"] and not in_store and not c["ca"]:
            F.append(Finding("CBOM-CERT-SELF-SIGNED", subj, f"self-signed leaf certificate {c['subject'][:60]}", evidence=[c["path"]]))
    for k in cx["keys"]:
        F.append(Finding("CBOM-HARDCODED-PRIVATE-KEY", k["path"], f"{k['label']} ({k['key_alg']}-{k['key_bits']}) shipped in image",
                         evidence=[k["path"]], verification="needs-review" if k.get("encrypted_or_unparsed") else "automated"))
        kb = mins.get(k["key_alg"] if k["key_alg"] != "EC" else "EC")
        if kb and 0 < k["key_bits"] < kb:
            F.append(Finding("CBOM-WEAK-KEY", k["path"], f"{k['key_alg']}-{k['key_bits']} private key", evidence=[k["path"]]))
    # cross-BOM: every crypto provider must be an SBOM component with a matching version
    if sbom_bom is not None:
        declared = {c.name: c for c in sbom_bom.components}
        for prov, v in cx["providers"].items():
            names = rules["providers"][prov]["sbom"]
            hit = next((declared[n] for n in names if n in declared), None)
            if hit is None:
                vend = rules["providers"][prov].get("vendored_in")
                F.append(Finding("XBOM-CRYPTO-LIB-UNDECLARED", prov,
                                 f"crypto provider {prov} (in {', '.join(v['files'][:3])}) has no SBOM component"
                                 + (f"; vendored inside {vend}" if vend else ""), evidence=v["files"][:5]))
            if prov in SYMBOL_PROVIDERS and v.get("unowned"):
                for f in v["unowned"]:
                    F.append(Finding("XBOM-CRYPTO-LIB-UNDECLARED", f, f"{f} implements the {prov} API but belongs to no package "
                                     f"(a second, undeclared copy of {prov})", evidence=[f]))
            if hit is not None and v["version"] and hit.version and not upstream(hit.version).startswith(v["version"]) \
                    and not v["version"].startswith(upstream(hit.version)):
                F.append(Finding("XBOM-CRYPTO-LIB-VERSION", prov, f"SBOM {hit.name} {hit.version} vs provider evidence {v['version']}",
                                 evidence=v["files"][:3]))
    if declared_cbom is not None:
        F += compare_declared(cx, declared_cbom)
    return F


def compare_declared(cx: dict, declared) -> list[Finding]:
    F = []
    dec = [c for c in declared.components if c.ctype == "cryptographic-asset"]
    d_algs = {c.name for c in dec if (c.crypto or {}).get("assetType") == "algorithm"}
    d_certs = {}
    for c in dec:
        if (c.crypto or {}).get("assetType") == "certificate":
            fp = c.hashes.get("SHA256")
            d_certs[fp or c.name] = c
    d_keys = [c for c in dec if (c.crypto or {}).get("assetType") == "related-crypto-material"]
    for a in sorted(set(cx["algorithms"]) - d_algs):
        F.append(Finding("CBOM-UNDECLARED-ASSET", f"algorithm:{a}", f"{a} used by {cx['algorithms'][a]['users'][:3]} not in CBOM"))
    for a in sorted(d_algs - set(cx["algorithms"])):
        F.append(Finding("CBOM-PHANTOM-ASSET", f"algorithm:{a}", f"CBOM declares {a}; no evidence found"))
    ev_fps = {c["fingerprint"]: c for c in cx["certs"]}
    for fp, c in ev_fps.items():
        if fp not in d_certs:
            F.append(Finding("CBOM-UNDECLARED-ASSET", f"certificate:{fp[:16]}", f"certificate {c['subject'][:60]} at {c['path']} not in CBOM"))
        else:
            dc = d_certs[fp].crypto.get("certificateProperties", {})
            if dc.get("notValidAfter") and dc["notValidAfter"][:10] != c["not_after"][:10]:
                F.append(Finding("CBOM-ASSET-MISMATCH", f"certificate:{fp[:16]}", f"notValidAfter declared {dc['notValidAfter'][:10]} vs {c['not_after'][:10]}"))
            dk = next((p.get("value") for p in d_certs[fp].raw.get("properties", []) if p.get("name") == "bomcheck:key"), None)
            if dk and dk != f"{c['key_alg']}-{c['key_bits']}":
                F.append(Finding("CBOM-ASSET-MISMATCH", f"certificate:{fp[:16]}", f"key declared {dk} vs {c['key_alg']}-{c['key_bits']}"))
    for fp in set(d_certs) - set(ev_fps):
        F.append(Finding("CBOM-PHANTOM-ASSET", f"certificate:{(fp or '')[:16]}", "declared certificate not found in image"))
    dk_sizes = sorted((k.crypto.get("relatedCryptoMaterialProperties", {}).get("size") or 0) for k in d_keys)
    ek_sizes = sorted(k["key_bits"] for k in cx["keys"])
    if len(cx["keys"]) > len(d_keys):
        F.append(Finding("CBOM-UNDECLARED-ASSET", "private-keys", f"{len(cx['keys'])} private keys found, {len(d_keys)} declared"))
    elif len(d_keys) == len(cx["keys"]) and dk_sizes != ek_sizes:
        F.append(Finding("CBOM-ASSET-MISMATCH", "private-keys", f"declared sizes {dk_sizes} vs found {ek_sizes}"))
    return F
