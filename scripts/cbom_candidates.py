#!/usr/bin/env python3
"""Candidate (algorithm, file) pairs for manual CBOM labelling, following the protocol in the held-out label files:
union of bomcheck and crypto-grep pairs on the 8 shared primitives, PLUS an independent recall search that relies on
neither method: dynamic symbols of every ELF, loose case-insensitive strings over every file, MD5/SHA-1/DES constant
tables in every ELF, ELFs linking TLS/crypto libraries, kernel module names and aliases, wireless/cipher scripts.
Read-only: never executes anything from the tree.  usage: candidates.py ROOTFS OUT.json"""
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import baselines  # noqa: E402
from bomcheck import cbom, evidence  # noqa: E402

PRIMS = ["MD5", "SHA-1", "DES", "3DES", "RC4", "DSA", "TKIP", "WEP"]
LOOSE = {
    "MD5": rb"(?i)md5",
    "SHA-1": rb"(?i)sha-?1(?![0-9])",
    "DES": rb"(?i)(?<![a-z])des(?![a-z])|des[-_]?(?:cbc|ecb|encrypt|decrypt|setkey|set_key|crypt)",
    "3DES": rb"(?i)3des|des3|des[-_]?ede|desede|triple[-_ ]?des",
    "RC4": rb"(?i)rc4|arc4|arcfour",
    "DSA": rb"(?i)(?<![a-z])dsa(?![a-z])|ssh-dss",
    "TKIP": rb"(?i)tkip",
    "WEP": rb"(?i)(?<![a-z])wep",
}
STR = re.compile(rb"[\x20-\x7e]{3,}")
TABLES = {"MD5": ["d76aa478", "e8c7b756", "242070db", "c1bdceee"], "SHA-1": ["5a827999", "6ed9eba1", "8f1bbcdc", "ca62c1d6"]}
DES_SBOX = bytes.fromhex("0e040d01020f0b08030a060c05090007")
DES_SP = bytes.fromhex("01010400000000000001000001010404")
CRYPTO_LIBS = re.compile(r"libmbedcrypto|libmbedtls|libmbedx509|libustream|libcrypto|libssl|libwolfssl|libgcrypt|libnettle")


def main(root, out):
    ev = evidence.collect(root)
    cx = cbom.discover(ev)
    C = {}

    def add(alg, path, src, ctx=None):
        e = C.setdefault(f"{alg}|{path}", {"src": [], "ctx": []})
        if src not in e["src"]:
            e["src"].append(src)
        if ctx and len(e["ctx"]) < 6 and ctx not in e["ctx"]:
            e["ctx"].append(ctx)

    for a, v in cx["algorithms"].items():
        for u in v["users"] + v["providers"]:
            if a in PRIMS or (a in ("Blowfish", "ssh-rsa (SHA-1 sig)", "HMAC-SHA1", "DH-group14-SHA1", "DH-group1", "HMAC-MD5")):
                add(a, u, "bomcheck", str(v["occ"].get(u)))
    for g in baselines.crypto_grep(None, root, ev):
        for e in g.evidence:
            add(g.subject, e, "crypto-grep")
    # crypto-grep caps evidence at 50 files per primitive; the uncapped keyword list is part of the recall search
    rx = {k: re.compile(v) for k, v in baselines.WEAK.items()}
    loose = {k: re.compile(v) for k, v in LOOSE.items()}
    for path, rec in ev.files.items():
        if rec["size"] > 8 << 20:
            continue
        data = open(os.path.join(root, path), "rb").read()
        for k, r in rx.items():
            if r.search(data):
                add(k, path, "keyword-uncapped")
        for k, r in loose.items():
            if r.search(data):
                hits = [m.group(0).decode("latin-1")[:120] for m in STR.finditer(data) if r.search(m.group(0))]
                if hits:
                    add(k, path, "loose-string", " | ".join(hits[:5]))
        if rec["kind"] == "elf":
            for a, ws in TABLES.items():
                n = sum(1 for w in ws if bytes.fromhex(w) in data or bytes.fromhex(w)[::-1] in data)
                if n >= 3:
                    add(a, path, f"const-table:{n}")
            if DES_SBOX in data or DES_SP in data or DES_SP[::-1] in data:
                add("DES", path, "const-table:des")
            info = ev.elfs.get(path)
            if info:
                for role, syms in (("imp", info.imported), ("def", info.defined)):
                    for s in syms:
                        for k, r in loose.items():
                            if r.search(s.encode()):
                                add(k, path, "dynsym", f"{role}:{s}")
                if any(CRYPTO_LIBS.search(n) for n in info.needed):
                    C.setdefault("_links_crypto", []).append(path)
        if path.endswith(".ko"):
            mi = [m.group(0).decode() for m in re.finditer(rb"(?:alias|name|depends)=[\x21-\x7e]+", data)]
            for k, r in loose.items():
                for s in mi:
                    if r.search(s.encode()):
                        add(k, path, "kmod-modinfo", s)
                if r.search(os.path.basename(path).encode()):
                    add(k, path, "kmod-name")
        if re.search(r"(^|/)(lib/netifd|lib/wifi|usr/share/ucode/wifi|usr/share/hostap|sbin/wifi|etc/modules\.d)", path):
            for k, r in loose.items():
                if r.search(data):
                    add(k, path, "wireless/modules script")
    json.dump(C, open(out, "w"), indent=1, sort_keys=True)
    n = {k: v for k, v in C.items() if not k.startswith("_")}
    print(root, "candidates", len(n), "by alg", {a: sum(k.startswith(a + "|") for k in n) for a in PRIMS})


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
