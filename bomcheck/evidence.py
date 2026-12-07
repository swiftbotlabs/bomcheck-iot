"""Device-level evidence from an unpacked firmware root file system:
package-manager databases (opkg, apk v2/v3, dpkg), file ownership and
integrity, ELF linkage, binary version signatures, kernel version, and
candidate crypto / AI artefacts (handed to cbom.py and aibom.py)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field

from . import elf as elfmod

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = os.path.join(HERE, "rules")


@dataclass
class Pkg:
    name: str
    version: str
    canonical: str            # name with ABI suffix removed (matches SBOM naming)
    license: str | None = None
    cpe: str | None = None
    source: str | None = None
    arch: str | None = None
    depends: list = field(default_factory=list)
    license_files: list = field(default_factory=list)
    files: list = field(default_factory=list)
    file_sha1: dict = field(default_factory=dict)   # path -> sha1 hex (apk)
    db: str = ""


@dataclass
class VersionHit:
    component: str
    version: str | None
    path: str
    how: str


@dataclass
class Evidence:
    root: str
    pkgdb: str | None = None
    packages: dict = field(default_factory=dict)
    kernel: str | None = None
    files: dict = field(default_factory=dict)          # path -> {size, owner, kind}
    elfs: dict = field(default_factory=dict)           # path -> ElfInfo
    versions: list = field(default_factory=list)       # VersionHit
    unowned: list = field(default_factory=list)
    integrity: dict = field(default_factory=dict)      # checked, mismatched[], missing[]
    os_release: dict = field(default_factory=dict)
    stats: dict = field(default_factory=dict)


def _kv_blocks(text: str):
    cur: dict = {}
    last = None
    for line in text.splitlines():
        if not line.strip():
            if cur:
                yield cur
            cur, last = {}, None
            continue
        if line[0] in " \t" and last:
            cur[last] += "\n" + line.strip()
            continue
        if ": " in line or line.endswith(":"):
            k, _, v = line.partition(":")
            cur[k.strip()] = v.strip()
            last = k.strip()
    if cur:
        yield cur


PKGDB_PATHS = re.compile(r"^(usr/lib/opkg/|lib/opkg/|lib/apk/db/|etc/apk/(world|arch)$|var/lib/dpkg/)")
ABI_RE = re.compile(r"^(.*?)(\d+(?:\.\d+)*)$")


def canonical_name(name: str, provides: list, abi: str | None) -> str:
    if abi and name.endswith(abi):
        base = name[: -len(abi)]
        if base in provides or not provides:
            return base
    for p in provides:
        if p and name.startswith(p) and name[len(p):].replace(".", "").isdigit():
            return p
    return name


def _deps(s: str | None):
    out = []
    for d in (s or "").replace("\n", " ").split(","):
        d = d.strip().split(" ")[0]
        if d:
            out.append(d)
    return out


def _read_opkg(root: str, ev: Evidence):
    info = None
    for cand in ("usr/lib/opkg/info", "lib/opkg/info", "var/lib/opkg/info"):
        if os.path.isdir(os.path.join(root, cand)):
            info = os.path.join(root, cand)
            break
    if not info:
        return False
    ev.pkgdb = "opkg"
    for fn in sorted(os.listdir(info)):
        if not fn.endswith(".control"):
            continue
        d = next(_kv_blocks(open(os.path.join(info, fn), errors="replace").read()), {})
        name = d.get("Package") or fn[:-8]
        provides = [p.strip().split(" ")[0].split("=")[0] for p in d.get("Provides", "").split(",") if p.strip()]
        pk = Pkg(name=name, version=d.get("Version", ""), canonical=canonical_name(name, provides, d.get("ABIVersion")),
                 license=d.get("License"), cpe=d.get("CPE-ID"), source=d.get("Source"), arch=d.get("Architecture"),
                 depends=_deps(d.get("Depends")), license_files=(d.get("LicenseFiles") or "").split(), db="opkg")
        lst = os.path.join(info, name + ".list")
        if os.path.exists(lst):
            pk.files = [l.strip().lstrip("/") for l in open(lst, errors="replace") if l.strip()]
        ev.packages[name] = pk
    return True


def _read_apk(root: str, ev: Evidence):
    p = os.path.join(root, "lib/apk/db/installed")
    if not os.path.exists(p):
        return False
    ev.pkgdb = "apk"
    for blk in open(p, errors="replace").read().split("\n\n"):
        cur: dict = {"F": [], "files": [], "sha1": {}}
        d = ""
        last_file = None
        for line in blk.splitlines():
            if len(line) < 2 or line[1] != ":":
                continue
            k, v = line[0], line[2:]
            if k == "F":
                d = v
            elif k == "R":
                last_file = f"{d}/{v}" if d else v
                cur["files"].append(last_file)
            elif k == "Z" and last_file and v.startswith("Q1"):
                try:
                    cur["sha1"][last_file] = base64.b64decode(v[2:]).hex()
                except Exception:  # noqa: BLE001
                    pass
            else:
                cur.setdefault(k, v)
        if "P" not in cur:
            continue
        provides = [x.split("=")[0] for x in cur.get("p", "").split()]
        name = cur["P"]
        m = re.match(r"^(.*?)(\d+)$", name)
        abi = m.group(2) if m and m.group(1) in provides else None
        ev.packages[name] = Pkg(name=name, version=cur.get("V", ""), canonical=canonical_name(name, provides, abi),
                                license=cur.get("L"), source=cur.get("o"), arch=cur.get("A"),
                                depends=[x.split("=")[0].split(">")[0].split("<")[0] for x in cur.get("D", "").split()],
                                files=cur["files"], file_sha1=cur["sha1"], db="apk")
    return True


def _read_dpkg(root: str, ev: Evidence):
    p = os.path.join(root, "var/lib/dpkg/status")
    if not os.path.exists(p):
        return False
    ev.pkgdb = "dpkg"
    for d in _kv_blocks(open(p, errors="replace").read()):
        if "Package" not in d or "installed" not in d.get("Status", "installed"):
            continue
        name = d["Package"]
        pk = Pkg(name=name, version=d.get("Version", ""), canonical=name, source=d.get("Source"),
                 arch=d.get("Architecture"), depends=_deps(d.get("Depends")), db="dpkg")
        lst = os.path.join(root, "var/lib/dpkg/info", name + ".list")
        if os.path.exists(lst):
            pk.files = [l.strip().lstrip("/") for l in open(lst) if l.strip() and l.strip() != "/."]
        ev.packages[name] = pk
    return True


def load_signatures():
    sigs = json.load(open(os.path.join(RULES, "signatures.json")))["signatures"]
    for s in sigs:
        s["_path"] = re.compile(s["path"])
        if "regex" in s:
            s["_re"] = re.compile(s["regex"].encode("latin-1"))
        if "fromname" in s:
            s["_fn"] = re.compile(s["fromname"])
        if "dirname" in s:
            s["_dn"] = re.compile(s["dirname"])
    return sigs


def classify(rel: str, head: bytes) -> str:
    if elfmod.is_elf(head):
        return "elf"
    if head.startswith(b"-----BEGIN") or b"-----BEGIN " in head[:64]:
        return "pem"
    if rel.endswith((".crt", ".pem", ".der", ".cer", ".key")):
        return "pem"
    if head[4:8] == b"TFL3" or rel.endswith((".tflite", ".onnx", ".gguf", ".safetensors", ".rknn", ".pt", ".pth",
                                             ".bin.model", ".param", ".hef", ".kmodel", ".mnn", ".nb", ".xml.model")):
        return "model"
    if head[:4] == b"GGUF":
        return "model"
    if head[:2] == b"#!" or rel.endswith((".sh", ".uc", ".lua", ".py")) or "/etc/init.d/" in "/" + rel:
        return "script"
    return "data"


def collect(root: str, hash_kinds=("elf", "pem", "model"), check_integrity: bool = True) -> Evidence:
    ev = Evidence(root=os.path.abspath(root))
    _read_opkg(root, ev) or _read_apk(root, ev) or _read_dpkg(root, ev)
    owner = {}
    for pk in ev.packages.values():
        for f in pk.files:
            owner[f] = pk.name
    osr = os.path.join(root, "etc/os-release")
    if os.path.exists(osr):
        for line in open(osr, errors="replace"):
            if "=" in line:
                k, v = line.strip().split("=", 1)
                ev.os_release[k] = v.strip('"')
    sigs = load_signatures()
    mods = os.path.join(root, "lib/modules")
    if os.path.isdir(mods):
        vs = sorted(x for x in os.listdir(mods) if re.match(r"\d+\.\d+", x))
        if vs:
            ev.kernel = vs[-1]
            ev.versions.append(VersionHit("linux", vs[-1], "lib/modules/" + vs[-1], "dirname"))
    checked, mism, missing = 0, [], []
    n_files = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if not os.path.islink(os.path.join(dp, d))]
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            n_files += 1
            with open(full, "rb") as f:
                data = f.read() if st.st_size < 64 << 20 else f.read(1 << 20)
            kind = classify(rel, data[:64])
            rec = {"size": st.st_size, "owner": owner.get(rel), "kind": kind}
            if hash_kinds is None or kind in hash_kinds:
                rec["sha256"] = hashlib.sha256(data).hexdigest()
            ev.files[rel] = rec
            if rel not in owner and not PKGDB_PATHS.match(rel):
                ev.unowned.append(rel)
            pk = ev.packages.get(owner.get(rel, ""))
            if check_integrity and pk and rel in pk.file_sha1:
                checked += 1
                want = pk.file_sha1[rel]
                # apk v2: SHA-1; apk v3 writes SHA-256 truncated to 160 bits in the v2-format db
                if want not in (hashlib.sha1(data).hexdigest(), hashlib.sha256(data).hexdigest()[:40]):
                    mism.append(rel)
            if kind == "elf":
                info = elfmod.parse(data)
                if info:
                    ev.elfs[rel] = info
            for s in sigs:
                if not s["_path"].search(rel):
                    continue
                v = None
                if "_fn" in s:
                    m = s["_fn"].search(fn)
                    v = m.group(1) if m else None
                    how = "filename"
                elif "_re" in s and kind == "elf":
                    m = s["_re"].search(data)
                    how = "binary-string"
                    if m and m.re.groups:
                        v = m.group(1).decode("latin-1")
                    elif m:
                        ev.versions.append(VersionHit(s["component"], None, rel, "presence"))
                else:
                    continue
                if v:
                    ev.versions.append(VersionHit(s["component"], v, rel, how))
    for pk in ev.packages.values():
        for f in pk.file_sha1:
            if f not in ev.files and not os.path.lexists(os.path.join(root, f)):
                missing.append(f)
    ev.integrity = {"checked": checked, "mismatched": mism, "missing": missing}
    ev.stats = {"files": n_files, "elf": len(ev.elfs), "packages": len(ev.packages), "unowned": len(ev.unowned)}
    return ev
