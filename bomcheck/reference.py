"""Authenticated publisher reference for OpenWrt images (independent of the device's own package database).

Chain of trust, every link checked before use:
  pinned usign key (bomcheck/rules/keys/, copied from OpenWrt's keyring repository)
    -> Ed25519 signature on targets/<target>/sha256sums
      -> profiles.json, the target manifest, packages/Packages and kmods/<kver>/Packages (by SHA-256)
    -> Ed25519 signature on each shared feed index packages/<arch>/<feed>/Packages
  each package archive (.ipk) -> its SHA256sum in an authenticated index
  each file in the image -> SHA-256 of the same path in an authenticated package.

What this gives: a byte-level inventory of the image (which package, at which version, each file belongs to), and the
files that differ from or are absent from the publisher's packages. What it does not give: shared feed indexes are
updated during a release's life, so a feed package can have moved on since the image was built ("reference drift");
such packages are matched by path only and reported as unverifiable, never as tampered.

apk-based releases (25.12+) are covered at the index level only (signed sha256sums -> profiles.json + manifest);
their package archives are not parsed here.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import re
import tarfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
KEYS = os.path.join(HERE, "rules", "keys")
BASES = ["https://downloads.openwrt.org/releases", "https://archive.openwrt.org/releases"]
UA = {"User-Agent": "bomcheck-iot-reference/0.2"}
FEEDS = ["base", "luci", "packages", "routing", "telephony"]
# build timestamps embedded in binaries (e.g. "BusyBox v1.36.1 (2026-07-21 10:00:00 UTC)") change on every rebuild of
# the same source; they are masked before a second comparison so a rebuild is not reported as tampering
BUILD_DATE = re.compile(rb"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?(?: UTC)?")


def masked_sha256(data: bytes) -> str | None:
    """SHA-256 after masking build timestamps, or None when the file contains none."""
    m = BUILD_DATE.sub(lambda x: b"0" * len(x.group(0)), data)
    return hashlib.sha256(m).hexdigest() if m != data else None


class RefError(Exception):
    pass


def _b64_tail(text: bytes) -> bytes:
    lines = [l for l in text.decode("ascii", "replace").splitlines() if l.strip() and not l.startswith("untrusted comment")]
    return base64.b64decode(lines[-1])


def load_keys(path=KEYS):
    keys = {}
    for fn in sorted(os.listdir(path)):
        raw = _b64_tail(open(os.path.join(path, fn), "rb").read())
        if raw[:2] == b"Ed" and len(raw) == 42:
            keys[raw[2:10].hex()] = raw[10:]
    return keys


def usign_verify(data: bytes, sig_text: bytes, keys: dict) -> str:
    """Verify an OpenWrt usign signature; returns the key id or raises RefError."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    raw = _b64_tail(sig_text)
    if raw[:2] != b"Ed" or len(raw) != 74:
        raise RefError("malformed usign signature")
    kid = raw[2:10].hex()
    if kid not in keys:
        raise RefError(f"signature by key {kid}, which is not pinned")
    try:
        Ed25519PublicKey.from_public_bytes(keys[kid]).verify(raw[10:], data)
    except InvalidSignature as e:
        raise RefError(f"bad signature (key {kid})") from e
    return kid


def parse_index(text: str) -> dict:
    out = {}
    for blk in text.split("\n\n"):
        d = {}
        for line in blk.splitlines():
            if ": " in line and not line.startswith(" "):
                k, _, v = line.partition(": ")
                d[k] = v
        if "Package" in d:
            out[d["Package"]] = d
    return out


def _members(b: bytes) -> dict:
    """Regular members of an .ipk's outer container (tar.gz, or Debian-style ar)."""
    if b[:8] == b"!<arch>\n":
        i, out = 8, {}
        while i + 60 <= len(b):
            name = b[i:i + 16].decode().strip().rstrip("/")
            size = int(b[i + 48:i + 58].decode().strip())
            out[name] = b[i + 60:i + 60 + size]
            i += 60 + size + (size & 1)
        return out
    out = {}
    with tarfile.open(fileobj=io.BytesIO(b), mode="r:*") as t:
        for m in t.getmembers():
            if m.isfile():
                out[m.name.lstrip("./")] = t.extractfile(m).read()
    return out


def ipk_member(blob: bytes, path: str) -> bytes | None:
    """Content of one file of the package's data archive."""
    outer = _members(blob)
    data = outer.get("data.tar.gz") or outer.get("data.tar.xz") or outer.get("data.tar.zst")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
        for m in t.getmembers():
            if m.name.lstrip("./") == path and m.isfile():
                return t.extractfile(m).read()
    return None


def ipk_files(blob: bytes):
    """-> ({path: sha256}, {path: link target}, [conffiles], {path: masked sha256}) from an .ipk held in memory."""
    outer = _members(blob)
    data = outer.get("data.tar.gz") or outer.get("data.tar.xz") or outer.get("data.tar.zst")
    ctrl = outer.get("control.tar.gz")
    if data is None:
        raise RefError("no data archive in package")
    files, links, conf, masked = {}, {}, [], {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
        for m in t.getmembers():
            p = m.name.lstrip("./")
            if m.isfile():
                b = t.extractfile(m).read()
                files[p] = hashlib.sha256(b).hexdigest()
                ms = masked_sha256(b)
                if ms:
                    masked[p] = ms
            elif m.issym():
                links[p] = m.linkname
    if ctrl:
        with tarfile.open(fileobj=io.BytesIO(ctrl), mode="r:*") as t:
            for m in t.getmembers():
                if m.name.lstrip("./") == "conffiles" and m.isfile():
                    conf = [l.strip().lstrip("/") for l in t.extractfile(m).read().decode(errors="replace").splitlines() if l.strip()]
    return files, links, conf, masked


class Reference:
    """Authenticated reference for one OpenWrt release and target."""

    def __init__(self, release: str, target: str, cache: str, base: str | None = None, offline: bool = False):
        self.release, self.target = release, target
        self.cache = cache
        self.offline = offline
        self.base = base
        self.keys = load_keys()
        self.log = []            # what was authenticated, by which key
        self.index = {}          # package -> index record (+ _url, _src)
        self.sums = {}
        self.profiles = {}
        self.manifest = {}
        self.apk = False

    # --- transport -------------------------------------------------------------
    def _get(self, url: str, required=True) -> bytes | None:
        key = re.sub(r"^https?://", "", url)
        path = os.path.join(self.cache, key)
        if os.path.exists(path):
            return open(path, "rb").read()
        if self.offline:
            if required:
                raise RefError(f"offline and not cached: {url}")
            return None
        err = None
        for i in range(4):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
                    data = r.read()
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path + ".part", "wb") as f:
                    f.write(data)
                os.replace(path + ".part", path)
                return data
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    if required:
                        raise RefError(f"404 {url}") from e
                    return None
                err = e
            except Exception as e:  # noqa: BLE001
                err = e
            time.sleep(2 * (i + 1))
        raise RefError(f"fetch failed {url}: {err}")

    def _root(self):
        if self.base:
            return self.base.rstrip("/")
        for b in BASES:
            try:
                self._get(f"{b}/{self.release}/targets/{self.target}/sha256sums.sig")
                return b
            except RefError:
                continue
        raise RefError(f"release {self.release} target {self.target} not found")

    # --- load and authenticate ---------------------------------------------------
    def load(self):
        root = self._root()
        self.base = root
        tu = f"{root}/{self.release}/targets/{self.target}"
        sums = self._get(f"{tu}/sha256sums")
        kid = usign_verify(sums, self._get(f"{tu}/sha256sums.sig"), self.keys)
        self.log.append(f"targets/{self.target}/sha256sums: signature OK (key {kid})")
        for line in sums.decode().splitlines():
            h, _, name = line.partition(" ")
            self.sums[name.lstrip("*")] = h

        def pinned(rel):
            data = self._get(f"{tu}/{rel}")
            if hashlib.sha256(data).hexdigest() != self.sums.get(rel):
                raise RefError(f"{rel}: SHA-256 does not match the signed sha256sums")
            return data
        self.profiles = json.loads(pinned("profiles.json"))
        self.log.append("profiles.json: pinned by sha256sums")
        stem = f"openwrt-{self.release}-{self.target.replace('/', '-')}"
        man = f"{stem}.manifest"
        if man in self.sums:
            for line in pinned(man).decode().splitlines():
                n, _, v = line.partition(" - ")
                if n:
                    self.manifest[n.strip()] = v.strip()
        self.apk = any(k.endswith(".apk") for k in self.sums)
        if self.apk:
            self.log.append("apk release: package archives not parsed (index level only)")
            return self
        idx = [k for k in self.sums if k.endswith("/Packages") and (k.startswith("packages/") or k.startswith("kmods/"))]
        for rel in sorted(idx):
            d = os.path.dirname(rel)
            for n, rec in parse_index(pinned(rel).decode(errors="replace")).items():
                rec["_url"] = f"{tu}/{d}/{rec['Filename']}"
                rec["_src"] = f"targets/{self.target}/{rel}"
                self.index[n] = rec
        if idx:
            self.log.append(f"{len(idx)} target package indexes: pinned by sha256sums")
        else:   # 23.05 and older: the target index (kmods included) carries its own signature
            data = self._get(f"{tu}/packages/Packages")
            k3 = usign_verify(data, self._get(f"{tu}/packages/Packages.sig"), self.keys)
            for n, rec in parse_index(data.decode(errors="replace")).items():
                rec["_url"] = f"{tu}/packages/{rec['Filename']}"
                rec["_src"] = f"targets/{self.target}/packages/Packages"
                self.index[n] = rec
            self.log.append(f"targets/{self.target}/packages/Packages: signature OK (key {k3})")
        arch = self.profiles.get("arch_packages")
        for feed in FEEDS:
            fu = f"{root}/{self.release}/packages/{arch}/{feed}"
            data = self._get(f"{fu}/Packages", required=False)
            sig = self._get(f"{fu}/Packages.sig", required=False)
            if data is None or sig is None:
                continue
            k2 = usign_verify(data, sig, self.keys)
            self.log.append(f"packages/{arch}/{feed}/Packages: signature OK (key {k2})")
            for n, rec in parse_index(data.decode(errors="replace")).items():
                if n in self.index:
                    continue
                rec["_url"] = f"{fu}/{rec['Filename']}"
                rec["_src"] = f"packages/{arch}/{feed}"
                self.index[n] = rec
        return self

    def device_recipe(self, profile: str | None):
        """Packages the publisher's build recipe puts in the image of `profile` (target defaults + device list)."""
        pk = set(self.profiles.get("default_packages", []))
        dev = self.profiles.get("profiles", {}).get(profile or "", {})
        for p in dev.get("device_packages", []):
            if p.startswith("-"):
                pk.discard(p[1:])
            else:
                pk.add(p)
        return pk

    def package_files(self, name: str):
        """Authenticated file list of one package: {'version', 'files': {path: sha256}, 'links', 'conffiles'}."""
        rec = self.index.get(name)
        if not rec:
            return None
        cpath = os.path.join(self.cache, "files", rec["SHA256sum"] + ".json")
        if os.path.exists(cpath):
            out = json.load(open(cpath))
            if "masked" in out:
                return out
        blob = self._get(rec["_url"])
        if hashlib.sha256(blob).hexdigest() != rec["SHA256sum"]:
            raise RefError(f"{name}: archive SHA-256 does not match its signed index")
        files, links, conf, masked = ipk_files(blob)
        out = {"package": name, "version": rec.get("Version", ""), "src": rec["_src"], "files": files, "links": links,
               "conffiles": conf, "masked": masked}
        os.makedirs(os.path.dirname(cpath), exist_ok=True)
        json.dump(out, open(cpath, "w"))
        return out


def resolve(names, ref: Reference):
    """Package names as declared or installed -> index names (handles ABI suffixes like libubox20240329)."""
    by_base = {}
    for n, rec in ref.index.items():
        abi = rec.get("ABIVersion", "")
        base = n[: -len(abi)] if abi and n.endswith(abi) else n
        by_base.setdefault(base, n)
        for p in rec.get("Provides", "").split(","):
            p = p.strip().split(" ")[0].split("=")[0]
            if p:
                by_base.setdefault(p, n)
    out = {}
    for n in names:
        if n in ref.index:
            out[n] = n
        elif n in by_base:
            out[n] = by_base[n]
    return out


def from_image(root: str):
    """(release, target) recorded in the image itself; only used to pick which reference to fetch."""
    d = {}
    p = os.path.join(root, "etc/openwrt_release")
    if os.path.exists(p):
        for line in open(p, errors="replace"):
            if "=" in line:
                k, v = line.strip().split("=", 1)
                d[k] = v.strip("'\"")
    return d.get("DISTRIB_RELEASE"), d.get("DISTRIB_TARGET")
