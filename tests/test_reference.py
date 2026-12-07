"""Reference layer: usign signature checks (positive and negative controls), package parsing, rebuild masking,
and the byte-level inventory replacing a lying package database."""
import base64
import hashlib
import io
import os
import tarfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bomcheck import evidence, reference, refcheck, sbomcheck
from bomcheck.bom import Bom, Component


def _usign_pair():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    kid = os.urandom(8)
    pub = b"untrusted comment: test key\n" + base64.b64encode(b"Ed" + kid + pk) + b"\n"
    return sk, kid, pub


def _sign(sk, kid, data):
    return b"untrusted comment: sig\n" + base64.b64encode(b"Ed" + kid + sk.sign(data)) + b"\n"


def test_usign_accepts_pinned_key_and_rejects_tampering(tmp_path):
    sk, kid, pub = _usign_pair()
    (tmp_path / kid.hex()).write_bytes(pub)
    keys = reference.load_keys(str(tmp_path))
    data = b"abc *file\n"
    assert reference.usign_verify(data, _sign(sk, kid, data), keys) == kid.hex()
    with pytest.raises(reference.RefError):                       # one byte changed
        reference.usign_verify(data + b"x", _sign(sk, kid, data), keys)
    sk2, kid2, _ = _usign_pair()
    with pytest.raises(reference.RefError):                       # signed by a key that is not pinned
        reference.usign_verify(data, _sign(sk2, kid2, data), keys)


def test_pinned_openwrt_keys_load():
    keys = reference.load_keys()
    assert "d310c6f2833e97f7" in keys and len(keys["d310c6f2833e97f7"]) == 32


def _tgz(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for name, data in members.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return b.getvalue()


def _ipk(files, conffiles=()):
    data = _tgz({"./" + k: v for k, v in files.items()})
    ctrl = _tgz({"./control": b"Package: x\n", "./conffiles": "".join("/" + c + "\n" for c in conffiles).encode()})
    return _tgz({"./debian-binary": b"2.0\n", "./data.tar.gz": data, "./control.tar.gz": ctrl})


def test_ipk_parsing_and_build_date_mask():
    bin1 = b"\x7fELF" + b"BusyBox v1.36.1 (2026-07-21 10:00:00 UTC)" + b"\0" * 32
    ipk = _ipk({"bin/busybox": bin1, "etc/syslog.conf": b"x"}, conffiles=["etc/syslog.conf"])
    files, links, conf, masked = reference.ipk_files(ipk)
    assert files["bin/busybox"] == hashlib.sha256(bin1).hexdigest()
    assert conf == ["etc/syslog.conf"]
    rebuilt = bin1.replace(b"2026-07-21 10:00:00", b"2026-09-02 08:13:44")
    assert hashlib.sha256(rebuilt).hexdigest() != files["bin/busybox"]
    assert reference.masked_sha256(rebuilt) == masked["bin/busybox"]          # a rebuild is not a change
    patched = bytearray(rebuilt)
    patched[-1] ^= 1
    assert reference.masked_sha256(bytes(patched)) != masked["bin/busybox"]  # a real change still differs
    assert reference.ipk_member(ipk, "bin/busybox") == bin1


class FakeRef:
    """Minimal stand-in for reference.Reference: one frozen target package with one executable."""

    def __init__(self, content):
        self.release, self.target, self.log, self.manifest, self.profiles = "24.10.8", "t/s", [], {}, {}
        self.sums = {}
        self.index = {"tool": {"Package": "tool", "Version": "1.0-r1", "_src": "targets/t/s/packages/Packages"}}
        self.files = {"package": "tool", "version": "1.0-r1", "src": "targets/t/s/packages/Packages", "links": {},
                      "files": {"usr/bin/tool": hashlib.sha256(content).hexdigest()}, "conffiles": [], "masked": {}}

    def package_files(self, n):
        return self.files if n == "tool" else None

    def device_recipe(self, profile):
        return {"tool"}


def _tree(tmp_path, content, db=True):
    r = tmp_path / "root"
    (r / "usr/bin").mkdir(parents=True)
    (r / "usr/bin/tool").write_bytes(content)
    if db:
        info = r / "usr/lib/opkg/info"
        info.mkdir(parents=True)
        (info / "tool.control").write_text("Package: tool\nVersion: 1.0-r1\n")
        (info / "tool.list").write_text("/usr/bin/tool\n")
    return str(r)


def _bom(names):
    return Bom(fmt="CycloneDX", spec_version="1.6", components=[Component(name=n, version="1.0-r1") for n in names])


def test_reference_inventory_ignores_a_stripped_database(tmp_path):
    content = b"\x7fELF" + os.urandom(256)
    root = _tree(tmp_path, content, db=False)            # package database removed
    ev = evidence.collect(root, hash_kinds=None)
    assert not ev.packages
    refcheck.apply(ev, FakeRef(content), [], profile="p")
    assert "tool" in ev.packages and ev.packages["tool"].version == "1.0-r1"
    F = sbomcheck.check(_bom([]), ev, schema=False)      # SBOM that leaves the tool out
    assert any(f.cls == "SBOM-MISSING-COMPONENT" and f.subject == "tool" for f in F)
    assert any(f.cls == "SBOM-DEVICE-DB-CONFLICT" for f in refcheck.devicedb_findings(ev))


def test_reference_detects_patched_binary_the_database_cannot(tmp_path):
    content = b"\x7fELF" + os.urandom(256)
    patched = bytearray(content)
    patched[100] ^= 1
    root = _tree(tmp_path, bytes(patched))
    ev_db = evidence.collect(root, hash_kinds=None)
    assert not ev_db.integrity["mismatched"]             # opkg stores no digests: invisible to the DB view
    ev = evidence.collect(root, hash_kinds=None)
    refcheck.apply(ev, FakeRef(content), ["tool"], profile="p")
    assert ev.integrity["mismatched"] == ["usr/bin/tool"]
    F = sbomcheck.check(_bom(["tool"]), ev, schema=False)
    assert any(f.cls == "SBOM-INTEGRITY" and f.subject == "usr/bin/tool" for f in F)
    # negative control: the unmodified file matches and raises nothing
    root2 = _tree(tmp_path / "clean", content)
    ev2 = evidence.collect(root2, hash_kinds=None)
    refcheck.apply(ev2, FakeRef(content), ["tool"], profile="p")
    assert not ev2.integrity["mismatched"] and not ev2.unowned
