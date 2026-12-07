import datetime as dt
import json
import os
import shutil
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(os.path.dirname(__file__), "fixtures")
AS_OF = dt.datetime(2026, 12, 7, tzinfo=dt.timezone.utc)


def _cert(path, days_from, days_to, bits=2048, self_signed=True, ca=False, key_path=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, os.path.basename(path))])
    iss = n if self_signed else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Issuer CA")])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(iss).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(AS_OF + dt.timedelta(days=days_from))
         .not_valid_after(AS_OF + dt.timedelta(days=days_to))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True).sign(k, hashes.SHA256()))
    open(path, "wb").write(c.public_bytes(serialization.Encoding.PEM))
    if key_path:
        open(key_path, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))


@pytest.fixture
def tiny_rootfs(tmp_path):
    """A minimal OpenWrt-like rootfs: opkg DB with 3 packages, a vendored-lib LicenseFiles entry,
    a cert set, a model and a runtime library."""
    r = tmp_path / "rootfs"
    info = r / "usr/lib/opkg/info"
    info.mkdir(parents=True)
    pk = {
        "busybox": ("1.36.1-1", "GPL-2.0", "", ["bin/busybox"]),
        "libjson-c5": ("0.16-3", "MIT", "Provides: libjson-c\nABIVersion: 5\n", ["usr/lib/libjson-c.so.5.2.0"]),
        "dropbear": ("2022.82-6", "MIT", "LicenseFiles: LICENSE libtomcrypt/LICENSE\n", ["usr/sbin/dropbear"]),
        "ath10k-firmware-qca988x": ("2020-11-08-1", "", "", ["lib/firmware/ath10k/QCA988X/hw2.0/firmware-5.bin"]),
    }
    for name, (ver, lic, extra, files) in pk.items():
        (info / f"{name}.control").write_text(f"Package: {name}\nVersion: {ver}\nDepends: libc\nLicense: {lic}\n{extra}"
                                              f"Architecture: mips_24kc\n")
        (info / f"{name}.list").write_text("\n".join("/" + f for f in files) + "\n")
        for f in files:
            p = r / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"\x7fELF" + b"\x01\x01\x01" + b"\0" * 60 + (b"BusyBox v1.36.1 " if "busybox" in f else b""))
    (r / "lib/modules/5.15.167").mkdir(parents=True)
    ssl = r / "etc/vendor"
    ssl.mkdir(parents=True)
    _cert(str(ssl / "expired.pem"), -400, -1, self_signed=False)
    _cert(str(ssl / "weak.pem"), -1, 300, bits=1024, self_signed=False)
    _cert(str(ssl / "leaf.pem"), -1, 300, self_signed=True, key_path=str(ssl / "leaf.key"))
    m = r / "usr/share/models"
    m.mkdir(parents=True)
    shutil.copy(os.path.join(FIX, "hello_world_int8.tflite"), m / "hello.tflite")
    shutil.copy(os.path.join(FIX, "mnist-12.onnx"), m / "mnist.onnx")
    return str(r)


@pytest.fixture
def sbom_path(tmp_path):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.4", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
           "version": 1, "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
           "components": [
               {"type": "application", "name": "busybox", "version": "1.35.0", "licenses": [{"license": {"name": "GPL-2.0"}}],
                "cpe": "cpe:/a:busybox:busybox:1.35.0"},
               {"type": "library", "name": "libjson-c", "version": "0.16", "licenses": [{"license": {"id": "MIT"}}]},
               {"type": "application", "name": "dropbear", "version": "2022.82", "licenses": [{"license": {"id": "MIT"}}]},
               {"type": "application", "name": "uhttpd", "version": "2023-06-25", "licenses": [{"license": {"id": "ISC"}}]}]}
    p = tmp_path / "bom.cdx.json"
    p.write_text(json.dumps(doc))
    return str(p)
