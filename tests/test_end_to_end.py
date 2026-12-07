"""End-to-end on a synthetic rootfs with planted faults (positive controls) and a clean twin (negative control)."""
from conftest import AS_OF

from bomcheck import cli


def classes(F):
    return {(f.cls, f.subject) for f in F}


def test_planted_faults_are_found(tiny_rootfs, sbom_path, tmp_path):
    meta, F, ev, cx, ai = cli.analyse(tiny_rootfs, sbom_path, workdir=str(tmp_path / "w"), as_of=AS_OF)
    got = {f.cls for f in F}
    c = classes(F)
    assert ("SBOM-MISSING-COMPONENT", "ath10k-firmware-qca988x") in c          # firmware blob not declared
    assert ("SBOM-PHANTOM-COMPONENT", "uhttpd") in c                           # declared, not installed
    assert ("SBOM-VERSION-MISMATCH", "busybox") in c                           # 1.35.0 declared, 1.36.1 installed
    assert ("SBOM-UNDECLARED-DEPENDENCY", "dropbear>libtomcrypt") in c          # vendored library
    assert ("SBOM-LICENSE-NONSPDX", "busybox") in c
    assert "SBOM-NO-DEPENDENCY-GRAPH" in got and "SBOM-NTIA-MINIMUM" in got
    assert any(f.cls == "CBOM-CERT-EXPIRED" and "expired.pem" in f.subject for f in F)
    assert any(f.cls == "CBOM-WEAK-KEY" and "weak.pem" in f.subject for f in F)
    assert any(f.cls == "CBOM-CERT-SELF-SIGNED" and "leaf.pem" in f.subject for f in F)
    assert any(f.cls == "CBOM-HARDCODED-PRIVATE-KEY" and "leaf.key" in f.subject for f in F)
    assert {m["format"] for m in ai["models"]} == {"onnx", "tflite"}
    assert sum(f.cls == "AIBOM-UNDECLARED-MODEL" for f in F) == 2
    assert sum(f.cls == "AIBOM-RUNTIME-INCONSISTENT" for f in F) == 2           # models but no runtime in image


def test_libjson_abi_name_is_not_a_false_positive(tiny_rootfs, sbom_path, tmp_path):
    meta, F, *_ = cli.analyse(tiny_rootfs, sbom_path, workdir=str(tmp_path / "w"), as_of=AS_OF)
    assert not any(f.subject in ("libjson-c", "libjson-c5") and f.cls in ("SBOM-MISSING-COMPONENT", "SBOM-PHANTOM-COMPONENT")
                   for f in F)


def test_generated_boms_validate(tiny_rootfs, tmp_path):
    from bomcheck import bom, sbomcheck
    import json
    meta, F, ev, cx, ai = cli.analyse(tiny_rootfs, None, workdir=str(tmp_path / "w"), as_of=AS_OF)
    sb, cb, ab = cli.generated_boms(ev, cx, ai, meta)
    for doc in (sb, cb, ab):
        p = tmp_path / "x.json"
        p.write_text(json.dumps(doc))
        assert sbomcheck.validate_schema(bom.load(str(p))) == []


def test_cli_fail_on_gate(tiny_rootfs, sbom_path, tmp_path):
    rc = cli.main(["verify", "--image", tiny_rootfs, "--sbom", sbom_path, "--out", str(tmp_path / "o"),
                   "--as-of", "2026-12-07", "--fail-on", "high"])
    assert rc == 1
    assert (tmp_path / "o" / "report.sarif").exists()


def test_missing_evidence_is_reported_as_unverifiable(tiny_rootfs, tmp_path):
    """Positive controls: an encrypted-looking unowned blob and an opkg DB without digests are flagged unverifiable.
    Negative controls: a compressed file and a low-entropy file of the same size are not."""
    import gzip
    import os
    d = os.path.join(tiny_rootfs, "usr/share/vendor")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "model.enc"), "wb").write(os.urandom(200 << 10))
    open(os.path.join(d, "fw.gz"), "wb").write(gzip.compress(os.urandom(200 << 10)))
    open(os.path.join(d, "table.bin"), "wb").write(bytes(range(256)) * 100 + b"\0" * (180 << 10))
    meta, F, *_ = cli.analyse(tiny_rootfs, None, workdir=str(tmp_path / "w"), as_of=AS_OF)
    opaque = {f.subject for f in F if f.cls == "AIBOM-OPAQUE-BLOB"}
    assert opaque == {"usr/share/vendor/model.enc"}
    u = [f for f in F if f.cls == "SBOM-INTEGRITY-UNVERIFIABLE"]
    assert len(u) == 1 and u[0].verification == "unverifiable"
