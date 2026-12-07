import struct

from bomcheck import aibom, elf, sbomcheck, unpack


def test_upstream_version():
    assert sbomcheck.upstream("0.16-3") == "0.16"
    assert sbomcheck.upstream("3.0.5-r3") == "3.0.5"
    assert sbomcheck.upstream("2022.82") == "2022.82"


def test_license_status_and_canon():
    assert sbomcheck.license_status("MIT") == "ok"
    assert sbomcheck.license_status("GPL-2.0") == "deprecated"
    assert sbomcheck.license_status("GPL version 2") == "unknown"
    assert sbomcheck.canon_tokens("GPL-2.0") == sbomcheck.canon_tokens("GPL-2.0-only")
    assert sbomcheck.canon_tokens("GPL-2.0+") == sbomcheck.canon_tokens("GPL-2.0-or-later")


def test_find_squashfs_superblock():
    sb = bytearray(96)
    sb[0:4] = b"hsqs"
    struct.pack_into("<IIIIHHHHHH", sb, 4, 10, 0, 131072, 1, 4, 17, 0, 1, 4, 0)
    struct.pack_into("<Q", sb, 40, 96)
    blob = b"\0" * 1000 + bytes(sb) + b"\0" * 10
    assert unpack.find_squashfs(blob) == [(1000, 96)]
    # wrong major version is rejected
    sb2 = bytearray(sb)
    struct.pack_into("<H", sb2, 28, 3)
    assert unpack.find_squashfs(bytes(sb2)) == []


def test_elf_rejects_non_elf():
    assert elf.parse(b"not an elf") is None


def test_onnx_and_tflite_parsers(tmp_path):
    import os
    fx = os.path.join(os.path.dirname(__file__), "fixtures")
    m = aibom.detect_model("x.onnx", open(os.path.join(fx, "mnist-12.onnx"), "rb").read())
    assert m["format"] == "onnx" and m["opsets"]["ai.onnx"] == 12 and m["ir_version"] == 7
    t = aibom.detect_model("x", open(os.path.join(fx, "hello_world_int8.tflite"), "rb").read())
    assert t["format"] == "tflite"


def test_gguf_header_parser():
    def s(x):
        b = x.encode()
        return struct.pack("<Q", len(b)) + b
    blob = b"GGUF" + struct.pack("<IQQ", 3, 0, 2)
    blob += s("general.architecture") + struct.pack("<I", 8) + s("llama")
    blob += s("tokenizer.ggml.scores") + struct.pack("<IIQ", 9, 6, 2) + struct.pack("<ff", 0.1, 0.2)
    m = aibom.detect_model("m.bin", blob)
    assert m["format"] == "gguf" and m["general.architecture"] == "llama"


def test_onnx_opset_runtime_rule():
    ai = {"models": [{"path": "m.onnx", "format": "onnx", "opsets": {"ai.onnx": 21}, "sha256": "0", "size": 1}],
          "runtimes": {"onnxruntime": {"files": ["usr/lib/libonnxruntime.so.1.16.0"], "version": "1.16.0"}}}
    F = aibom.check(ai, None, None)
    assert any(f.cls == "AIBOM-RUNTIME-INCONSISTENT" and "1.18" in f.detail for f in F)
