import struct

from bomcheck import aibom


def _vad_file(name=b"silero-16k", ver=(6, 2, 0)):
    return b"lmgg" + struct.pack("<I", len(name)) + name + struct.pack("<III", *ver) + b"\x00" * 64


def test_ggml_legacy_vad_detected():
    m = aibom.detect_model("models/ggml-silero-v6.2.0.bin", _vad_file())
    assert m == {"format": "ggml", "ggml_magic": "lmgg", "model_type": "silero-16k", "model_version": "6.2.0"}
    assert aibom.FORMAT_RUNTIME["ggml"] == ["ggml"]


def test_ggml_legacy_robust_to_garbage():
    assert aibom.detect_model("x.bin", b"lmgg" + b"\xff" * 4) == {"format": "ggml", "ggml_magic": "lmgg"}
    assert aibom.detect_model("x.bin", b"lmgg" + struct.pack("<I", 5) + b"\x01\x02\x03\x04\x05" + b"\0" * 12) == \
        {"format": "ggml", "ggml_magic": "lmgg"}
    assert aibom.detect_model("x.bin", b"gmll" + b"\0" * 60) is None
