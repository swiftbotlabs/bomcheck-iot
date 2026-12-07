"""carve.py: TFLite flatbuffer carving from flat binaries, HEF / RPK container headers, and the stdlib .deb
unpacker used by scripts/edgeai_study.py. Positive cases use a flatbuffer built here byte by byte plus the
real fixture model; negative controls use random bytes and planted 'TFL3' identifiers."""
import hashlib
import io
import os
import random
import struct
import sys
import tarfile

import pytest

from bomcheck import aibom, carve

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))


# ---- a tiny forward-layout flatbuffer builder (parents first, children after, so every uoffset is positive) ----

class T:            # table: list of (kind, value); kind in u8/i8/u32/i32/ref; None = absent field
    def __init__(self, *fields): self.fields = fields


class V:            # vector of scalars
    def __init__(self, fmt, vals): self.fmt, self.vals = fmt, vals


class VT:           # vector of tables
    def __init__(self, *items): self.items = items


class S:            # string
    def __init__(self, s): self.s = s.encode()


def _align(buf, n):
    while len(buf) % n:
        buf.append(0)


def _emit(buf, obj):
    if isinstance(obj, T):
        n = len(obj.fields)
        _align(buf, 2)
        vt = len(buf)
        buf += struct.pack("<HH", 4 + 2 * n, 4 + 4 * n)
        for i, f in enumerate(obj.fields):
            buf += struct.pack("<H", 0 if f is None else 4 + 4 * i)
        _align(buf, 4)
        pos = len(buf)
        buf += struct.pack("<i", pos - vt) + b"\0" * (4 * n)
        for i, f in enumerate(obj.fields):
            if f is None:
                continue
            kind, val = f
            slot = pos + 4 + 4 * i
            if kind == "ref":
                child = _emit(buf, val)
                struct.pack_into("<I", buf, slot, child - slot)
            else:
                struct.pack_into({"u8": "<B", "i8": "<b", "u32": "<I", "i32": "<i"}[kind], buf, slot, val)
        return pos
    if isinstance(obj, V):
        size = struct.calcsize(obj.fmt)
        _align(buf, max(4, size))
        if size == 8 and (len(buf) + 4) % 8:
            buf += b"\0" * 4
        pos = len(buf)
        buf += struct.pack("<I", len(obj.vals))
        for v in obj.vals:
            buf += struct.pack(obj.fmt, v)
        return pos
    if isinstance(obj, VT):
        _align(buf, 4)
        pos = len(buf)
        buf += struct.pack("<I", len(obj.items)) + b"\0" * (4 * len(obj.items))
        for i, it in enumerate(obj.items):
            child = _emit(buf, it)
            slot = pos + 4 + 4 * i
            struct.pack_into("<I", buf, slot, child - slot)
        return pos
    if isinstance(obj, S):
        _align(buf, 4)
        pos = len(buf)
        buf += struct.pack("<I", len(obj.s)) + obj.s + b"\0"
        return pos
    raise TypeError(obj)


def build_model(version=3, opcode_index=0, weights=b"\x01\x02\x03\x04\x05\x06\x07\x08"):
    tensor = lambda name, shape, ttype, buf, scale: T(  # noqa: E731
        ("ref", V("<i", shape)), ("i8", ttype), ("u32", buf), ("ref", S(name)),
        ("ref", T(None, None, ("ref", V("<f", [scale])), ("ref", V("<q", [0])))))
    model = T(
        ("u32", version),
        ("ref", VT(T(("i8", 9), None, ("i32", 1), ("i32", 9)))),                       # FULLY_CONNECTED
        ("ref", VT(T(
            ("ref", VT(tensor("in", [1, 4], 9, 0, 0.5), tensor("out", [1, 2], 9, 0, 0.25),
                       tensor("w", [2, 4], 9, 1, 0.125))),
            ("ref", V("<i", [0])), ("ref", V("<i", [1])),
            ("ref", VT(T(("u32", opcode_index), ("ref", V("<i", [0, 2, -1])), ("ref", V("<i", [1]))))),
            ("ref", S("main"))))),
        ("ref", S("synthetic")),
        ("ref", VT(T(), T(("ref", V("<B", list(weights)))))),
    )
    buf = bytearray(b"\0\0\0\0TFL3")
    root = _emit(buf, model)
    struct.pack_into("<I", buf, 0, root)
    _align(buf, 4)
    return bytes(buf)


# ---- TFLite ------------------------------------------------------------------------------------------------

def test_synthetic_model_parses():
    m = build_model()
    s = carve.parse_tflite(m)
    assert s["length"] == len(m)
    assert s["ops"] == {"FULLY_CONNECTED": 1}
    sg = s["subgraphs"][0]
    assert sg["name"] == "main" and sg["inputs"][0]["shape"] == [1, 4] and sg["outputs"][0]["shape"] == [1, 2]
    assert sg["inputs"][0]["type"] == "INT8" and sg["inputs"][0]["scale"] == 0.5
    assert s["weights_bytes"] == 8 and s["quantisation"].startswith("full-integer")
    assert s["description"] == "synthetic"


def test_carve_embedded_synthetic_models():
    rnd = random.Random(1)
    a, b = build_model(), build_model(weights=bytes(range(64)))
    blob = bytes(rnd.getrandbits(8) for _ in range(1001)) + a + bytes(rnd.getrandbits(8) for _ in range(333)) + b + b"\xff" * 50
    got = carve.carve_tflite(blob, min_len=64)
    assert [(g["offset"], g["length"]) for g in got] == [(1001, len(a)), (1001 + len(a) + 333, len(b))]
    assert got[0]["sha256"] == hashlib.sha256(a).hexdigest()


def test_carve_real_fixture_exact_length():
    real = open(os.path.join(FIX, "hello_world_int8.tflite"), "rb").read()
    blob = os.urandom(4097) + real + os.urandom(999)
    got = carve.carve_tflite(blob)
    assert len(got) == 1
    assert got[0]["offset"] == 4097 and got[0]["length"] == len(real)
    assert got[0]["sha256"] == hashlib.sha256(real).hexdigest()
    assert got[0]["min_runtime_version"] == "1.14.0"
    assert got[0]["aibom_meta"]["schema_version"] == 3   # the existing aibom reader agrees on the carved bytes


def test_random_bytes_yield_nothing():
    rnd = random.Random(7)
    blob = bytes(rnd.getrandbits(8) for _ in range(200_000))
    assert carve.carve_tflite(blob, min_len=0) == []


def test_planted_tfl3_garbage_rejected_positive_control():
    rnd = random.Random(3)
    blob = bytearray(rnd.getrandbits(8) for _ in range(50_000))
    starts = [100, 4000, 20_000, 33_332]
    for s in starts:
        struct.pack_into("<I", blob, s, 32)          # a plausible root offset
        blob[s + 4:s + 8] = b"TFL3"
    blob = bytes(blob)
    # guard OFF: the magic-only test used for whole files accepts every planted candidate
    assert all((aibom.detect_model("x", blob[s:]) or {}).get("format") == "tflite" for s in starts)
    # guard ON: structural validation rejects all of them
    assert carve.carve_tflite(blob, min_len=0) == []


@pytest.mark.parametrize("mutate", ["truncate", "version", "opcode", "root"])
def test_corrupted_models_rejected(mutate):
    m = build_model(version=2 if mutate == "version" else 3, opcode_index=5 if mutate == "opcode" else 0)
    if mutate == "truncate":
        m = m[:len(m) - 6]
    if mutate == "root":
        m = struct.pack("<I", 0x7FFFFFF0) + m[4:]
    tail = b"" if mutate == "truncate" else b"\0" * 64   # a truncated model must end the blob to be detectable
    assert carve.carve_tflite(b"\0" * 64 + m + tail, min_len=0) == []
    with pytest.raises(carve.Bad):
        carve.parse_tflite(m)


# ---- containers ---------------------------------------------------------------------------------------------

def _hef_v0(payload: bytes) -> bytes:
    proto = b"\x0a\x0a\x08\x03\x10\x01\x1a\x04" + b"3.27"          # header{hw_arch=3, timestamp=1, sdk="3.27"}
    body = proto + payload
    return struct.pack(">III", carve.HEF_MAGIC, 0, len(body)) + b"\0" * 4 + hashlib.md5(body).digest() + body


def test_hef_header_and_md5():
    h = _hef_v0(b"\x12\x05\x0a\x03abc")
    d = carve.identify_container("m.hef", h)
    assert d["format"] == "hailo-hef" and d["hef_magic_ok"] and d["integrity"] == {"alg": "md5", "ok": True}
    assert d["hw_arch"] == 3 and d["sdk_version"] == "3.27"
    bad = h[:-1] + bytes([h[-1] ^ 1])                                    # one flipped bit -> md5 fails
    assert carve.identify_container("m.hef", bad)["integrity"]["ok"] is False


def _cpio(entries):
    out = b""
    for name, data in entries + [("TRAILER!!!", b"")]:
        nm = name.encode() + b"\0"
        hdr = b"070701" + b"".join(b"%08X" % v for v in (0, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nm), 0))
        rec = hdr + nm
        rec += b"\0" * (-len(rec) % 4) + data
        rec += b"\0" * (-len(rec) % 4)
        out += rec
    return out


def test_rpk_header_fields():
    name = b"\x0c\0\0\0" + b"testnet_imx500_Keras\0\0\0\0"
    swapped = b"".join(name[i:i + 4][::-1] for i in range(0, len(name), 4))
    body = b"9464" + b"\0" * 60 + swapped + os.urandom(4096)
    body += b"\0" * (-len(body) % 4)
    body += _cpio([("network_info.txt", b"version=020400\r\ninputTensorWidth=224\r\ninputTensorHeight=224\r\n"),
                   ("network_intrinsics", b'{"task": "classification", "classes": {"labels": ["a", "b"]}}\0')])
    d = carve.identify_container("x.rpk", body)
    assert d["format"] == "imx500-rpk" and d["rpk_magic_ok"]
    assert d["network_name"] == "testnet_imx500_Keras"
    assert d["network_info"]["inputTensorWidth"] == "224"
    assert d["intrinsics"]["task"] == "classification" and d["intrinsics"]["n_labels"] == 2


def test_unknown_container_is_none():
    assert carve.identify_container("a.bin", os.urandom(4096)) is None


# ---- stdlib .deb unpacker (scripts/edgeai_study.py) ---------------------------------------------------------

def _deb(tmp_path, members):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as t:
        for name, payload in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(payload)
            t.addfile(ti, io.BytesIO(payload))
    ctl = io.BytesIO()
    with tarfile.open(fileobj=ctl, mode="w:gz") as t:
        c = b"Package: demo\nVersion: 1.0\nDescription: demo\n"
        ti = tarfile.TarInfo("./control")
        ti.size = len(c)
        t.addfile(ti, io.BytesIO(c))
    out = b"!<arch>\n"
    for n, d in (("debian-binary", b"2.0\n"), ("control.tar.gz", ctl.getvalue()), ("data.tar.gz", data.getvalue())):
        out += b"%-16s%-12s%-6s%-6s%-8s%-10d`\n" % (n.encode(), b"0", b"0", b"0", b"100644", len(d)) + d
        if len(d) % 2:
            out += b"\n"
    p = tmp_path / "demo.deb"
    p.write_bytes(out)
    return str(p)


def test_deb_extract_and_traversal_blocked(tmp_path):
    import edgeai_study as E
    ok = _deb(tmp_path, [("./usr/share/m/x.tflite", b"abc")])
    assert E.deb_control(ok)["fields"]["Package"] == "demo"
    dest = tmp_path / "out"
    assert E.deb_extract(ok, str(dest)) == 3
    assert (dest / "usr/share/m/x.tflite").read_bytes() == b"abc"
    evil = _deb(tmp_path, [("../../escape.txt", b"x")])
    with pytest.raises(tarfile.TarError):
        E.deb_extract(evil, str(tmp_path / "out2"))
    assert not (tmp_path / "escape.txt").exists()


# ---- integration helpers ------------------------------------------------------------------------------------

def test_discover_flat_and_extend(tmp_path):
    from bomcheck import evidence
    real = open(os.path.join(FIX, "hello_world_int8.tflite"), "rb").read()
    img = tmp_path / "app.bin"
    img.write_bytes(os.urandom(512) + real + b"managed_components/espressif__esp-tflite-micro/x.cc" + os.urandom(64))
    ai = carve.discover_flat(str(img))
    assert [m["path"] for m in ai["models"]] == ["app.bin@0x200"] and ai["models"][0]["sha256"] == hashlib.sha256(real).hexdigest()
    assert "tensorflow-lite" in ai["runtimes"]
    # the flat image runs through the unchanged aibom.check: no "no runtime" false positive, model undeclared
    cls = sorted(f.cls for f in aibom.check(ai, None, None))
    assert cls == ["AIBOM-UNDECLARED-MODEL", "AIBOM-UNDECLARED-RUNTIME"]
    root = tmp_path / "root"
    (root / "usr/share/m").mkdir(parents=True)
    (root / "usr/share/m/net.hef").write_bytes(_hef_v0(b"\x12\x05\x0a\x03abc") + b"\0" * 64)
    (root / "usr/share/m/blob.dat").write_bytes(os.urandom(100) + real)
    ev = evidence.collect(str(root))
    ai2 = carve.extend(aibom.discover(ev), ev)
    fmts = sorted((m["format"], m["path"]) for m in ai2["models"])
    assert ("hailo-hef", "usr/share/m/net.hef") in fmts
    assert ("tflite", "usr/share/m/blob.dat@0x64") in fmts
    assert len(aibom.discover(ev)["models"]) == 0      # positive control: the existing discovery alone sees neither


def test_large_byte_buffer_parses_and_carves():
    # weight buffers / Edge TPU custom-op blobs larger than MAX_VEC (1 Mi elements) are byte vectors bounded by the
    # input; they must not make the parser reject the whole model (Coral *_edgetpu.tflite, inception_v4)
    big = bytes(range(256)) * 4700                       # 1,203,200 bytes > 1 << 20
    m = build_model(weights=big)
    s = carve.parse_tflite(m)
    assert s["length"] == len(m) and s["weights_bytes"] == len(big)
    got = carve.carve_tflite(b"\xaa" * 4096 + m + b"\xbb" * 100, min_len=64)
    assert [(g["offset"], g["length"]) for g in got] == [(4096, len(m))]
