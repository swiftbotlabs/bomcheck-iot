"""Carve AI model containers out of flat binaries (e.g. ESP32 app images where
TFLite flatbuffers are linked in as const data), and recognise vendor model
containers that are opaque to us (.rpk for the Sony IMX500, .hef for Hailo).

TFLite is validated conservatively: a candidate is accepted only when the
flatbuffer root table, its vtable, the subgraph / tensor / operator / buffer
vectors and every referenced object lie inside the binary and carry sane
values. The carved length is the end of the furthest object the model refers
to (flatbuffers carry no explicit length), rounded to 4 bytes when the padding
is zero. Nothing is executed; bytes are only parsed.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import struct

from . import aibom

TFL3 = b"TFL3"
MAX_VEC = 1 << 20          # hard cap on any vector length we walk
MAX_DIMS = 8
MAX_FINDINGS = 256

BUILTIN_OPS = (
    "ADD AVERAGE_POOL_2D CONCATENATION CONV_2D DEPTHWISE_CONV_2D DEPTH_TO_SPACE DEQUANTIZE EMBEDDING_LOOKUP FLOOR "
    "FULLY_CONNECTED HASHTABLE_LOOKUP L2_NORMALIZATION L2_POOL_2D LOCAL_RESPONSE_NORMALIZATION LOGISTIC LSH_PROJECTION "
    "LSTM MAX_POOL_2D MUL RELU RELU_N1_TO_1 RELU6 RESHAPE RESIZE_BILINEAR RNN SOFTMAX SPACE_TO_DEPTH SVDF TANH "
    "CONCAT_EMBEDDINGS SKIP_GRAM CALL CUSTOM EMBEDDING_LOOKUP_SPARSE PAD UNIDIRECTIONAL_SEQUENCE_RNN GATHER "
    "BATCH_TO_SPACE_ND SPACE_TO_BATCH_ND TRANSPOSE MEAN SUB DIV SQUEEZE UNIDIRECTIONAL_SEQUENCE_LSTM STRIDED_SLICE "
    "BIDIRECTIONAL_SEQUENCE_RNN EXP TOPK_V2 SPLIT LOG_SOFTMAX DELEGATE BIDIRECTIONAL_SEQUENCE_LSTM CAST PRELU MAXIMUM "
    "ARG_MAX MINIMUM LESS NEG PADV2 GREATER GREATER_EQUAL LESS_EQUAL SELECT SLICE SIN TRANSPOSE_CONV SPARSE_TO_DENSE "
    "TILE EXPAND_DIMS EQUAL NOT_EQUAL LOG SUM SQRT RSQRT SHAPE POW ARG_MIN FAKE_QUANT REDUCE_PROD REDUCE_MAX PACK "
    "LOGICAL_OR ONE_HOT LOGICAL_AND LOGICAL_NOT UNPACK REDUCE_MIN FLOOR_DIV REDUCE_ANY SQUARE ZEROS_LIKE FILL FLOOR_MOD RANGE "
    "RESIZE_NEAREST_NEIGHBOR LEAKY_RELU SQUARED_DIFFERENCE MIRROR_PAD ABS SPLIT_V UNIQUE CEIL REVERSE_V2 ADD_N "
    "GATHER_ND COS WHERE RANK ELU REVERSE_SEQUENCE MATRIX_DIAG QUANTIZE MATRIX_SET_DIAG ROUND HARD_SWISH IF WHILE "
    "NON_MAX_SUPPRESSION_V4 NON_MAX_SUPPRESSION_V5 SCATTER_ND SELECT_V2 DENSIFY SEGMENT_SUM BATCH_MATMUL "
    "PLACEHOLDER_FOR_GREATER_OP_CODES CUMSUM CALL_ONCE BROADCAST_TO RFFT2D CONV_3D IMAG REAL COMPLEX_ABS HASHTABLE "
    "HASHTABLE_FIND HASHTABLE_IMPORT HASHTABLE_SIZE REDUCE_ALL CONV_3D_TRANSPOSE VAR_HANDLE READ_VARIABLE "
    "ASSIGN_VARIABLE BROADCAST_ARGS RANDOM_STANDARD_NORMAL BUCKETIZE RANDOM_UNIFORM MULTINOMIAL GELU "
    "DYNAMIC_UPDATE_SLICE RELU_0_TO_1 UNSORTED_SEGMENT_PROD UNSORTED_SEGMENT_MAX UNSORTED_SEGMENT_SUM ATAN2 "
    "UNSORTED_SEGMENT_MIN SIGN BITCAST BITWISE_XOR RIGHT_SHIFT").split()
TENSOR_TYPES = ("FLOAT32 FLOAT16 INT32 UINT8 INT64 STRING BOOL INT16 COMPLEX64 INT8 FLOAT64 COMPLEX128 UINT64 "
                "RESOURCE VARIANT UINT32 UINT16 INT4").split()


class Bad(Exception):
    """Candidate is not a well-formed TFLite flatbuffer."""


class _FB:
    """Bounds-checked flatbuffer reader over b[base:limit]; records the furthest byte touched."""

    def __init__(self, b: bytes, base: int, limit: int):
        self.b, self.base, self.limit = b, base, limit
        self.end = base

    def _chk(self, pos: int, n: int) -> None:
        if pos < self.base or n < 0 or pos + n > self.limit:
            raise Bad(f"out of bounds {pos}+{n}")
        if pos + n > self.end:
            self.end = pos + n

    def u8(self, p): self._chk(p, 1); return self.b[p]
    def i8(self, p): self._chk(p, 1); return struct.unpack_from("<b", self.b, p)[0]
    def u16(self, p): self._chk(p, 2); return struct.unpack_from("<H", self.b, p)[0]
    def i32(self, p): self._chk(p, 4); return struct.unpack_from("<i", self.b, p)[0]
    def u32(self, p): self._chk(p, 4); return struct.unpack_from("<I", self.b, p)[0]
    def u64(self, p): self._chk(p, 8); return struct.unpack_from("<Q", self.b, p)[0]

    def table(self, pos: int) -> "_Tab":
        if (pos - self.base) % 4:          # flatbuffer alignment is relative to the buffer start
            raise Bad("unaligned table")
        vt = pos - self.i32(pos)
        if (vt - self.base) % 2:
            raise Bad("unaligned vtable")
        vlen, olen = self.u16(vt), self.u16(vt + 2)
        if vlen < 4 or vlen % 2 or vlen > 4 + 2 * 128 or olen < 4 or olen > 1 << 16:
            raise Bad("bad vtable")
        self._chk(vt, vlen)
        self._chk(pos, olen)
        return _Tab(self, pos, vt, vlen, olen)

    def deref(self, p: int) -> int:
        q = p + self.u32(p)
        if q > self.limit:
            raise Bad("offset past end")
        return q

    def vector(self, pos: int, elem: int):
        n = self.u32(pos)
        if n > MAX_VEC and elem != 1:   # byte vectors (weight buffers, custom-op blobs such as the Edge TPU
            raise Bad("vector too long")  # program) may exceed 1 MiB; _chk below still bounds them to the input
        self._chk(pos + 4, n * elem)
        return pos + 4, n

    def string(self, pos: int, cap: int = 256) -> str:
        start, n = self.vector(pos, 1)
        self._chk(start, n + 1)  # trailing NUL is part of the object
        return self.b[start:start + min(n, cap)].decode("utf-8", "replace")


class _Tab:
    def __init__(self, fb, pos, vt, vlen, olen):
        self.fb, self.pos, self.vt, self.vlen, self.olen = fb, pos, vt, vlen, olen

    def off(self, field: int) -> int:
        o = 4 + 2 * field
        if o + 2 > self.vlen:
            return 0
        v = self.fb.u16(self.vt + o)
        if v and v >= self.olen:
            raise Bad("field outside table")
        return v

    def scalar(self, field, fmt, default=0):
        o = self.off(field)
        if not o:
            return default
        return {"u8": self.fb.u8, "i8": self.fb.i8, "i32": self.fb.i32, "u32": self.fb.u32, "u64": self.fb.u64}[fmt](self.pos + o)

    def ref(self, field):
        o = self.off(field)
        return self.fb.deref(self.pos + o) if o else None

    def vec(self, field, elem):
        p = self.ref(field)
        return self.fb.vector(p, elem) if p is not None else (0, 0)

    def tables(self, field):
        start, n = self.vec(field, 4)
        return [self.fb.table(self.fb.deref(start + 4 * i)) for i in range(n)]

    def ints(self, field, fmt="<i", size=4, cap=64):
        start, n = self.vec(field, size)
        return [struct.unpack_from(fmt, self.fb.b, start + size * i)[0] for i in range(min(n, cap))], n

    def string(self, field, cap=256):
        p = self.ref(field)
        return self.fb.string(p, cap) if p is not None else None


def _op_name(code: int) -> str:
    return BUILTIN_OPS[code] if 0 <= code < len(BUILTIN_OPS) else f"BUILTIN_{code}"


def _tensor(fb, t, nbuf):
    shape, nd = t.ints(0, cap=MAX_DIMS + 1)
    if nd > MAX_DIMS or any(d < -1 or d > 1 << 24 for d in shape):
        raise Bad("bad shape")
    ttype = t.scalar(1, "i8")
    if not 0 <= ttype < len(TENSOR_TYPES):
        raise Bad("bad tensor type")
    buf = t.scalar(2, "u32")
    if buf >= max(nbuf, 1):
        raise Bad("buffer index out of range")
    name = t.string(3, 128)
    q = {}
    qp = t.ref(4)
    if qp is not None:
        qt = fb.table(qp)
        for fld, key in ((0, "min"), (1, "max"), (2, "scale")):
            vals, n = qt.ints(fld, "<f", 4, cap=4)
            if n:
                q[key] = [round(v, 8) for v in vals] if n <= 4 else [round(v, 8) for v in vals] + ["..."]
                q[key + "_n"] = n
        zp, n = qt.ints(3, "<q", 8, cap=4)
        if n:
            q["zero_point"] = zp
            q["zero_point_n"] = n
        for fld in (4, 5):   # details_type + details (custom quantisation): count the table only
            if fld == 5 and qt.ref(5) is not None:
                fb.table(qt.ref(5))
        qd = qt.scalar(6, "i32")
        if qd:
            q["quantized_dimension"] = qd
    if t.ref(6) is not None:        # sparsity: inline region only
        fb.table(t.ref(6))
    t.ints(7, cap=MAX_DIMS + 1)      # shape_signature
    return {"name": name, "shape": shape, "type": TENSOR_TYPES[ttype], "buffer": buf, "quant": q or None,
            "is_variable": bool(t.scalar(5, "u8"))}


def parse_tflite(b: bytes, start: int = 0, limit: int | None = None) -> dict:
    """Parse a TFLite flatbuffer at b[start:]. Raises Bad unless it is well formed.
    Returns a summary including 'length' (bytes from start to the end of the furthest referenced object)."""
    limit = len(b) if limit is None else min(limit, len(b))
    if limit - start < 32 or b[start + 4:start + 8] != TFL3:
        raise Bad("no TFL3 identifier")
    fb = _FB(b, start, limit)
    root = start + fb.u32(start)
    if root - start < 8 or (root - start) % 4:
        raise Bad("bad root offset")
    m = fb.table(root)
    version = m.scalar(0, "u32")
    if version != 3:
        raise Bad(f"schema version {version}")
    # buffers first: tensors index into them
    buffers = m.tables(4)
    if not buffers or len(buffers) > MAX_VEC:
        raise Bad("no buffers")
    data_bytes = 0
    buf_sizes = []
    for bt in buffers:
        _s, n = bt.vec(0, 1)
        data_bytes += n
        off, size = bt.scalar(1, "u64"), bt.scalar(2, "u64")
        if off > 1:  # large-model layout: data lives outside the flatbuffer, offset from model start
            fb._chk(start + off, size)
            data_bytes += size
            n += size
        buf_sizes.append(n)
    opcodes = []
    for oc in m.tables(1):
        dep = oc.scalar(0, "i8")
        bc = oc.scalar(3, "i32")
        code = max(dep, bc)
        if code < 0 or code > 1000:
            raise Bad("bad opcode")
        custom = oc.string(1, 128)
        opcodes.append({"op": custom if code == 32 and custom else _op_name(code), "version": oc.scalar(2, "i32", 1)})
    subgraphs = m.tables(2)
    if not subgraphs or len(subgraphs) > 4096:
        raise Bad("no subgraphs")
    sgs = []
    used_ops: dict[str, int] = {}
    weight_types: dict[str, int] = {}
    n_quant = n_tensors = 0
    for sg in subgraphs:
        tensors = [_tensor(fb, t, len(buffers)) for t in sg.tables(0)]
        if not tensors:
            raise Bad("empty subgraph")
        ins, _ = sg.ints(1, cap=4096)
        outs, _ = sg.ints(2, cap=4096)
        if any(not 0 <= i < len(tensors) for i in ins + outs):
            raise Bad("io index out of range")
        nops = 0
        for op in sg.tables(3):
            idx = op.scalar(0, "u32")
            if idx >= len(opcodes):
                raise Bad("opcode index out of range")
            oi, _ = op.ints(1, cap=4096)
            oo, _ = op.ints(2, cap=4096)
            if any(i < -1 or i >= len(tensors) for i in oi + oo):
                raise Bad("op tensor index out of range")
            if op.ref(4) is not None:
                fb.table(op.ref(4))             # builtin_options (inline region)
            op.vec(5, 1)                        # custom_options
            op.ints(8, cap=4096)                # intermediates
            if op.ref(10) is not None:
                fb.table(op.ref(10))            # builtin_options_2
            name = opcodes[idx]["op"]
            used_ops[name] = used_ops.get(name, 0) + 1
            nops += 1
        for t in tensors:
            n_tensors += 1
            if t["quant"] and (t["quant"].get("scale_n") or t["quant"].get("zero_point_n")):
                n_quant += 1
            if buf_sizes[t["buffer"]] > 0:
                weight_types[t["type"]] = weight_types.get(t["type"], 0) + 1
        sgs.append({"name": sg.string(4, 128), "tensors": len(tensors), "operators": nops,
                    "inputs": [_io(tensors[i]) for i in ins], "outputs": [_io(tensors[i]) for i in outs]})
    desc = m.string(3, 256)
    meta_names, mrv = [], None
    for md in m.tables(6):
        nm = md.string(0, 64)
        bi = md.scalar(1, "u32")
        meta_names.append(nm)
        if bi < len(buffers):
            s, n = buffers[bi].vec(0, 1)
            if nm == "min_runtime_version" and n:
                mrv = b[s:s + min(n, 32)].split(b"\0")[0].decode("ascii", "replace") or None
    m.ints(5, cap=0)                                    # metadata_buffer
    sigs = []
    for sd in m.tables(7):
        for fld in (0, 1):
            for tm in sd.tables(fld):
                tm.string(0, 64)
        sigs.append(sd.string(2, 64))
    end = fb.end
    # flatbuffers are 4-aligned: swallow zero padding up to the next 4-byte boundary
    while (end - start) % 4 and end < limit and b[end] == 0:
        end += 1
    quant = _quant_label(weight_types, n_quant, n_tensors)
    return {"format": "tflite", "schema_version": version, "length": end - start, "description": desc,
            "subgraphs": sgs, "operator_codes": len(opcodes),
            "ops": dict(sorted(used_ops.items())), "buffers": len(buffers), "weights_bytes": data_bytes,
            "tensors": n_tensors, "quantized_tensors": n_quant, "constant_tensor_types": weight_types,
            "quantisation": quant, "metadata": meta_names, "min_runtime_version": mrv,
            "signatures": sigs, "edgetpu": any(o["op"] == "edgetpu-custom-op" for o in opcodes)}


def _io(t):
    q = t["quant"] or {}
    return {"name": t["name"], "shape": t["shape"], "type": t["type"],
            "scale": (q.get("scale") or [None])[0], "zero_point": (q.get("zero_point") or [None])[0]}


def _quant_label(wt, nq, nt):
    if not wt:
        return "unknown"
    if wt.get("FLOAT32") and not (wt.get("INT8") or wt.get("UINT8") or wt.get("INT4")):
        return "float32" if not wt.get("FLOAT16") else "float16-weights"
    if (wt.get("INT8") or wt.get("UINT8") or wt.get("INT4")) and not wt.get("FLOAT32"):
        return "full-integer (int8/uint8)" if nq >= nt * 0.5 else "integer weights"
    return "mixed (dynamic-range or partial)"


def carve_tflite(b: bytes, min_len: int = 256, limit: int | None = None) -> list[dict]:
    """Find every TFLite flatbuffer embedded in b. Returns a list of carved models (offset, length, sha256, summary)."""
    out = []
    i = 4
    limit = len(b) if limit is None else limit
    while len(out) < MAX_FINDINGS:
        i = b.find(TFL3, i)
        if i < 0:
            break
        start = i - 4
        i += 4
        if out and start < out[-1]["offset"] + out[-1]["length"]:
            continue   # inside a model already carved (e.g. a nested identifier in metadata)
        try:
            s = parse_tflite(b, start, limit)
        except (Bad, struct.error, IndexError, RecursionError):
            continue
        if s["length"] < min_len:
            continue
        blob = b[start:start + s["length"]]
        legacy = aibom.tflite_meta(blob)   # the existing aibom reader, on the carved bytes
        s.update({"offset": start, "sha256": hashlib.sha256(blob).hexdigest(),
                  "aibom_meta": {k: v for k, v in legacy.items() if k != "format"}})
        out.append(s)
    return out


# ---- opaque vendor containers -------------------------------------------------------------------------------

def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    cnt = [0] * 256
    for x in b:
        cnt[x] += 1
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in cnt if c)


HEF_MAGIC = 0x01484546          # "\x01HEF", big-endian, HailoRT hef header
HEF_HDR_LEN = {0: 32, 1: 28, 2: 40, 3: 56}
RPK_MAGIC = b"9464"


def _pb_strings(b: bytes, start: int, end: int, depth: int = 0, out: list | None = None, cap: int = 64) -> list:
    """Collect short printable strings from a protobuf region (generic walk, no schema)."""
    out = [] if out is None else out
    if depth > 4 or len(out) >= cap:
        return out
    try:
        for fn, wt, v in aibom._pb_fields(b, start, end):
            if len(out) >= cap:
                break
            if wt != 2:
                continue
            a, z = v
            if z > end or z < a:
                return out
            seg = b[a:z]
            if 2 <= len(seg) <= 128 and all(32 <= c < 127 for c in seg):
                out.append(seg.decode())
            elif len(seg) > 2 and z - a < 1 << 22:
                _pb_strings(b, a, z, depth + 1, out, cap)
    except (IndexError, ValueError):
        pass
    return out


def parse_hef(b: bytes) -> dict:
    """Hailo HEF: fixed big-endian header (magic, version, proto size, integrity field) followed by a protobuf
    whose first message is the header (hw_arch, timestamp, sdk_version). The integrity field is checked when
    the stdlib can (v0: MD5, v1: CRC32 over everything after the header); v3 uses XXH3, not verified."""
    d = {"hef_magic_ok": False}
    if len(b) < 32:
        return d
    magic, ver, psize = struct.unpack_from(">III", b, 0)
    d.update(hef_magic_ok=magic == HEF_MAGIC, hef_header_version=ver, proto_size=psize)
    hl = HEF_HDR_LEN.get(ver)
    if magic != HEF_MAGIC or hl is None or hl + psize > len(b):
        d["layout_ok"] = False
        return d
    if ver == 0:
        d["integrity"] = {"alg": "md5", "ok": hashlib.md5(b[hl:]).digest() == b[16:32]}
    elif ver == 1:
        import zlib
        crc, ccws = struct.unpack_from(">IQ", b, 12)
        d["integrity"] = {"alg": "crc32", "ok": zlib.crc32(b[hl:]) == crc}
        d["layout_ok"] = hl + psize + ccws == len(b)
    elif ver == 3:
        xxh, ccws, pad, extra = struct.unpack_from(">QQIQ", b, 12)
        d["integrity"] = {"alg": "xxh3_64", "ok": None, "value": f"{xxh:016x}", "note": "not verified (no stdlib XXH3)"}
        d["layout_ok"] = hl + psize + ccws + extra == len(b)
    d.setdefault("layout_ok", True)
    try:
        for fn, wt, v in aibom._pb_fields(b, hl, hl + psize):
            if fn == 1 and wt == 2:
                for f2, w2, v2 in aibom._pb_fields(b, v[0], v[1]):
                    if f2 == 1 and w2 == 0:
                        d["hw_arch"] = v2          # raw ProtoHEFHwArch enum value
                    elif f2 == 2 and w2 == 0:
                        d["timestamp"] = v2
                    elif f2 == 3 and w2 == 2:
                        d["sdk_version"] = b[v2[0]:v2[1]].decode("utf-8", "replace")[:200]
                    elif f2 == 4 and w2 == 0:
                        d["hef_proto_version"] = v2
            elif fn == 2 and wt == 2:
                names = [x for x in _pb_strings(b, v[0], min(v[1], v[0] + (1 << 20)), cap=200)
                         if re.fullmatch(r"[A-Za-z0-9_.\-]+(/[A-Za-z0-9_.\-]+)*", x)]
                d.setdefault("network_names", [])
                for n in names:
                    if n not in d["network_names"] and len(d["network_names"]) < 12:
                        d["network_names"].append(n)
                break
    except (IndexError, ValueError):
        d["proto_error"] = True
    return d


def _cpio_newc(b: bytes, start: int, cap: int = 64) -> dict:
    out = {}
    o = start
    while len(out) < cap and b[o:o + 6] == b"070701":
        try:
            f = [int(b[o + 6 + 8 * i:o + 14 + 8 * i], 16) for i in range(13)]
        except ValueError:
            break
        fs, ns = f[6], f[11]
        if ns < 1 or ns > 4096:
            break
        name = b[o + 110:o + 110 + ns - 1].decode("utf-8", "replace")
        d = (o + 110 + ns + 3) & ~3
        if d + fs > len(b):
            break
        if name == "TRAILER!!!":
            break
        out[name] = (d, fs)
        o = (d + fs + 3) & ~3
    return out


def parse_rpk(b: bytes) -> dict:
    """Sony IMX500 network package (.rpk, as consumed by picamera2/rpicam-apps): blocks starting with the ASCII
    magic '9464', the DNN parameters (a flatbuffer stored as byte-swapped 32-bit words) and a cpio (newc)
    archive with network_info.txt (key=value) and network_intrinsics (JSON). The network weights are opaque."""
    d = {"rpk_magic_ok": b[:4] == RPK_MAGIC}
    w = b[:0x4000]
    sw = b"".join(w[i:i + 4][::-1] for i in range(0, len(w) - 3, 4))
    strs = [x.decode() for x in re.findall(rb"[\x20-\x7e]{5,128}", sw)]
    tens = [x for x in strs if re.fullmatch(r"[\w./\-]+:\d+", x)]
    names = [x for x in strs if x not in tens and re.fullmatch(r"[A-Za-z][\w.\-]{5,}", x) and not x.isdigit()]
    if names:
        d["network_name"] = names[0]
    d["tensor_names"] = sorted(set(tens))[:16]
    pos = b.rfind(b"070701")
    # walk back to the first entry of the trailing cpio archive
    first = None
    o = 0
    while True:
        o = b.find(b"070701", o)
        if o < 0:
            break
        if _cpio_newc(b, o):
            first = o
            break
        o += 6
    if first is not None:
        ents = _cpio_newc(b, first)
        d["cpio_entries"] = sorted(ents)
        if "network_info.txt" in ents:
            a, n = ents["network_info.txt"]
            kv = {}
            for line in b[a:a + min(n, 65536)].decode("utf-8", "replace").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip()
            d["network_info"] = {k: kv[k] for k in ("version", "networkID", "networkType", "networkNum",
                                                     "inputTensorWidth", "inputTensorHeight", "inputTensorFormat")
                                 if k in kv}
        if "network_intrinsics" in ents:
            a, n = ents["network_intrinsics"]
            raw = b[a:a + min(n, 1 << 20)].split(b"\0")[0]
            try:
                j = json.loads(raw)
                labels = (j.get("classes") or {}).get("labels") or []
                d["intrinsics"] = {"task": j.get("task"), "inference_rate": j.get("inference_rate"),
                                   "n_labels": len(labels), "keys": sorted(j)[:20]}
            except ValueError:
                d["intrinsics_error"] = True
    del pos
    return d


def identify_container(path: str, b: bytes) -> dict | None:
    """Recognise vendor accelerator model containers. Returns format, size, sha256, entropy and the header
    fields that are documented / readable without executing anything; the compiled network itself stays opaque."""
    low = path.lower()
    kind = None
    if low.endswith(".hef") or (len(b) >= 4 and struct.unpack_from(">I", b, 0)[0] == HEF_MAGIC):
        kind = "hailo-hef"
    elif low.endswith(".rpk") or (b[:4] == RPK_MAGIC and b"network_info.txt" in b[-(1 << 20):]):
        kind = "imx500-rpk"
    elif low.endswith(".fpk") and b[:4] == RPK_MAGIC:
        kind = "imx500-fpk"
    if kind is None:
        return None
    info = {"format": kind, "size": len(b), "sha256": hashlib.sha256(b).hexdigest(), "magic": b[:8].hex(),
            "entropy_first_1MiB": round(_entropy(b[:1 << 20]), 3), "opaque": True}
    if kind == "hailo-hef":
        info.update(parse_hef(b))
    elif kind == "imx500-rpk":
        info.update(parse_rpk(b))
    else:
        info["rpk_magic_ok"] = True
    return info


# ---- integration helpers (called from cli.analyse; see edgeai STATUS for the proposed diff) -----------------

STATIC_TFLM = (b"tensorflow/lite/micro", b"esp-tflite-micro", b"tflite::MicroInterpreter")
MAX_FLAT = 64 << 20


def _model_entry(fmt_info: dict, path: str) -> dict:
    m = {k: v for k, v in fmt_info.items() if k not in ("subgraphs", "length", "offset", "aibom_meta")}
    m["path"] = path
    return m


def discover_flat(image: str, max_bytes: int = MAX_FLAT) -> dict:
    """AI evidence for a flat binary with no file system (MCU app image): TFLite models carved out of it, and a
    statically linked TFLite-Micro runtime recognised from its source-path strings. Same shape as aibom.discover."""
    import os
    out = {"models": [], "runtimes": {}}
    if os.path.islink(image) or os.path.getsize(image) > max_bytes:
        return out
    with open(image, "rb") as f:
        b = f.read()
    base = os.path.basename(image)
    for m in carve_tflite(b):
        e = _model_entry(m, f"{base}@0x{m['offset']:x}")
        e.update(size=m["length"], carved_from=base, offset=m["offset"])
        out["models"].append(e)
    if any(s in b for s in STATIC_TFLM):
        out["runtimes"]["tensorflow-lite"] = {"files": [base], "version": None, "linkage": "static (TFLite Micro)"}
    return out


def extend(ai: dict, ev, max_file: int = MAX_FLAT) -> dict:
    """Add to aibom.discover() output: vendor accelerator containers (.hef, .rpk) and TFLite models embedded in
    other files (e.g. linked into an ELF's .rodata). Files already reported as models are skipped."""
    import os
    seen = {m["path"] for m in ai["models"]}
    for path, rec in sorted(ev.files.items()):
        if path in seen or rec.get("kind") not in ("model", "data", "elf") or not 64 <= rec.get("size", 0) <= max_file:
            continue
        full = os.path.join(ev.root, path)
        if os.path.islink(full):
            continue
        with open(full, "rb") as f:
            b = f.read()
        info = identify_container(path, b)
        if info:
            if info["format"] != "imx500-fpk":     # sensor firmware / loader, not a network
                ai["models"].append(_model_entry(info, path))
            continue
        if b"TFL3" in b:
            for m in carve_tflite(b):
                if m["offset"] == 0 and m["length"] == len(b):
                    continue          # a whole-file model is aibom.discover's job
                e = _model_entry(m, f"{path}@0x{m['offset']:x}")
                e.update(size=m["length"], carved_from=path, offset=m["offset"])
                ai["models"].append(e)
                if rec.get("kind") == "elf" and any(s in b for s in STATIC_TFLM):
                    ai["runtimes"].setdefault("tensorflow-lite", {"files": [], "version": None,
                                                                  "linkage": "static (TFLite Micro)"})["files"].append(path)
    return ai
