"""CBOM evidence rules added in v2 (cbom2). Each rule is a general mechanism, configured in rules/crypto.json under
"v2"; the mechanism of every rule is stated in its docstring and in the JSON "_why" fields.

All functions are pure readers of file bytes; nothing from the firmware tree is executed."""
from __future__ import annotations

import os
import re
import struct

# ---------------------------------------------------------------------------------------------------------------
# 1. Linux kernel crypto API names in kernel modules
# A module that registers or requests an algorithm carries its crypto-API name as a NUL-terminated string:
# cra_name ("des3_ede"), template expressions ("authenc(hmac(sha1),cbc(des))") and module aliases
# ("alias=crypto-md5"). The leaves of such an expression name the primitives the module implements or invokes.
_KSTR = re.compile(rb"(?<=\x00)([a-z0-9_(),=-]{3,96})(?=\x00)")
_SPEC = re.compile(rb"[a-z0-9_-]+(?:\([a-z0-9_(),-]+\))?")


def kernel_api_algs(data: bytes, leaves: dict) -> dict:
    """{alg: first matching string} for crypto-API names in a .ko image."""
    out = {}
    for m in _KSTR.finditer(data):
        s = m.group(1)
        if s.startswith(b"alias="):
            s = s[6:]
            if s.startswith(b"crypto-"):
                s = s[7:]
            else:
                continue            # platform:/of: aliases are device ids, not algorithm names
        if b"=" in s or not _SPEC.fullmatch(s) or s.count(b"(") != s.count(b")"):
            continue
        for tok in re.split(rb"[(),]", s):
            if tok in leaves:
                out.setdefault(leaves[tok], s.decode())
    return out


def kernel_symbol_algs(data: bytes, syms: dict) -> dict:
    """Kernel crypto-library functions (lib/crypto: des_encrypt, arc4_crypt, sha1_transform ...) named in a module's
    symbol/ksymtab string tables: the module exports (implements) or imports (calls) that primitive."""
    out = {}
    for name, alg in syms.items():
        if b"\x00" + name.encode() + b"\x00" in data:
            out.setdefault(alg, name)
    return out


# ---------------------------------------------------------------------------------------------------------------
# 2. /etc/modules.d entries: a boot-time module list loads the named modules, so it configures whatever
#    primitives those modules (as found in this image) implement.
def modules_d_names(data: bytes) -> list[str]:
    names = []
    for line in data.decode("latin-1").splitlines()[:200]:
        line = line.split("#", 1)[0].strip()
        if line:
            names.append(line.split()[0].replace("-", "_"))
    return names


# ---------------------------------------------------------------------------------------------------------------
# 3. Dynamic-symbol tokens: an exported or imported function whose identifier names a primitive as a whole token
#    (md5, SHA1, Des, arc4 ...) is that primitive's API (uuid_generate_md5, MD5Init, DesEncrypt, PPP_sha1).
_CAMEL = re.compile(r"[A-Z]+[0-9]*(?![a-z])|[A-Z]?[a-z]+[0-9]*|[0-9]+")


def symbol_tokens(sym: str) -> list[str]:
    toks = []
    for part in re.split(r"[^A-Za-z0-9]+", sym):
        toks += [t.lower() for t in _CAMEL.findall(part)]
    return toks


def symbol_token_alg(sym: str, tokmap: dict, stop: set) -> str | None:
    toks = symbol_tokens(sym)
    if not toks or any(t in stop for t in toks):
        return None
    hit = [tokmap[t] for t in toks if t in tokmap]
    if not hit:
        return None
    if "3DES" in hit:
        return "3DES"
    return hit[0]


# ---------------------------------------------------------------------------------------------------------------
# 4. Round constants as instruction immediates. Hash round constants are emitted as table words (raw LE/BE) or as
#    instruction immediates: whole imm32 on x86, split 16-bit halves on aarch64 (movz/movk), ARM (movw/movt, A1 and
#    Thumb-2) and MIPS (lui + ori/addiu). Several distinct round constants of one algorithm close together are that
#    algorithm's compression function.
def _raw_offsets(data, v, cap):
    out = []
    for b in (struct.pack("<I", v), struct.pack(">I", v)):
        i = data.find(b)
        while i >= 0 and len(out) < cap:
            out.append(i)
            i = data.find(b, i + 1)
    return out


def _a64(data, v, cap):
    """aarch64 LE: movz Rd,#lo + movk Rd,#hi,lsl16, or movz Rd,#hi,lsl16 + movk Rd,#lo (W or X)."""
    hi, lo = v >> 16, v & 0xFFFF
    out = []

    def pat(base, imm):
        b = struct.pack("<I", base | (imm << 5))
        lo_b, hi_b = b[0] & 0xE0, (b[0] & 0xE0) | 0x1F
        return re.compile(b"[" + re.escape(bytes([lo_b])) + b"-" + re.escape(bytes([hi_b])) + b"]" + re.escape(b[1:]), re.S)
    for first_base, first_imm, second_base, second_imm in ((0x52800000, lo, 0x72A00000, hi), (0x52A00000, hi, 0x72800000, lo)):
        for wide in (0, 0x80000000):
            r1, r2 = pat(first_base | wide, first_imm), pat(second_base | wide, second_imm)
            for m in r2.finditer(data):
                p = m.start()
                if p % 4:
                    continue
                rd = data[p] & 0x1F
                lo_win, hi_win = max(0, p - 64), p + 64
                for m1 in r1.finditer(data, lo_win, hi_win):
                    if m1.start() % 4 == 0 and data[m1.start()] & 0x1F == rd:
                        out.append(p)
                        break
                if len(out) >= cap:
                    return out
    return out


def _arm(data, v, cap, endian):
    """ARM A1 movw/movt (cond AL) and Thumb-2 T3 movw/movt pairs with the same Rd."""
    hi, lo = v >> 16, v & 0xFFFF
    out = []
    if endian != "<":
        return out

    # A1: word = 0xE3000000 | (opc<<20) | imm4<<16 | Rd<<12 | imm12 ; opc 0x0 movw, 0x4 movt
    def a1pat(opc, imm):
        imm4, imm12 = imm >> 12, imm & 0xFFF
        b0 = imm12 & 0xFF
        b2 = (opc << 4) | imm4
        return re.compile(re.escape(bytes([b0])) + b"(.)" + re.escape(bytes([b2, 0xE3])), re.S), imm12 >> 8

    rw, nw = a1pat(0x0, lo)
    rt, nt = a1pat(0x4, hi)
    for m in rt.finditer(data):
        p = m.start()
        if p % 4 or (data[p + 1] & 0x0F) != nt:
            continue
        rd = data[p + 1] >> 4
        for m1 in rw.finditer(data, max(0, p - 64), p + 64):
            q = m1.start()
            if q % 4 == 0 and (data[q + 1] & 0x0F) == nw and data[q + 1] >> 4 == rd:
                out.append(p)
                break
        if len(out) >= cap:
            return out

    # Thumb-2 T3: hw1 = 0xF240|i<<10|imm4 (movw) / 0xF2C0|... (movt); hw2 = imm3<<12 | Rd<<8 | imm8
    def t3(base, imm):
        imm4, i, imm3, imm8 = imm >> 12, (imm >> 11) & 1, (imm >> 8) & 7, imm & 0xFF
        hw1 = base | (i << 10) | imm4
        return re.compile(re.escape(struct.pack("<H", hw1)) + re.escape(bytes([imm8])) + b"(.)", re.S), imm3

    tw, i3w = t3(0xF240, lo)
    tt, i3t = t3(0xF2C0, hi)
    for m in tt.finditer(data):
        p = m.start()
        b = data[p + 3]
        if p % 2 or (b >> 4) != i3t:
            continue
        rd = b & 0x0F
        for m1 in tw.finditer(data, max(0, p - 64), p + 64):
            q = m1.start()
            if q % 2 == 0 and (data[q + 3] >> 4) == i3w and (data[q + 3] & 0x0F) == rd:
                out.append(p)
                break
        if len(out) >= cap:
            return out
    return out


def _mips(data, v, cap, endian):
    """MIPS lui rt,%hi + ori rX,rt,%lo (hi unadjusted) or addiu rX,rt,%lo (hi adjusted for sign) within 64 bytes."""
    hi, lo = v >> 16, v & 0xFFFF
    out = []
    fmt = endian + "I"
    for opc, h in ((0x0D, hi), (0x09, (hi + (1 if lo & 0x8000 else 0)) & 0xFFFF)):
        hb = struct.pack(">H", h) if endian == ">" else struct.pack("<H", h)
        lb = struct.pack(">H", lo) if endian == ">" else struct.pack("<H", lo)
        # lui: opcode 0x0F, rs 0 -> top byte 0x3C, next byte = rt (0..31)
        if endian == ">":
            rl = re.compile(b"\x3c[\x00-\x1f]" + re.escape(hb), re.S)
            ro = re.compile(bytes([0x5B, opc << 2, 0x2D, (opc << 2) | 3, 0x5D]) + b"." + re.escape(lb), re.S)
        else:
            rl = re.compile(re.escape(hb) + b"[\x00-\x1f]\x3c", re.S)
            ro = re.compile(re.escape(lb) + b"." + bytes([0x5B, opc << 2, 0x2D, (opc << 2) | 3, 0x5D]), re.S)
        for m in rl.finditer(data):
            p = m.start()
            if p % 4:
                continue
            rt = (struct.unpack_from(fmt, data, p)[0] >> 16) & 0x1F
            for m1 in ro.finditer(data, max(0, p - 64), p + 68):
                q = m1.start()
                if q % 4:
                    continue
                w = struct.unpack_from(fmt, data, q)[0]
                if (w >> 26) == opc and ((w >> 21) & 0x1F) == rt and (w & 0xFFFF) == lo:
                    out.append(p)
                    break
            if len(out) >= cap:
                return out
    return out


def const_offsets(data: bytes, v: int, machine: str, endian: str, cap: int = 64) -> list[int]:
    out = _raw_offsets(data, v, cap)
    if machine == "aarch64":
        out += _a64(data, v, cap)
    elif machine == "arm":
        out += _arm(data, v, cap, endian)
    elif machine == "mips":
        out += _mips(data, v, cap, endian)
    return out


def windowed_constants(data: bytes, spec: dict, machine: str, endian: str) -> bool:
    """True if >= spec['min'] distinct constants of spec['words'] occur within spec['window'] bytes, and every
    constant in spec.get('require', []) is among them."""
    words = [int(w, 16) for w in spec["words"]]
    need = {int(w, 16) for w in spec.get("require", [])}
    hits = []
    for w in words:
        for p in const_offsets(data, w, machine, endian):
            hits.append((p, w))
    if len({w for _, w in hits}) < spec["min"]:
        return False
    hits.sort()
    win = spec["window"]
    j = 0
    cnt: dict = {}
    for i, (p, w) in enumerate(hits):
        cnt[w] = cnt.get(w, 0) + 1
        while hits[j][0] < p - win:
            cnt[hits[j][1]] -= 1
            if not cnt[hits[j][1]]:
                del cnt[hits[j][1]]
            j += 1
        if len(cnt) >= spec["min"] and need <= set(cnt):
            return True
    return False


# ---------------------------------------------------------------------------------------------------------------
# 5. Shell / ucode script parsing helpers
def logical_lines(text: str) -> list[str]:
    """Join backslash-continued lines (a continued line's words are arguments of the first line's command)."""
    return re.sub(r"\\\r?\n", " ", text).splitlines()


_FOR_LIST = re.compile(r"\bfor\s+\w+\s+in\s+([^;]*)(;|\s+do\b|$)")


def in_for_wordlist(line: str, pos: int) -> bool:
    """True if pos lies inside the word list of a shell `for NAME in WORDS` loop: a list of names, not a call."""
    for m in _FOR_LIST.finditer(line):
        if m.start(1) <= pos < m.end(1):
            return True
    return False


def near_lines(lines: list[str], i: int, rx: re.Pattern, k: int) -> bool:
    return any(rx.search(lines[j]) for j in range(max(0, i - k), min(len(lines), i + k + 1)))


def ko_name(path: str) -> str:
    return os.path.basename(path)[:-3].replace("-", "_")
