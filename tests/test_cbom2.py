"""cbom2 rules: positive and negative controls for every new mechanism, plus guard-off controls that show each
guard changes the result (the same input passes with the rule off and fails with it on, or the reverse)."""
import copy
import os
import random
import struct

from bomcheck import cbom, cbom_ext as X, evidence

MD5T = [int(w, 16) for w in ("d76aa478 e8c7b756 242070db c1bdceee f57c0faf 4787c62a a8304613 fd469501").split()]
SHA1K = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6, 0xC3D2E1F0]
RULES = cbom.load_rules()
V2 = RULES["v2"]
LEAVES = {k.encode(): a for k, a in V2["kernel_api_leaves"].items() if not k.startswith("_")}


def _filler(n, seed=1):
    rnd = random.Random(seed)
    return bytes(rnd.getrandbits(8) for _ in range(n))


# ---- 1. kernel crypto-API names -------------------------------------------------------------------------------
def test_kernel_api_names_positive():
    blob = b"\0authenc(hmac(sha1),cbc(des3_ede))\0" + b"\0alias=crypto-md5\0" + b"\0ecb(arc4)\0des\0"
    got = X.kernel_api_algs(blob, LEAVES)
    assert set(got) == {"SHA-1", "3DES", "MD5", "RC4", "DES"}


def test_kernel_api_names_negative():
    blob = (b"\0destination\0alias=platform:des\0sha1sum\0sha256\0hmac(sha256)\0md5 mismatch\0"
            b"\0of:Ndes\0Des\0descriptor(%d)\0")
    assert X.kernel_api_algs(blob, LEAVES) == {}


def test_kernel_lib_symbols():
    syms = {k: a for k, a in V2["kernel_lib_symbols"].items() if not k.startswith("_")}
    assert X.kernel_symbol_algs(b"\0des3_ede_encrypt\0des_encrypt\0", syms) == {"3DES": "des3_ede_encrypt", "DES": "des_encrypt"}
    assert X.kernel_symbol_algs(b"\0my_des_encrypt_wrapper\0", syms) == {}


# ---- 3. symbol tokens -----------------------------------------------------------------------------------------
def test_symbol_tokens_positive():
    tm = V2["symbol_tokens"]["map"]
    for sym, alg in (("DesEncrypt", "DES"), ("MD5Init", "MD5"), ("SHA1Update", "SHA-1"), ("uuid_generate_md5", "MD5"),
                     ("mbedtls_ssl_conf_arc4_support", "RC4"), ("EVP_des_ede3_cbc", "3DES"), ("PPP_des_ecb", "DES"), ("md5sum_file", "MD5"), ("sha1sum", "SHA-1")):
        assert X.symbol_token_alg(sym, tm, set()) == alg, sym


def test_symbol_tokens_negative():
    tm = V2["symbol_tokens"]["map"]
    for sym in ("destroy_bundle", "describe", "desc_alloc", "rsa_sign", "Destination", "dsactl_x", "sha256_init"):
        assert X.symbol_token_alg(sym, tm, set()) is None, sym


# ---- 4. round constants as immediates -------------------------------------------------------------------------
MD5SPEC = V2["immediate_constants"]["MD5"]
SHA1SPEC = V2["immediate_constants"]["SHA-1"]


def _x86_like(words, gap=37):
    out = b""
    for w in words:
        out += _filler(gap, w & 0xFF) + struct.pack("<I", w)
    return _filler(500) + out + _filler(500)


def test_x86_immediates_positive_and_negative():
    assert X.windowed_constants(_x86_like(MD5T[:6]), MD5SPEC, "x86_64", "<")
    assert not X.windowed_constants(_x86_like(MD5T[:5]), MD5SPEC, "x86_64", "<")          # below the minimum
    far = b"".join(_filler(20000, i) + struct.pack("<I", w) for i, w in enumerate(MD5T[:6]))
    assert not X.windowed_constants(far, MD5SPEC, "x86_64", "<")                          # outside the window
    assert X.windowed_constants(_x86_like(SHA1K[:3] + [SHA1K[3]]), SHA1SPEC, "x86_64", "<")
    ripemd_like = _x86_like([0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E, 0x50A28BE6])
    assert not X.windowed_constants(ripemd_like, SHA1SPEC, "x86_64", "<")                  # no SHA-1-only constant


def _a64(v, rd=3, swap_rd=False):
    lo, hi = v & 0xFFFF, v >> 16
    movz = 0x52800000 | (lo << 5) | rd
    movk = 0x72A00000 | (hi << 5) | (rd + 1 if swap_rd else rd)
    return struct.pack("<II", movz, 0xD503201F) + struct.pack("<I", movk)  # movz, nop, movk


def test_aarch64_movz_movk():
    blob = _filler(64) + b"".join(_a64(w) + struct.pack("<I", 0xD503201F) for w in MD5T[:6]) + _filler(64)
    assert X.windowed_constants(blob, MD5SPEC, "aarch64", "<")
    assert not X.windowed_constants(blob, MD5SPEC, "mips", "<")                            # decoder is per-ISA
    bad = _filler(64) + b"".join(_a64(w, swap_rd=True) + struct.pack("<I", 0xD503201F) for w in MD5T[:6]) + _filler(64)
    assert not X.windowed_constants(bad, MD5SPEC, "aarch64", "<")                          # halves in different regs


def _mips(v, endian, rt=8, addiu=False):
    lo, hi = v & 0xFFFF, v >> 16
    if addiu and lo & 0x8000:
        hi = (hi + 1) & 0xFFFF
    lui = (0x0F << 26) | (rt << 16) | hi
    op = (0x09 if addiu else 0x0D) << 26
    second = op | (rt << 21) | (9 << 16) | lo
    return struct.pack(endian + "III", lui, 0, second)


def test_mips_lui_ori_addiu_both_endians():
    for endian in (">", "<"):
        for addiu in (False, True):
            blob = (b"\0" * 64) + b"".join(_mips(w, endian, addiu=addiu) for w in MD5T[:6]) + (b"\0" * 64)
            assert X.windowed_constants(blob, MD5SPEC, "mips", endian), (endian, addiu)
    # lui with the hi half alone (no matching ori/addiu) is not a constant
    lone = b"".join(struct.pack(">I", (0x0F << 26) | (8 << 16) | (w >> 16)) + b"\0" * 12 for w in MD5T[:6])
    assert not X.windowed_constants(lone, MD5SPEC, "mips", ">")


def _arm_a1(v, rd=2):
    lo, hi = v & 0xFFFF, v >> 16
    movw = 0xE3000000 | ((lo >> 12) << 16) | (rd << 12) | (lo & 0xFFF)
    movt = 0xE3400000 | ((hi >> 12) << 16) | (rd << 12) | (hi & 0xFFF)
    return struct.pack("<II", movw, movt)


def _thumb_t3(v, rd=2):
    def enc(base, imm):
        hw1 = base | (((imm >> 11) & 1) << 10) | (imm >> 12)
        hw2 = (((imm >> 8) & 7) << 12) | (rd << 8) | (imm & 0xFF)
        return struct.pack("<HH", hw1, hw2)
    return enc(0xF240, v & 0xFFFF) + enc(0xF2C0, v >> 16)


def test_arm_movw_movt_a1_and_thumb():
    for enc in (_arm_a1, _thumb_t3):
        blob = (b"\0" * 64) + b"".join(enc(w) + b"\0" * 8 for w in MD5T[:6]) + (b"\0" * 64)
        assert X.windowed_constants(blob, MD5SPEC, "arm", "<"), enc.__name__
        mixed = (b"\0" * 64) + b"".join(enc(w, rd=2)[:4] + enc(w, rd=5)[4:] + b"\0" * 8 for w in MD5T[:6])
        assert not X.windowed_constants(mixed, MD5SPEC, "arm", "<"), enc.__name__


def test_random_bytes_do_not_trigger():
    blob = _filler(1 << 20, seed=7)
    for mach, en in (("x86_64", "<"), ("aarch64", "<"), ("arm", "<"), ("mips", ">"), ("mips", "<")):
        assert not X.windowed_constants(blob, MD5SPEC, mach, en)
        assert not X.windowed_constants(blob, SHA1SPEC, mach, en)


# ---- 5. scripts -----------------------------------------------------------------------------------------------
STAGE2 = "for binary in \\\n\t/bin/busybox /bin/ash \\\n\tmd5sum hexdump cat \\\n\tls; do\n\tinstall_bin $binary\ndone\n"
CALLER = 'id="$(echo "$ssid" | md5sum | head -c 8)"\n'


def test_for_wordlist_exclusion():
    lines = X.logical_lines(STAGE2)
    pos = [(ln, ln.find("md5sum")) for ln in lines if "md5sum" in ln]
    assert pos and all(X.in_for_wordlist(ln, p) for ln, p in pos)
    ln = X.logical_lines(CALLER)[0]
    assert not X.in_for_wordlist(ln, ln.find("md5sum"))


def test_modules_d_names():
    assert X.modules_d_names(b"# comment\ncrypto-hw-eip93\n\ndrbg  \njitterentropy_rng\n") == \
        ["crypto_hw_eip93", "drbg", "jitterentropy_rng"]


# ---- end to end through discover(), with the v2 rules on and off -----------------------------------------------
def _rootfs(tmp_path):
    r = tmp_path / "rootfs"
    (r / "lib/modules/6.6.1").mkdir(parents=True)
    (r / "etc/modules.d").mkdir(parents=True)
    (r / "lib/upgrade").mkdir(parents=True)
    (r / "lib/netifd").mkdir(parents=True)
    (r / "usr/share/ucode").mkdir(parents=True)
    ko = b"\x7fELF\x01\x01\x01" + b"\0" * 60 + b"\0cbc(des3_ede)\0hmac(sha1)\0alias=crypto-des3_ede\0"
    (r / "lib/modules/6.6.1/foo-hw-crypto.ko").write_bytes(ko)
    (r / "lib/modules/6.6.1/plain.ko").write_bytes(b"\x7fELF\x01\x01\x01" + b"\0" * 60 + b"\0sha256\0destination\0")
    (r / "etc/modules.d/50-foo").write_text("foo-hw-crypto\n")
    (r / "etc/modules.d/51-plain").write_text("plain\n")
    (r / "lib/upgrade/stage2").write_text("#!/bin/sh\n" + STAGE2)
    (r / "lib/netifd/caller.sh").write_text("#!/bin/sh\n" + CALLER)
    (r / "lib/netifd/wep.sh").write_text('#!/bin/sh\nappend cfg "wep_key0=$key"\n')
    (r / "lib/netifd/nowep.sh").write_text('#!/bin/sh\necho "WEP is not supported"\n')
    (r / "usr/share/ucode/iface.uc").write_text("switch (enc) {\ncase 'tkip':\n\tconfig.wpa_pairwise = 'TKIP';\n}\n")
    (r / "usr/share/ucode/names.uc").write_text("const rsn_cipher = [ 'NONE', 'WEP-40', 'TKIP', 'CCMP' ];\n")
    return str(r)


def _pairs(cx):
    return {f"{a}|{u}" for a, v in cx["algorithms"].items() for u in v["users"] + v["providers"]}


def test_discover_v2_on_off(tmp_path):
    root = _rootfs(tmp_path)
    ev = evidence.collect(root)
    on = _pairs(cbom.discover(ev, rules=cbom.load_rules()))
    off_rules = copy.deepcopy(cbom.load_rules())
    del off_rules["v2"]
    off = _pairs(cbom.discover(ev, rules=off_rules))
    want_on = {"3DES|lib/modules/6.6.1/foo-hw-crypto.ko", "SHA-1|lib/modules/6.6.1/foo-hw-crypto.ko",
               "3DES|etc/modules.d/50-foo", "SHA-1|etc/modules.d/50-foo", "MD5|lib/netifd/caller.sh",
               "WEP|lib/netifd/wep.sh", "TKIP|usr/share/ucode/iface.uc"}
    assert want_on <= on, want_on - on
    # negative controls: a module with no deprecated names, its modules.d entry, the md5sum word list, UI-name arrays
    for neg in ("SHA-1|lib/modules/6.6.1/plain.ko", "SHA-1|etc/modules.d/51-plain", "MD5|lib/upgrade/stage2",
                "WEP|lib/netifd/nowep.sh", "TKIP|usr/share/ucode/names.uc", "WEP|usr/share/ucode/names.uc"):
        assert neg not in on, neg
    # guard-off controls: without v2 the new evidence disappears and the for-list false positive comes back
    assert not (want_on - {"MD5|lib/netifd/caller.sh"}) & off
    assert "MD5|lib/upgrade/stage2" in off
