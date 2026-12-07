"""Minimal, dependency-free ELF reader: class/endianness/machine, DT_NEEDED,
DT_SONAME, and defined/imported dynamic symbols. Robust to truncated files."""
from __future__ import annotations

import struct

MACHINES = {3: "x86", 8: "mips", 20: "ppc", 40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv"}


class ElfInfo:
    __slots__ = ("bits", "endian", "machine", "etype", "needed", "soname", "defined", "imported", "stripped")

    def __init__(self):
        self.bits = 0
        self.endian = "<"
        self.machine = "?"
        self.etype = 0
        self.needed: list[str] = []
        self.soname: str | None = None
        self.defined: set[str] = set()
        self.imported: set[str] = set()
        self.stripped = True


def is_elf(head: bytes) -> bool:
    return head[:4] == b"\x7fELF"


def parse(data: bytes) -> ElfInfo | None:
    if not is_elf(data) or len(data) < 52:
        return None
    e = ElfInfo()
    e.bits = 64 if data[4] == 2 else 32
    e.endian = "<" if data[5] == 1 else ">"
    en = e.endian
    try:
        e.etype, mach = struct.unpack_from(en + "HH", data, 16)
        e.machine = MACHINES.get(mach, str(mach))
        if e.bits == 32:
            shoff, = struct.unpack_from(en + "I", data, 32)
            shentsize, shnum, shstrndx = struct.unpack_from(en + "HHH", data, 46)
        else:
            shoff, = struct.unpack_from(en + "Q", data, 40)
            shentsize, shnum, shstrndx = struct.unpack_from(en + "HHH", data, 58)
        secs = []
        for i in range(shnum):
            o = shoff + i * shentsize
            if o + shentsize > len(data):
                break
            if e.bits == 32:
                name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(en + "IIIIIIIIII", data, o)
            else:
                name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(en + "IIQQQQIIQQ", data, o)
            secs.append((name, typ, off, size, link, entsize))
        for name, typ, off, size, link, entsize in secs:
            if typ == 2:  # SHT_SYMTAB present => not stripped
                e.stripped = False
        for name, typ, off, size, link, entsize in secs:
            if typ == 6 and link < len(secs):  # SHT_DYNAMIC
                stroff, strsize = secs[link][2], secs[link][3]
                step = 8 if e.bits == 32 else 16
                fmt = en + ("ii" if e.bits == 32 else "qq")
                for p in range(off, min(off + size, len(data) - step + 1), step):
                    tag, val = struct.unpack_from(fmt, data, p)
                    if tag == 0:
                        break
                    if tag in (1, 14) and val < strsize:
                        s = _cstr(data, stroff + val)
                        if tag == 1:
                            e.needed.append(s)
                        else:
                            e.soname = s
            if typ == 11 and link < len(secs):  # SHT_DYNSYM
                stroff = secs[link][2]
                step = entsize or (16 if e.bits == 32 else 24)
                for p in range(off + step, min(off + size, len(data) - step + 1), step):
                    if e.bits == 32:
                        st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(en + "IIIBBH", data, p)
                    else:
                        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(en + "IBBHQQ", data, p)
                    if not st_name:
                        continue
                    s = _cstr(data, stroff + st_name)
                    (e.imported if st_shndx == 0 else e.defined).add(s)
        if not secs or (not e.needed and not e.defined and not e.imported):
            _from_phdrs(data, e)
    except struct.error:
        pass
    return e


def _from_phdrs(data: bytes, e: "ElfInfo") -> None:
    """Section headers are removed by sstrip (OpenWrt): use PT_LOAD/PT_DYNAMIC."""
    en = e.endian
    if e.bits == 32:
        phoff, = struct.unpack_from(en + "I", data, 28)
        phentsize, phnum = struct.unpack_from(en + "HH", data, 42)
    else:
        phoff, = struct.unpack_from(en + "Q", data, 32)
        phentsize, phnum = struct.unpack_from(en + "HH", data, 54)
    loads, dyn = [], None
    for i in range(phnum):
        o = phoff + i * phentsize
        if o + phentsize > len(data):
            break
        if e.bits == 32:
            typ, off, vaddr, paddr, filesz, memsz, flags, align = struct.unpack_from(en + "IIIIIIII", data, o)
        else:
            typ, flags, off, vaddr, paddr, filesz, memsz, align = struct.unpack_from(en + "IIQQQQQQ", data, o)
        if typ == 1:
            loads.append((vaddr, off, filesz))
        elif typ == 2:
            dyn = (off, filesz)
    if not dyn:
        return

    def v2o(v):
        for vaddr, off, filesz in loads:
            if vaddr <= v < vaddr + filesz:
                return off + (v - vaddr)
        return None

    step = 8 if e.bits == 32 else 16
    fmt = en + ("iI" if e.bits == 32 else "qQ")
    tags = []
    for p in range(dyn[0], min(dyn[0] + dyn[1], len(data) - step + 1), step):
        tag, val = struct.unpack_from(fmt, data, p)
        if tag == 0:
            break
        tags.append((tag, val))
    d = {}
    for t, v in tags:
        d.setdefault(t, v)
    strtab = v2o(d.get(5, 0)) if 5 in d else None
    if strtab is None:
        return
    for t, v in tags:
        if t in (1, 14):
            s = _cstr(data, strtab + v)
            if t == 1:
                e.needed.append(s)
            else:
                e.soname = s
    symtab = v2o(d.get(6, 0)) if 6 in d else None
    if symtab is None:
        return
    syment = d.get(11, 16 if e.bits == 32 else 24)
    strsz = d.get(10, 0)
    # symbol count: DT_HASH nchain, else scan until strtab (symtab precedes strtab in practice)
    nsym = None
    if 4 in d and v2o(d[4]) is not None:
        nsym = struct.unpack_from(en + "I", data, v2o(d[4]) + 4)[0]
    elif 0x70000011 in d:  # MIPS: DT_MIPS_SYMTABNO
        nsym = d[0x70000011]
    if nsym is None:
        nsym = max(0, (strtab - symtab) // syment) if strtab > symtab else 0
    nsym = min(nsym, 200000)
    for i in range(1, nsym):
        p = symtab + i * syment
        if p + syment > len(data):
            break
        if e.bits == 32:
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(en + "IIIBBH", data, p)
        else:
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(en + "IBBHQQ", data, p)
        if not st_name or (strsz and st_name >= strsz):
            continue
        s = _cstr(data, strtab + st_name)
        (e.imported if st_shndx == 0 else e.defined).add(s)


def _cstr(data: bytes, off: int, limit: int = 512) -> str:
    end = data.find(b"\0", off, off + limit)
    if end == -1:
        end = off
    return data[off:end].decode("latin-1")
