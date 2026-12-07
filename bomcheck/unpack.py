"""Firmware unpacking: locate SquashFS file systems inside vendor images
(raw sysupgrade, TRX/uImage, FIT .itb, tar sysupgrade, gzip disk images)
and extract them with unsquashfs. Plain directories and rootfs tarballs are
accepted as-is. No third-party carving tool is needed."""
from __future__ import annotations

import gzip
import os
import shutil
import struct
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field

SQUASH_MAGIC = b"hsqs"


@dataclass
class UnpackResult:
    image: str
    rootfs: str | None
    method: str
    squashfs_offsets: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    encrypted_suspect: bool = False


def _read_image(path: str) -> bytes:
    with open(path, "rb") as f:
        head = f.read(2)
    if head == b"\x1f\x8b":
        with gzip.open(path, "rb") as g:
            try:
                return g.read()
            except (OSError, EOFError):
                pass  # OpenWrt .img.gz carry trailing metadata: fall back to partial stream
        return _gunzip_tolerant(path)
    with open(path, "rb") as f:
        return f.read()


def _gunzip_tolerant(path: str) -> bytes:
    import zlib
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = bytearray()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            try:
                out += d.decompress(chunk)
            except zlib.error:
                break
            if d.eof:
                break
    return bytes(out)


def find_squashfs(blob: bytes) -> list[tuple[int, int]]:
    """Return (offset, bytes_used) of plausible SquashFS 4.x superblocks."""
    hits = []
    i = blob.find(SQUASH_MAGIC)
    while i != -1:
        if i + 96 <= len(blob):
            (inodes, mtime, block_size, frags, comp, block_log, flags, ids, major, minor) = struct.unpack_from(
                "<IIIIHHHHHH", blob, i + 4)
            bytes_used = struct.unpack_from("<Q", blob, i + 40)[0]
            if major == 4 and 0 < block_size <= (1 << 20) and block_size == (1 << block_log) \
                    and 0 < bytes_used <= len(blob) - i and 1 <= comp <= 6:
                hits.append((i, bytes_used))
        i = blob.find(SQUASH_MAGIC, i + 1)
    return hits


def entropy(blob: bytes, sample: int = 1 << 20) -> float:
    import math
    b = blob[:sample]
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def unpack(image: str, workdir: str) -> UnpackResult:
    os.makedirs(workdir, exist_ok=True)
    if os.path.isdir(image):
        return UnpackResult(image, image, "directory")
    if image.endswith((".tar.gz", ".tgz", ".tar")) and tarfile.is_tarfile(image):
        root = os.path.join(workdir, "rootfs")
        if not os.path.isdir(root):
            os.makedirs(root)
            with tarfile.open(image) as t:
                t.extractall(root, filter="data")
        return UnpackResult(image, root, "tarball")
    blob = _read_image(image)
    res = UnpackResult(image, None, "squashfs-carve")
    hits = find_squashfs(blob)
    res.squashfs_offsets = [h[0] for h in hits]
    if not hits:
        e = entropy(blob)
        res.encrypted_suspect = e > 7.95
        res.notes.append(f"no SquashFS superblock found (entropy {e:.3f} bits/byte)"
                         + ("; image looks encrypted or compressed as a whole" if res.encrypted_suspect else ""))
        return res
    # choose the largest file system (rootfs), not e.g. a small recovery fs
    off, used = max(hits, key=lambda h: h[1])
    root = os.path.join(workdir, "rootfs")
    if os.path.isdir(root) and os.listdir(root):
        res.rootfs = root
        return res
    with tempfile.NamedTemporaryFile(dir=workdir, suffix=".sqfs", delete=False) as t:
        t.write(blob[off:off + used])
        sq = t.name
    try:
        if os.path.isdir(root):
            shutil.rmtree(root)
        p = subprocess.run(["unsquashfs", "-no-xattrs", "-ignore-errors", "-quiet", "-no-progress", "-d", root, sq],
                           capture_output=True, text=True)
        if not os.path.isdir(root):
            res.notes.append("unsquashfs failed: " + (p.stderr or p.stdout)[-300:])
            return res
        res.rootfs = root
    finally:
        os.remove(sq)
    return res
