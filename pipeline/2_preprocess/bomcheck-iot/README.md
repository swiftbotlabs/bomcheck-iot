# bomcheck-iot: preprocess

Preprocessing runs inside `bomcheck verify`. Nothing has to be prepared by hand.

1. **Unpack** (`bomcheck/unpack.py`). Finds every SquashFS file system inside the vendor container (raw sysupgrade,
   TRX/uImage, FIT `.itb`, tar sysupgrade or gzip disk image) and extracts it with `unsquashfs`. Plain directories and
   rootfs tarballs are accepted as they are. An image with no recoverable file system is reported as unverifiable.
2. **Evidence** (`bomcheck/evidence.py`). Walks the root file system and records, for every regular file, its kind
   (ELF, certificate or key, model, script, data) and its SHA-256. It also reads the package database (opkg, apk v2/v3
   or dpkg), ELF linkage and version strings.
3. **Authenticated reference** (`bomcheck/reference.py`, with `--reference auto`), checked link by link:
   - The release's `sha256sums` is checked against OpenWrt's pinned usign keys (`bomcheck/rules/keys/`, copied from
     OpenWrt's keyring repository).
   - The hashes in that file pin `profiles.json`, the manifest and the target package indexes.
   - Each shared feed index carries its own signature.
   - Each package archive must match its index hash.

   Only after these checks are the files inside the packages hashed. The result is cached (`--ref-cache`), and
   `--offline` reruns from the cache alone.
4. **Sibling** (`--sibling`, optional). Another official image of the same release, accepted only if its SHA-256 is
   listed in the signed `profiles.json`.
