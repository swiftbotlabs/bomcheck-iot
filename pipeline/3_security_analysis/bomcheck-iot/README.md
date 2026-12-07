# bomcheck-iot: security analysis

The checks compare what the BOMs declare with what the bytes show. There are 38 finding classes; the
list is in `bomcheck/findings.py` and in the README of the repository root.

| Module | Checks |
|---|---|
| `bomcheck/sbomcheck.py` | Missing, phantom and wrong-version components; undeclared bundled or linked libraries; executables no package owns; file integrity; licence and identifier quality; NTIA minimum elements; CycloneDX schema validity. |
| `bomcheck/refcheck.py` | With `--reference`: the inventory is rebuilt from the bytes and the publisher's signed packages, so a stale, edited or deleted package database cannot hide a wrong BOM. The device database is compared separately (`SBOM-DEVICE-DB-CONFLICT`). |
| `bomcheck/cbom.py` | Crypto evidence: imported symbols, constant tables, protocol strings, cipher settings in scripts and kernel modules. Certificates and keys are parsed for size, signature hash, expiry and private-key exposure. Compared with a declared CBOM, and across BOMs: every crypto provider must appear in the SBOM with the right version. |
| `bomcheck/aibom.py`, `bomcheck/carve.py` | Model files (TFLite, ONNX, GGUF, safetensors), including models linked into flat microcontroller images, and AI runtimes. Compared with a declared AI-BOM by hash, metadata and runtime consistency. Unowned high-entropy blobs are flagged as possible encrypted models. |
| `bomcheck/vulns.py` | Optional. Declared CPEs are matched against a cached NVD snapshot. |

Every finding states its evidence (paths, symbols, hashes) and a verification level:

- `automated`: decided from the bytes;
- `needs-review`: evidence that a person should confirm;
- `unverifiable`: the claim cannot be checked from this image, and the finding says why.

The JBomAudit categories map as follows:
- "dependency the SBOM should have declared" maps to `SBOM-MISSING-COMPONENT`, `SBOM-UNDECLARED-DEPENDENCY` and
  `XBOM-CRYPTO-LIB-UNDECLARED`;
- "declared dependency that is not there" maps to `SBOM-PHANTOM-COMPONENT`.
