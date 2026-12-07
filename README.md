# bomcheck-iot

**Verify what an IoT firmware's SBOM, CBOM and AI-BOM claim against what the firmware actually contains.**

A bill of materials is only useful if it is true for the shipped bytes. `bomcheck-iot` unpacks a firmware image,
collects software, cryptographic and AI evidence from it, and checks every declared claim against that evidence,
within each BOM and across them. Each finding names the file that proves it and says whether the result is
*automated*, *needs manual review* or *unverifiable*.

On 24 official OpenWrt images (releases 23.05.5, 24.10.8 and 25.12.6; 5 targets, 8 devices) the published
CycloneDX SBOMs leave out 534 of 3,740 installed packages, among them 39 vendor firmware packages and 381 kernel
modules. OpenWrt's own build recipes trace every one to the device's package list, which the per-target SBOM does
not cover. The SBOMs also give the backported Wi-Fi stack the host kernel's version (on ath79 images) and never
declare the crypto library vendored inside the SSH server. Schema validation accepts all 24 SBOMs; NTIA scoring
flags only the missing document fields.

| | |
|---|---|
| Inputs | firmware image (sysupgrade, FIT, TRX/uImage, tar, `.img.gz`), rootfs tarball or unpacked directory; declared SBOM (CycloneDX 1.2-1.6 or SPDX 2.x JSON), CBOM and AI-BOM (CycloneDX 1.6) |
| Outputs | `report.json`, `report.sarif`, `report.md`; evidence-backed `evidence.sbom/cbom/aibom.cdx.json` (CycloneDX 1.6, schema-valid); CI exit code |
| Runtime | median 0.6 s, max 1.7 s per image on one ARM core |
| Dependencies | Python 3.10+, `cryptography`, `jsonschema`, `unsquashfs` (squashfs-tools). No network needed. |

## Quick start

```sh
sudo apt-get install squashfs-tools        # or: brew install squashfs
pip install -r requirements.txt            # or: pip install .

# verify a vendor image against its declared BOMs
python3 -m bomcheck verify --image openwrt-sysupgrade.bin \
    --sbom bom.cdx.json --cbom cbom.json --aibom aibom.json \
    --out out/ --fail-on high

# no declared BOMs yet? generate evidence-backed ones
python3 -m bomcheck generate --image openwrt-sysupgrade.bin --out out/
```

`--fail-on high|medium|low|never` sets the exit code: non-zero when a finding at or above that severity exists.
`--as-of YYYY-MM-DD` fixes the date for certificate expiry so runs are reproducible.
`--vuln-db DIR` adds CVE matches from an offline NVD cache (see `scripts/nvd_cache.py`).

A real report is in [`examples/openwrt-25.12.6-gl-mt6000/`](examples/openwrt-25.12.6-gl-mt6000/): the official
GL.iNet GL-MT6000 image checked against OpenWrt's published SBOM.

## What it checks

37 finding classes (full list with severity and automation level: `bomcheck/findings.py`).

**SBOM.** Missing components: packages, kernel modules, firmware blobs. Phantom components. Version mismatches,
both package-database and binary version strings. Incomplete versions. Licences that are missing, non-SPDX,
deprecated or different from the package database. Missing identifiers (CPE/PURL). NTIA minimum elements. Missing
dependency graph. Undeclared dependencies, either vendored (from `LicenseFiles`) or linked (`DT_NEEDED` on a library
no package owns). Unowned executables. File integrity against apk digests. Vulnerable components (NVD, by CPE).
Unverifiable provenance (no hashes, no subject, no signature).

**CBOM.** Deprecated primitives (MD5, SHA-1, DES/3DES, RC4, Blowfish, DSA, ...) and quantum-vulnerable public-key
use. Each is evidenced by imported provider symbols, protocol suites (SSH KEX/MAC/host-key names, WPA ciphers),
embedded constant tables (AES/DES S-boxes, SHA-2, MD5, ChaCha, Blowfish), script invocations
(`uencrypt -c des-ecb`, `md5sum`), kernel crypto modules and OIDs. Also: weak keys; certificates that are expired,
self-signed or SHA-1/MD5-signed; hard-coded private keys (PEM or DER, in files or inside binaries); and
undeclared, phantom or mismatched crypto assets.

**AI-BOM.** Models are found by content, not by extension: ONNX, TFLite, GGUF and safetensors parsers. The checks
cover undeclared and phantom models, hash mismatches, missing model-card metadata, undeclared runtimes
(onnxruntime, TFLite, ggml/llama.cpp, Edge TPU, RKNN, ncnn, OpenVINO, HailoRT), and model/runtime inconsistency
(ONNX opset above the runtime's, TFLite `min_runtime_version` above the runtime).

**Cross-BOM.** Every crypto provider and AI runtime found in the image must be an SBOM component with the same
version.

## Use in CI/CD

```yaml
# steps in a workflow of the firmware repository (full template: ci/github-action.yml)
- run: sudo apt-get install -y squashfs-tools && pip install ./bomcheck-iot   # this repo, vendored or checked out
- run: bomcheck verify --image build/firmware.bin --sbom build/bom.cdx.json --out bomcheck-out --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: bomcheck-out/report.sarif }
```

Or with the container: `docker build -t bomcheck-iot . && docker run --rm --user $(id -u):$(id -g) -v $PWD:/w bomcheck-iot verify --image /w/fw.bin --sbom /w/bom.json --out /w/out`.

## Extending

- **New device or vendor:** nothing to add; give it the image. Package databases supported: opkg, apk v3, dpkg.
- **New version signature:** one entry in `bomcheck/rules/signatures.json` (file glob + regex).
- **New crypto evidence:** `bomcheck/rules/crypto.json` (provider symbols, protocol strings, constants, script ciphers, kernel modules, OIDs, deprecation and key-size policy).
- **New model format or runtime:** a parser function in `bomcheck/aibom.py` and an entry in `RUNTIMES` / `FORMAT_RUNTIME`.
- **New finding class:** add it to `TAXONOMY` in `bomcheck/findings.py`, with its automation level.

## Evaluation and reproducibility

All numbers in the paper come from the scripts below; see [REPRODUCE.md](REPRODUCE.md) for the step-by-step list.

| | data | result |
|---|---|---|
| Real-world study | 24 official OpenWrt images + published SBOMs, ground truth from build recipes | `scripts/run_corpus.py`, `scripts/analyze_real.py` |
| Fault-injection benchmark | 72 variants, 2,058 injected faults of 28 classes (all found, 0 false positives) + 545 hard-tier evasions (353 found, 120 flagged unverifiable) | `bench/faultbench.py`, `bench/metrics.py` |
| Baselines | schema validation, NTIA scoring, package-DB regenerate-and-diff, keyword crypto scan | `bench/baselines.py` |
| CBOM evidence labels | 2 images, manual (algorithm, file) labels; one held out | `data/labels/`, `scripts/cbom_label_eval.py` |

Tests: `python3 -m pytest tests`.

## Limitations

Missing evidence is reported, not guessed: an image with no recoverable file system ends with an *unverifiable*
verdict; an unowned high-entropy file of unknown format (e.g. an encrypted model) raises `AIBOM-OPAQUE-BLOB`; opkg
images raise `SBOM-INTEGRITY-UNVERIFIABLE` because opkg stores no file digests, so tampering cannot be ruled out.
The benchmark baselines are re-implementations of schema validation, NTIA minimum-element checks and an exact-name
package diff, not the third-party tools. The benchmark's gold BOMs come from our own extraction, so it measures
claim-vs-evidence checking; extraction is tested on the real images and the labelled CBOM images. The SHA-1
signature finding for `ssh-rsa` needs review: the name is also RSA's key type. Kernel CVE matches over-count because of
backported fixes, so they are marked *needs review*. Deprecated-primitive findings need context (MD5 for a
checksum is not MD5 for a signature), so they are marked *needs review* too.

## Licence

This tool's own SBOM: [`bomcheck-iot.cdx.json`](bomcheck-iot.cdx.json) (CycloneDX 1.6). Third-party material: [NOTICE](NOTICE).

MIT, see [LICENSE](LICENSE). Bundled data: the CycloneDX schemas (Apache-2.0) and the SPDX licence list (CC0-1.0).
