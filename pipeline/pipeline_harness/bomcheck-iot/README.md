# bomcheck-iot: pipeline harness

bomcheck-iot checks the SBOM, CBOM and AI-BOM published for an IoT firmware image against the bytes of that image. Its
verdicts can be made independent of the package database stored on the device: with `--reference` the inventory is
rebuilt from the publisher's signed packages, so a stale, edited or deleted database cannot hide a wrong BOM.

## Flow

| Stage | What happens |
|---|---|
| 1. Analysis object | One official OpenWrt image, an official sibling image of the same release, and the SBOM OpenWrt publishes for the target. They are fetched by `fetch.sh` and pinned by SHA-256. |
| 2. Preprocess | Unpack the SquashFS root file system. Authenticate the reference: usign signature, then `sha256sums`, then the package indexes, then each package archive. Hash every file. |
| 3. Security analysis | Check the declared SBOM claims (and the CBOM and AI-BOM, when given) against the byte-level inventory, then compare the device database with the bytes. |
| 4. Analysis output | `report.md`, `report.json` and `report.sarif` (SARIF 2.1.0 for code-scanning dashboards), plus evidence-backed CycloneDX 1.6 SBOM and CBOM files. The expected findings are listed in `expected-findings.json`. |

## Running

From the repository root:

    sh pipeline/pipeline_harness/bomcheck-iot/run.sh

You need Python 3.10 or newer and `unsquashfs` (from squashfs-tools). The first run also needs network access to
downloads.openwrt.org: about 25 MB for the images, the SBOM and the reference packages the image uses. Later runs use
the cache in `.pipeline-work/`. The run takes about a minute warm and a few minutes cold.

The harness does three things:
1. It verifies OpenWrt's published SBOM against the Archer C7 image. It fails unless the expected findings appear, among
   them device packages missing from the SBOM and backported Wi-Fi drivers listed at the kernel's version.
2. It runs the proof. Three tampered copies of the image are built:
   - the SBOM leaves out the SSH server, and the database is edited to agree;
   - the same, with the database deleted;
   - one byte of the SSH server is changed.

   Each copy is checked twice: once trusting the device database, and once with `--reference`. The resulting table is
   written to `tamper_proof.md`.
3. It prints `PASS` and exits 0 only when both steps hold.

## Using it as a CI/CD stage

`bomcheck verify --fail-on high` exits 1 when there is a high-severity finding, so it can gate a release. The SARIF
file goes to any code-scanning dashboard. A complete workflow is in `ci/github-action.yml` in the repository root.

## Paper

*Trust, but Unpack: Verifying SBOM, CBOM and AI-BOM Claims Against IoT Firmware Evidence*
(paper/bomcheck-iot-safeiot.pdf in the repository root).
