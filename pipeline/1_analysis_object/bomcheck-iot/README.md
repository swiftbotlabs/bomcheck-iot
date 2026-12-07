# bomcheck-iot: analysis object

bomcheck-iot checks a firmware image against the bills of materials published for it: an SBOM (CycloneDX 1.2 to 1.6
or SPDX 2.3 JSON), and optionally a CBOM and an AI-BOM.

The harness uses three official OpenWrt 24.10.8 files (`objects.json`):

- the image under test: TP-Link Archer C7 v2, sysupgrade image;
- an official sibling image of the same release and target (GL.iNet GL-AR300M16), used as a build-time reference;
- the SBOM that OpenWrt publishes for the target (`openwrt-24.10.8-ath79-generic.bom.cdx.json`).

`fetch.sh <dir>` downloads them from downloads.openwrt.org and checks each SHA-256 against the value in the release's
signed `sha256sums`. Firmware is never committed to the repository.

To analyse your own product, replace the three files with your image, any official image you trust as a reference
(optional), and your declared BOMs.
