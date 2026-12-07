#!/bin/sh
# SafeIoT supply-chain pipeline harness for bomcheck-iot: fresh clone -> verified result, in one command.
#   sh pipeline/pipeline_harness/bomcheck-iot/run.sh
# Needs python3 (3.10+), unsquashfs (squashfs-tools) and network access to downloads.openwrt.org (~25 MB first run).
# Exit 0 = PASS: the expected findings on OpenWrt's own SBOM were produced AND every tampering in the proof
# (edited database, deleted database, patched binary) was caught.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
WORK=${BOMCHECK_WORK:-$ROOT/.pipeline-work}
OUT=$ROOT/pipeline/4_analysis_output/bomcheck-iot
mkdir -p "$WORK"
if [ ! -x "$WORK/venv/bin/bomcheck" ]; then
  python3 -m venv "$WORK/venv"
  "$WORK/venv/bin/pip" install -q "$ROOT"
fi
PY=$WORK/venv/bin/python
echo "== stage 1: analysis object"
sh "$ROOT/pipeline/1_analysis_object/bomcheck-iot/fetch.sh" "$WORK/objects"
O=$WORK/objects
IMG=$O/openwrt-24.10.8-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
SIB=$O/openwrt-24.10.8-ath79-generic-glinet_gl-ar300m16-squashfs-sysupgrade.bin
SBOM=$O/openwrt-24.10.8-ath79-generic.bom.cdx.json
echo "== stages 2+3: unpack, authenticate the publisher reference, verify"
rm -rf "$WORK/run"
"$WORK/venv/bin/bomcheck" verify --image "$IMG" --sibling "$SIB" --sbom "$SBOM" --reference auto \
  --ref-cache "$WORK/refcache" --out "$WORK/run" --as-of 2026-12-07 --fail-on never
echo "== stage 4: compare with the expected findings"
"$PY" "$HERE/check_expected.py" "$WORK/run/report.json" "$OUT/expected-findings.json"
echo "== proof: the same verdicts when the device lies"
"$PY" "$HERE/tamper_proof.py" "$WORK/run/work/rootfs" "$SBOM" "$WORK" "$SIB"
if [ "${BOMCHECK_UPDATE_EXAMPLE:-0}" = 1 ]; then
  for f in report.md report.json report.sarif evidence.sbom.cdx.json evidence.cbom.cdx.json; do
    "$PY" "$HERE/strip_paths.py" "$WORK/run/$f" "$OUT/$f" "$WORK"
  done
  cp "$WORK/tamper_proof.md" "$OUT/tamper_proof.md"
fi
echo "PASS"
