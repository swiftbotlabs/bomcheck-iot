# Rule freezes and the audit trail

## Held-out SBOM verdict rules: tag `heldout-rules-freeze` (commit 083548f)
- Committed 2026-12-07T06:53:27Z ("Freeze verdict rules before held-out scoring"), before
  the held-out adversarial run (936 injected errors, 12 images). The run's log is `results/logs/adv_heldout.log`; its rows are
  `results/raw/adv_heldout_rows.jsonl`; they were first committed in 200a081, after the freeze.
- Check that no SBOM verdict code changed after the freeze:

      git diff --stat heldout-rules-freeze -- bomcheck/

  It lists only `aibom.py`, `carve.py`, `cbom.py`, `cbom_ext.py` and `rules/crypto.json`: the AI-BOM and CBOM modules.
  The SBOM path (`sbomcheck.py`, `refcheck.py`, `reference.py`, `findings.py`, `bom.py`, `unpack.py`, `elf.py`,
  `evidence.py`, `cli.py`, `rules/signatures.json`, `rules/keys`) and `bench/advbench.py` are byte-identical to the freeze.
  Later changes under `bench/` only add new scripts (`cleanctl.py`, `syftbench.py`, `syftreport.py`) and the README
  table writer (`headline.py`).

## CBOM rule version 2: tag `cbom-v2-freeze` (commit c6069bd)
- Frozen 2026-12-07T12:02:09Z, before the two fresh held-out images were labelled. Per-file SHA-256 of the frozen code and
  rules: `docs/cbom-freeze.txt`; `sha256sum` on those files at the tag reproduces them.

## Run logs and result hashes
- `results/logs/`: the console logs of the held-out run (`adv_heldout.log`), the clean controls (`cleanctl.log`) and the
  Syft baseline (`syft_heldout.log`), with local path prefixes removed and nothing else changed. The Syft log keeps one
  aborted first pass (a package download from downloads.openwrt.org broke off with IncompleteRead) followed by the full rerun.
- `results/SHA256SUMS`: SHA-256 of every committed result file and log. Check with:

      sha256sum -c results/SHA256SUMS
