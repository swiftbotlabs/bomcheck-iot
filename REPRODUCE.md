# Reproducing the paper's numbers

Run everything from the repository root. You need about 2 GB of disk space and Python 3.10 or newer. The only
step that needs network access is the download in step 1; after that everything runs offline, except the
optional NVD step. A full run takes about 20 minutes on one core.

```sh
pip install -r requirements-dev.txt
sudo apt-get install -y squashfs-tools

# 1. Data
python3 scripts/fetch_openwrt.py data/openwrt          # 24 official images + target SBOMs, profiles.json, manifests;
                                                       # every image SHA-256-checked against profiles.json
sh scripts/fetch_ai_assets.sh data/ai                  # edge-AI runtimes + sample models (pinned SHA-256)
python3 scripts/nvd_cache.py data/openwrt/corpus.json data/nvd work/nvd   # optional; obeys the NVD rate limit

# 2. RQ1: real-world study (published SBOMs vs. images, ground truth from build recipes)
python3 scripts/run_corpus.py data/openwrt/corpus.json results/corpus data/nvd
python3 scripts/analyze_real.py data/openwrt/corpus.json results/corpus results/real_analysis.json

# 3. RQ2: fault-injection benchmark (72 variants = 24 images x 3 seeds)
BOMCHECK_AI_DIR=data/ai python3 bench/faultbench.py data/openwrt/corpus.json results/bench 3 work/bench
python3 bench/metrics.py results/bench/cases.jsonl results/bench      # -> results/bench/metrics.md

# 4. RQ3: CBOM evidence vs. keyword scanning on labelled images
#    (unpack the image first: python3 -c "from bomcheck import unpack; print(unpack.unpack('IMG', 'work/x').rootfs)")
python3 scripts/cbom_label_eval.py <rootfs of 24.10.8 archer-c7-v2>  data/labels/cbom_24.10.8_archer-c7.json
python3 scripts/cbom_label_eval.py <rootfs of 25.12.6 gl-mt6000>      data/labels/cbom_25.12.6_gl-mt6000_heldout.json

# 5. Figures and the number macros used in the paper
python3 scripts/make_figures.py results paper
```

Certificate expiry is evaluated as of 2026-12-07 (`AS_OF` in `scripts/run_corpus.py`, `--as-of` on the CLI),
so results do not drift with the calendar. Benchmark seeds are deterministic (seed and image file name).

## Ground truth

- **Real images.** OpenWrt publishes the build recipe for each device in `profiles.json`: the target's
  `default_packages` plus the device's `device_packages`, where a `-pkg` entry removes a package. Closing that set
  over the dependencies recorded in the image gives the expected package set. A missing or phantom finding counts
  as confirmed when the recipe agrees with it.
- **Benchmark.** For each variant we write gold SBOM, CBOM and AI-BOM files that are complete and correct for the
  evidence (findings on gold BOMs are recorded as noise), then inject declaration faults with known labels.
  `bench/faultbench.py` documents every fault class and every hard-tier evasion.
- **CBOM labels.** These are manual (algorithm, file) labels for eight deprecated primitives. Each one was
  decided by reading the strings or code around the evidence. The 25.12.6 image was labelled only after the rules
  were frozen.
