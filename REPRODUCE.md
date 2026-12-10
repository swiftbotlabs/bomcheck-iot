# Reproducing the paper's numbers

Run everything from the repository root. You need about 2 GB of disk space and Python 3.10 or newer. The only
step that needs network access is the download in step 1; after that everything runs offline, except the
optional NVD step. The database-mode studies take about 20 minutes on one core; the adversarial benchmark takes a few hours (it
unpacks each image once per case).

```sh
pip install -r requirements-dev.txt
sudo apt-get install -y squashfs-tools

# 1. Data
python3 scripts/fetch_openwrt.py data/openwrt          # 24 official images + target SBOMs, profiles.json, manifests;
                                                       # every image SHA-256-checked against profiles.json
sh scripts/fetch_ai_assets.sh data/ai                  # edge-AI runtimes + sample models (pinned SHA-256)
python3 scripts/nvd_cache.py data/openwrt/corpus.json data/nvd work/nvd   # optional; obeys the NVD rate limit

python3 scripts/fetch_openwrt.py --heldout data/openwrt-heldout   # 12 held-out images: ipq40xx, mvebu, rockchip
python3 -c "import json; c=json.load(open('data/openwrt/corpus.json')); json.dump([r for r in c if r['device'] in
  ('tplink_archer-c7-v2','glinet_gl-ar300m16') and r['release'] in ('23.05.5','24.10.8')] + [r for r in c if r['release']=='24.10.8'
  and r['device'] in ('xiaomi_mi-router-4a-gigabit','ubnt_edgerouter-x')], open('data/tuning_corpus.json','w'), indent=1)"

# 2. RQ1 (paper): adversarial benchmark, database-independent reference
#    The verdict rules were frozen at commit 083548f ("Freeze verdict rules before held-out scoring") before the
#    held-out run (tag heldout-rules-freeze); `git diff heldout-rules-freeze -- bomcheck/` shows any later change
#    to them (only CBOM/AI-BOM modules; see docs/FREEZE.md). Check results and logs: sha256sum -c results/SHA256SUMS
python3 bench/advbench.py data/tuning_corpus.json results/adv_tuning work/adv_tuning 6 --ref-cache ref-cache
python3 bench/advbench.py data/openwrt-heldout/corpus.json results/adv_heldout work/adv_heldout 6 --ref-cache ref-cache
python3 bench/advreport.py results/adv_tuning  --json results/adv_tuning.json
python3 bench/advreport.py results/adv_heldout --json results/adv_heldout.json
python3 bench/headline.py                               # writes the README results block

# One-command proof (fresh clone to PASS, with the 3-case tamper proof)
sh pipeline/pipeline_harness/bomcheck-iot/run.sh

# 2b. RQ2 (paper): real-world study (published SBOMs vs. images, ground truth from build recipes)
python3 scripts/run_corpus.py data/openwrt/corpus.json results/corpus data/nvd
python3 scripts/analyze_real.py data/openwrt/corpus.json results/corpus results/real_analysis.json

# 3. RQ5 (paper): fault-injection benchmark (72 variants = 24 images x 3 seeds)
BOMCHECK_AI_DIR=data/ai python3 bench/faultbench.py data/openwrt/corpus.json results/bench 3 work/bench
python3 bench/metrics.py results/bench/cases.jsonl results/bench      # -> results/bench/metrics.md

# 4. RQ3 (paper): CBOM evidence vs. keyword scanning on labelled images
#    (unpack the image first: python3 -c "from bomcheck import unpack; print(unpack.unpack('IMG', 'work/x').rootfs)")
python3 scripts/cbom_label_all.py --tuning data/labels/cbom_24.10.8_archer-c7.json --out results/cbom_all.json \
    <rootfs 24.10.8 ath79 archer-c7-v2>        data/labels/cbom_24.10.8_archer-c7.json \
    <rootfs 25.12.6 filogic gl-mt6000>         data/labels/cbom_25.12.6_gl-mt6000_heldout.json \
    <rootfs 23.05.5 x86-64 generic>            data/labels/cbom_23.05.5_x86-64_heldout.json \
    <rootfs 24.10.8 ramips mi-router-4a-gig.>  data/labels/cbom_24.10.8_mi4ag_heldout.json

# 4b. RQ4 (paper): real edge-AI firmware. Download the files listed (with SHA-256) in data/edgeai/SOURCES.md into
#     data/edgeai/<dir>/ and the published model files into data/edgeai/declared/tflite/, then:
python3 scripts/edgeai_study.py --data data/edgeai --work work/edgeai --out results/edgeai.json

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
  decided by reading the strings or code around the evidence. Three images (25.12.6 filogic, 23.05.5 x86-64,
  24.10.8 ramips) were labelled only after the rules were frozen.
- **Adversarial benchmark.** The BOM is the exact installed set; each injected error has one expected (class,
  subject). Colluding = the device database is edited to agree with the wrong BOM; stripped = the database is
  removed; unaware = the bytes change and neither BOM nor database says so. Any other finding on a case is a false
  positive.
- **Edge-AI.** Carved models are compared by SHA-256 with the model files their publishers release
  (data/edgeai/SOURCES.md).

## Round 3 additions (2026-12-07)

Clean controls (false alarms on untouched official images, correct SBOM):

    python3 bench/cleanctl.py results/cleanctl.json data/openwrt-heldout/corpus.json data/openwrt/corpus.json \
        --work work/cleanctl --ref-cache ref-cache
    python3 scripts/clean_alarms.py results/cleanctl.json docs/clean-alarms.md   # the 28 false alarms by cause

CBOM rule version 2 (miss analysis in docs/cbom-misses.md; freeze record in docs/cbom-freeze.txt; the two `*_fresh`
label files were made after that freeze):

    python3 scripts/cbom_label_v2.py --out results/cbom_all_v2.json
    sha256sum -c <(grep -E '^[0-9a-f]{64}  ' docs/cbom-freeze.txt)

AI-BOM at scale (downloads are checked against the vendor-published hash and never executed; see
data/edgeai/SOURCES2.md):

    python3 -I scripts/edgeai_fetch/fetch_esphome.py ...   # see the script header for arguments
    python3 -I scripts/edgeai_scale.py --data data/edgeai2 --data1 data/edgeai --out results/edgeai2.json

## Syft baseline (2026-12-08)
Syft 1.57.2 is built from its tagged source (no prebuilt binary) and run offline with no network. Any sandbox with no
network and no access to your home directory will do; we used a bubblewrap allowlist sandbox. Every held-out case of the
adversarial benchmark is rebuilt from `results/raw/adv_heldout_rows.jsonl` (same image, case, type, state, expected).

    git clone --depth 1 --branch v1.57.2 https://github.com/anchore/syft && cd syft
    CGO_ENABLED=0 GOTOOLCHAIN=local go build -mod=readonly -o ../syft-bin ./cmd/syft && cd ..
    python3 bench/syftbench.py data/openwrt-heldout/corpus.json results/raw/adv_heldout_rows.jsonl \
        results/syft_heldout work/syftbench ./syft-bin <sandbox-wrapper> 6 --ref-cache ref-cache
    python3 bench/syftreport.py results/syft_heldout results/raw/adv_heldout_rows.jsonl --json results/syft_heldout.json
    python3 scripts/syft_macros.py results/syft_heldout.json results/syft_heldout paper/syft_numbers.tex

`<sandbox-wrapper> <workdir> <tool> args...` must run the tool inside the sandbox. A case counts as detected by
`syft-diff strict` only through a finding that Syft does not already report on the clean image.
