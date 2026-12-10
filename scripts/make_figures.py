#!/usr/bin/env python3
"""Figures and LaTeX number macros for the paper from results/ (corpus, real analysis, bench, CBOM labels, NVD)."""
import collections
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

R = sys.argv[1] if len(sys.argv) > 1 else "results"
OUT = sys.argv[2] if len(sys.argv) > 2 else "paper"
plt.rcParams.update({"font.family": "serif", "font.size": 7.5, "axes.linewidth": 0.5, "pdf.fonttype": 42})
INK, MUTED, ACCENT, ACCENT2 = "#1b2a33", "#8c99a3", "#d9534f", "#2a7ab8"

rows = json.load(open(f"{R}/corpus/corpus_summary.json"))
real = json.load(open(f"{R}/real_analysis.json"))
bench = json.load(open(f"{R}/bench/metrics.json"))
cb_t = json.load(open(f"{R}/cbom_tuned.json"))
cb_h = json.load(open(f"{R}/cbom_heldout.json"))
rr = {r["tag"]: r for r in real["rows"]}

# Fig: per-image declared vs undeclared installed packages
short = {"ath79-generic": "ath79", "ramips-mt7621": "mt7621", "mediatek-filogic": "filogic", "x86-64": "x86-64",
         "bcm27xx-bcm2711": "bcm2711"}
devs = {"tplink_archer-c7-v2": "Archer C7", "glinet_gl-ar300m16": "AR300M", "xiaomi_mi-router-4a-gigabit": "Mi 4A",
        "ubnt_edgerouter-x": "ER-X", "glinet_gl-mt6000": "MT6000", "bananapi_bpi-r3": "BPi-R3", "generic": "PC", "rpi-4": "RPi 4"}
fig, ax = plt.subplots(figsize=(3.35, 1.75))
x, labels = 0, []
xs, decl, miss, seps = [], [], [], []
for rel in ("23.05.5", "24.10.8", "25.12.6"):
    for r in rows:
        if r["release"] != rel:
            continue
        a = rr[r["tag"]]
        xs.append(x)
        miss.append(a["sbom_missing_true"])
        decl.append(a["installed"] - a["sbom_missing_true"])
        labels.append(devs[r["device"]])
        x += 1
    seps.append(x - 0.5)
    x += 0.6
ax.bar(xs, decl, color=MUTED, width=0.8, label="installed, declared in SBOM")
ax.bar(xs, miss, bottom=decl, color=ACCENT, width=0.8, label="installed, missing from SBOM")
ax.set_xticks(xs)
ax.set_xticklabels(labels, rotation=90, fontsize=5.5)
ax.set_ylabel("packages in image")
for i, rel in enumerate(("23.05.5", "24.10.8", "25.12.6")):
    c = (xs[i * 8] + xs[i * 8 + 7]) / 2
    ax.text(c, 192, rel, ha="center", fontsize=6.5, color=INK)
ax.set_ylim(0, 205)
ax.spines[["top", "right"]].set_visible(False)
ax.legend(fontsize=5.5, frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
fig.tight_layout(pad=0.3)
fig.savefig(f"{OUT}/fig_missing.pdf")

# Fig: deprecated / PQ algorithms in use per release
algs = ["MD5", "SHA-1", "DES", "RC4", "TKIP", "Blowfish", "HMAC-SHA1", "DH-group14-SHA1", "sntrup761x25519"]
rels = ["23.05.5", "24.10.8", "25.12.6"]
use = {rel: collections.Counter() for rel in rels}
n = collections.Counter()
for r in rows:
    n[r["release"]] += 1
    for a in r["algorithms_in_use"]:
        use[r["release"]][a] += 1
fig, ax = plt.subplots(figsize=(3.35, 1.45))
import numpy as np  # noqa: E402
M = np.array([[use[rel][a] / n[rel] for rel in rels] for a in algs])
ax.imshow(M.T, cmap="Blues", vmin=0, vmax=1.25, aspect="auto")
ax.set_xticks(range(len(algs)))
ax.set_xticklabels([a.replace(" (SHA-1 sig)", "").replace("sntrup761x25519", "sntrup761\n(PQ hybrid)") for a in algs], rotation=35,
                   ha="right", fontsize=5.5)
ax.set_yticks(range(3))
ax.set_yticklabels(rels, fontsize=6)
for i in range(len(algs)):
    for j in range(3):
        ax.text(i, j, f"{M[i, j] * 100:.0f}", ha="center", va="center", fontsize=5.2, color=INK if M[i, j] < 0.7 else "white")
ax.set_title("% of images in which a binary or script uses the primitive", fontsize=6.5)
fig.tight_layout(pad=0.3)
fig.savefig(f"{OUT}/fig_crypto.pdf")

# numbers
tot = collections.Counter()
for r in rows:
    tot.update(r["by_class"])
inst = sum(a["installed"] for a in real["rows"])
missing = sum(a["sbom_missing_true"] for a in real["rows"])
pct = [a["missing_pct"] for a in real["rows"]]
blobs = sum(a["firmware_blobs_missing"] for a in real["rows"])
kmods = sum(a["kmods_missing"] for a in real["rows"])
B = bench["per_tool"]
hard = bench["hard"]
macros = {
    "nImages": len(rows), "nInstalled": inst, "nMissing": missing, "missMin": f"{min(pct):.0f}", "missMax": f"{max(pct):.0f}",
    "missMean": f"{sum(pct) / len(pct):.1f}", "nBlobs": blobs, "nKmods": kmods, "nPhantom": tot["SBOM-PHANTOM-COMPONENT"],
    "nVersionMismatch": tot["SBOM-VERSION-MISMATCH"], "nExpired": tot["CBOM-CERT-EXPIRED"],
    "nLicNonSPDX": tot["SBOM-LICENSE-NONSPDX"], "nNoId": tot["SBOM-NO-IDENTIFIER"],
    "secMedian": f"{sorted(r['seconds'] for r in rows)[len(rows) // 2]:.2f}", "secMax": f"{max(r['seconds'] for r in rows):.2f}",
    "benchCases": bench["cases"], "benchFaults": bench["faults"], "benchAI": bench["ai_cases"],
    "bcP": f"{B['bomcheck']['precision']:.3f}", "bcR": f"{B['bomcheck']['recall']:.3f}",
    "ntiaR": f"{B['ntia']['recall']:.2f}", "pkgP": f"{B['pkgdb-diff']['precision']:.2f}", "pkgR": f"{B['pkgdb-diff']['recall']:.2f}",
    "schemaR": f"{B['schema']['recall']:.2f}",
    "cbTunedP": f"{cb_t['bomcheck']['precision']:.2f}", "cbTunedR": f"{cb_t['bomcheck']['recall']:.2f}",
    "cbHeldP": f"{cb_h['bomcheck']['precision']:.2f}", "cbHeldR": f"{cb_h['bomcheck']['recall']:.2f}",
    "grepTunedP": f"{cb_t['crypto-grep']['precision']:.2f}", "grepTunedR": f"{cb_t['crypto-grep']['recall']:.2f}",
    "grepHeldP": f"{cb_h['crypto-grep']['precision']:.2f}", "grepHeldR": f"{cb_h['crypto-grep']['recall']:.2f}",
    "cbHeldN": cb_h["bomcheck"]["tp"] + cb_h["bomcheck"]["fn"],
}
WORD = "zero one two three four five six seven eight nine".split()
for k, v in hard.items():
    key = "hardH" + WORD[int(k.split()[0][1:])]
    macros[key] = f"{v.get('tp', 0)}/{v.get('tp', 0) + v.get('fn', 0)}"
nhard = sum(v.get("tp", 0) + v.get("fn", 0) for v in hard.values())
macros["benchHard"] = nhard
macros["benchPlanted"] = bench["faults"] + nhard
BC = B["bomcheck"]
BS = B["bomcheck-std"]
macros["bcP"] = f"{BS['precision']:.3f}"
macros["bcFP"] = BS["fp"]
macros["bcStdR"] = f"{BS['recall']:.3f}"
macros["goldTotal"] = f"{bench['gold_findings_total']:,}".replace(",", "{,}")
macros["cascadeTotal"] = bench["cascade_total"]
for k, v in hard.items():
    if "flagged_unverifiable" in v:
        macros["hardH" + WORD[int(k.split()[0][1:])] + "Flag"] = v["flagged_unverifiable"]
names = {"SBOM": "SBOM", "CBOM": "CBOM", "AIBOM": "AI-BOM", "XBOM": "Cross-BOM"}
def pr(d, rec_only=False):
    if d is None:
        return "--"
    p = "--" if d["tp"] + d["fp"] == 0 else f"{d['tp'] / (d['tp'] + d['fp']):.2f}"
    r = f"{d['tp'] / (d['tp'] + d['fn']):.2f}" if d["tp"] + d["fn"] else "--"
    return r if rec_only else f"{p}/{r}"
def hardcell(b):
    a, s_ = BC["by_bom"][b], BS["by_bom"][b]
    tp, n = a["tp"] - s_["tp"], (a["tp"] + a["fn"]) - (s_["tp"] + s_["fn"])
    return f"{tp}/{n}" if n else "--"
lines = [r"\setlength{\tabcolsep}{1.8pt}\begin{tabular}{@{}lrccccc@{}}", r"\toprule",
         r"& & \multicolumn{2}{c}{ours} & \multicolumn{3}{c}{re-implemented baselines} \\",
         r"\cmidrule(lr){3-4}\cmidrule(lr){5-7}",
         r"BOM & faults & P/R & hard & NTIA R & diff P/R & schema R \\", r"\midrule"]
for b, nm in names.items():
    std = B["schema"]["by_bom"][b]["fn"]
    lines.append(f"{nm} & {std} & {pr(BS['by_bom'][b])} & {hardcell(b)} & {pr(B['ntia']['by_bom'][b], True)} & "
                 f"{pr(B['pkgdb-diff']['by_bom'][b])} & {pr(B['schema']['by_bom'][b], True)} \\\\")
lines.append(r"\midrule")
nh = sum(v.get("tp", 0) + v.get("fn", 0) for v in hard.values()); th = sum(v.get("tp", 0) for v in hard.values())
lines.append(f"All & {bench['faults']} & \\textbf{{{pr(BS)}}} & {th}/{nh} & {pr(B['ntia'], True)} & {pr(B['pkgdb-diff'])} & {pr(B['schema'], True)} \\\\")
lines += [r"\bottomrule", r"\end{tabular}"]
open(f"{OUT}/bench_table.tex", "w").write("\n".join(lines) + "\n")
with open(f"{OUT}/numbers.tex", "w") as f:
    for k, v in macros.items():
        f.write(f"\\newcommand{{\\{k.replace('-', '')}}}{{{v}}}\n")
print(json.dumps(macros, indent=1))
with open(f"{OUT}/numbers.tex", "a") as f:
    f.write(f"\\newcommand{{\\hardDet}}{{{sum(v.get('tp', 0) for v in hard.values())}}}\n")
    f.write(f"\\newcommand{{\\benchClasses}}{{{len(bench['per_class'])}}}\n")

# Table 1: the full taxonomy from bomcheck.findings.TAXONOMY (so levels can never drift from the code),
# with the number of findings per class on the real corpus
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bomcheck.findings import TAXONOMY  # noqa: E402
LV = {"automated": "A", "needs-review": "R", "unverifiable": "U"}
cnt = collections.Counter()
for r in real["rows"]:
    cnt.update(r["by_class"])
def tx(s):
    return s.replace("&", r"\&").replace("_", r"\_").replace("%", r"\%")
T = [r"\begin{tabular}{@{}l>{\raggedright\arraybackslash}p{0.2\textwidth}cr@{\hspace{8pt}}l>{\raggedright\arraybackslash}p{0.2\textwidth}cr@{}}", r"\toprule",
     r"Class & What it means & & real & Class & What it means & & real \\", r"\midrule"]
items = list(TAXONOMY.items())
half = (len(items) + 1) // 2
for i in range(half):
    row = []
    for j in (i, i + half):
        if j < len(items):
            k, (_, title, _, lvl) = items[j]
            row += [r"\texttt{" + tx(k.replace("SBOM-", "S-").replace("CBOM-", "C-").replace("AIBOM-", "AI-").replace("XBOM-", "X-")) + "}",
                    tx(title), LV[lvl], str(cnt.get(k, 0)) if cnt.get(k) else "--"]
        else:
            row += ["", "", "", ""]
    T.append(" & ".join(row) + r" \\")
T += [r"\bottomrule", r"\end{tabular}"]
open(f"{OUT}/taxonomy_table.tex", "w").write("\n".join(T) + "\n")
V = collections.Counter()
for r in real["rows"]:
    V.update(r["by_verification"])
with open(f"{OUT}/numbers.tex", "a") as f:
    f.write(f"\\newcommand{{\\nClasses}}{{{len(TAXONOMY)}}}\n")
    for k, v in (("realTotal", sum(V.values())), ("realAuto", V["automated"]), ("realReview", V["needs-review"]),
                 ("realUnver", V["unverifiable"])):
        f.write(f"\\newcommand{{\\{k}}}{{{v:,}}}\n".replace(",", "{,}"))
with open(f"{OUT}/numbers.tex", "a") as f:
    f.write(f"\\newcommand{{\\hardFlagTotal}}{{{sum(v.get('flagged_unverifiable', 0) for v in hard.values())}}}\n")

# Adversarial benchmark (held-out images; rules frozen before the run), CBOM labels on 4 images, edge-AI study
def _load(p):
    return json.load(open(p)) if os.path.exists(p) else None
ADV = _load(f"{R}/adv_heldout.json")
ADVT = _load(f"{R}/adv_tuning.json")
M = {}
if ADV:
    TL = [("db", "device DB"), ("pkgdb-diff", "DB diff"), ("ref", "ref"), ("ref+sibling", "ref+sib")]
    A = [r"\setlength{\tabcolsep}{2.2pt}\begin{tabular}{@{}lr" + "c" * len(TL) + "@{}}", r"\toprule",
         r"DB state & $n$ & " + " & ".join(t[1] for t in TL) + r" \\", r"\midrule"]
    for st in ["honest", "colluding", "stripped", "unaware", "all"]:
        n = ADV["cells"][f"{st}|db"]["n"]
        cells = []
        for t, _ in TL:
            c = ADV["cells"][f"{st}|{t}"]
            pr_ = "--" if c["tp"] + c["fp"] == 0 else f"{c['precision']:.2f}"
            cells.append(f"{c['recall']:.2f} ({pr_})")
        if st == "all":
            A.append(r"\midrule")
        A.append(f"{st} & {n} & " + " & ".join(cells) + r" \\")
    A += [r"\bottomrule", r"\end{tabular}"]
    open(f"{OUT}/adv_table.tex", "w").write("\n".join(A) + "\n")
    M["advN"] = ADV["rows"]
    M["advImages"] = len(ADV["images"])
    for st in ["honest", "colluding", "stripped", "unaware", "all"]:
        for t, k in (("db", "Db"), ("ref", "Ref"), ("ref+sibling", "Sib"), ("pkgdb-diff", "Diff")):
            c = ADV["cells"][f"{st}|{t}"]
            M[f"adv{st.capitalize()}{k}R"] = f"{c['recall']:.2f}"
            M[f"adv{st.capitalize()}{k}P"] = f"{c['precision']:.2f}"
            M[f"adv{st.capitalize()}{k}TP"] = c["tp"]
            M[f"adv{st.capitalize()}N"] = c["n"]
        lo, hi = ADV["cells"][f"{st}|ref"]["recall_ci"]
        M[f"adv{st.capitalize()}RefCI"] = f"{lo:.2f}--{hi:.2f}"
    for t, k in (("db", "Db"), ("ref", "Ref"), ("ref+sibling", "Sib"), ("pkgdb-diff", "Diff")):
        M[f"advClean{k}"] = ADV["clean"][t]["total"]
        M[f"advClean{k}Auto"] = ADV["clean"][t].get("automated", ADV["clean"][t]["total"])
if ADVT:
    M["advTuneN"] = ADVT["rows"]
    M["advTuneImages"] = len(ADVT["images"])
    M["advTuneRefR"] = f"{ADVT['cells']['all|ref']['recall']:.2f}"
    M["advTuneSibR"] = f"{ADVT['cells']['all|ref+sibling']['recall']:.2f}"
CA = _load(f"{R}/cbom_all.json")
if CA:
    for key, nm in (("pooled_heldout", "Ho"), ("pooled_all", "All")):
        b, g = CA[key]["bomcheck"], CA[key]["crypto-grep"]
        M[f"cb{nm}P"], M[f"cb{nm}R"] = f"{b['precision']:.2f}", f"{b['recall']:.2f}"
        M[f"grep{nm}P"], M[f"grep{nm}R"] = f"{g['precision']:.2f}", f"{g['recall']:.2f}"
        M[f"cb{nm}N"] = b["tp"] + b["fn"]
        M[f"cb{nm}FP"] = b["fp"]
        M[f"cb{nm}Imgs"] = len(CA[key]["images"])
EA = _load(f"{R}/edgeai.json")
if EA:
    pe, box, rpi = EA["sources"][:3]
    M["aiPeModels"] = pe["comparison"]["found"]
    M["aiPeMatch"] = sum(1 for m in EA["official_mww_models"] if m["sha256"] in {x["sha256"] for x in pe["models"]})
    M["aiBoxModels"] = box["comparison"]["found"]
    M["aiRpiModels"] = rpi["comparison"]["found"]
    M["aiRpiLicReview"] = len(rpi["comparison"].get("license_needs_review", []))
CB2 = _load(f"{R}/cbom_all_v2.json")
if CB2:
    def _pr(c, nm):
        M[f"{nm}P"], M[f"{nm}R"] = f"{c['precision']:.2f}", f"{c['recall']:.2f}"
        M[f"{nm}TP"], M[f"{nm}FP"], M[f"{nm}FN"] = c["tp"], c["fp"], c["fn"]
    fr = CB2["pooled_fresh-heldout"]
    _pr(fr["bomcheck"], "cbFresh"); _pr(fr["crypto-grep"], "kwFresh")
    M["cbFreshN"] = fr["bomcheck"]["tp"] + fr["bomcheck"]["fn"]
    M["cbFreshImgs"] = len(fr["images"])
    C = CB2["comparisons"]
    v1f = [v for k, v in C.items() if k.startswith("v1_code_fresh")][0]["pooled_heldout"]["bomcheck"]
    _pr(v1f, "cbVoneFresh")
    v1 = [v for k, v in C.items() if k.startswith("v1_code_original")][0]["pooled_heldout"]
    v2 = [v for k, v in C.items() if k.startswith("v2_code_original")][0]["pooled_heldout"]
    _pr(v1["bomcheck"], "cbPostVone"); _pr(v2["bomcheck"], "cbPostVtwo"); _pr(v2["crypto-grep"], "kwPost")
    M["cbPostN"] = v2["bomcheck"]["tp"] + v2["bomcheck"]["fn"]
CL = _load(f"{R}/cleanctl.json")
if CL:
    S = CL["summary"]
    for t, k in (("ref", "Ref"), ("ref+sibling", "Sib")):
        x = S[t]
        M[f"cl{k}Imgs"], M[f"cl{k}Comps"], M[f"cl{k}FA"], M[f"cl{k}Auto"] = x["images"], x["components"], x["false_alarms"], x["automated"]
        M[f"cl{k}Rate"] = f"{100 * x['false_alarms'] / x['components']:.2f}"
        M[f"cl{k}AutoRate"] = f"{100 * x['automated_rate']:.2f}"
        M[f"cl{k}Clean"] = sum(1 for n in x["per_image"] if n == 0)
        M[f"cl{k}Max"] = max(x["per_image"]) if x["per_image"] else 0
        st = x["status"]
        M[f"cl{k}Verified"] = st["verified"]
        M[f"cl{k}VerPct"] = f"{100 * st['verified'] / max(1, x['components']):.1f}"
        M[f"cl{k}Unconf"], M[f"cl{k}Drift"], M[f"cl{k}Meta"], M[f"cl{k}Absent"], M[f"cl{k}Differs"] = (
            st["unconfirmed"], st["drift"], st["meta"], st["absent"], st["differs"])
    a = S["db_apk"]
    M["clApkImgs"], M["clApkComps"], M["clApkFA"] = a["images"], a["components"], a["false_alarms"]
    M["clImgs"] = len(CL["rows"])
E2 = _load(f"{R}/edgeai2.json")
if E2:
    T = E2["totals"]
    M["aiInputs"], M["aiInst"], M["aiDistinct"] = T["inputs"], T["model_instances"], T["distinct_models"]
    M["aiEco"] = len(T["ecosystems"])
    M["aiFn"], M["aiFnD"] = T["instances_found_filename"], T["distinct_found_filename"]
    M["aiHash"], M["aiHashD"] = T["instances_found_hash"], T["distinct_found_hash"]
    M["aiContent"], M["aiContentD"] = T["instances_found_content"], T["distinct_found_content"]
    M["aiFnFP"] = T["instances_found_filename_false_positive"]
    M["aiCarvedPub"] = sum(s["summary"]["instances"]["carved_or_parsed_bytes_match_reference"] for s in E2["sources"])
    esp = [s for s in E2["sources"] if s["kind"] == "esp"]
    M["aiEspInputs"] = sum(s["summary"]["inputs"] for s in esp)
    M["aiEspInst"] = sum(s["summary"]["instances"]["total"] for s in esp)
    M["aiEspFn"] = sum(s["summary"]["instances"]["filename"] for s in esp)
    M["aiEspHash"] = sum(s["summary"]["instances"]["hash"] for s in esp)
    chg = [c for s in esp for c in s["longitudinal"]["byte_changes_same_name"]]
    M["aiSwaps"] = len(chg)
    M["aiSwapsUndecl"] = sum(1 for c in chg if c["vendor_manifest_or_package_declares_model_change"] is False)
    M["aiLicFind"] = sum(len(s["licence_findings"]) for s in E2["sources"])
with open(f"{OUT}/numbers.tex", "a") as f:
    for k, v in M.items():
        f.write(f"\\newcommand{{\\{k}}}{{{v}}}\n")
print(json.dumps(M, indent=1))
