#!/usr/bin/env python3
"""Download the OpenWrt evaluation corpus: per (release, target) the published
CycloneDX SBOM, manifest, profiles.json, sha256sums, and the sysupgrade/factory
image of selected devices. Every image is checked against the sha256 published
in profiles.json (download integrity, not a security claim)."""
import hashlib, json, os, sys, time, urllib.request

BASE = "https://downloads.openwrt.org/releases"
ARCHIVE = "https://archive.openwrt.org/releases"
ARCHIVED = {"23.05.5"}
UA = {"User-Agent": "bomcheck-iot-corpus/0.1"}
CORPUS = {
    "ath79/generic": ["tplink_archer-c7-v2", "glinet_gl-ar300m16"],
    "ramips/mt7621": ["xiaomi_mi-router-4a-gigabit", "ubnt_edgerouter-x"],
    "mediatek/filogic": ["glinet_gl-mt6000", "bananapi_bpi-r3"],
    "x86/64": ["generic"],
    "bcm27xx/bcm2711": ["rpi-4"],
}
RELEASES = ["23.05.5", "24.10.8", "25.12.6"]
# held-out set for the adversarial benchmark: targets never used while the rules were written; two devices per target
# so each image has an official sibling of the same release and target
HELDOUT = {
    "ipq40xx/generic": ["glinet_gl-b1300", "avm_fritzbox-4040"],
    "mvebu/cortexa9": ["linksys_wrt3200acm", "linksys_wrt1900acs"],
    "rockchip/armv8": ["friendlyarm_nanopi-r4s", "radxa_rock-pi-4a"],
}
HELDOUT_RELEASES = ["23.05.5", "24.10.8"]
IMG_PREF = ["sysupgrade", "squashfs-sysupgrade", "squashfs-combined", "factory", "combined"]


def get(url, dest=None, tries=6):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read()
            if dest:
                tmp = dest + ".part"
                with open(tmp, "wb") as f:
                    f.write(data)
                os.replace(tmp, dest)
            return data
        except Exception as e:  # noqa: BLE001
            print(f"  retry {i+1} {url}: {e}", file=sys.stderr, flush=True)
            time.sleep(3 * (i + 1))
    raise RuntimeError(f"failed: {url}")


def pick_image(images):
    sq = [i for i in images if "squashfs" in i.get("filesystem", i["name"]) or "squashfs" in i["name"]]
    pool = sq or images
    for pref in ["sysupgrade", "combined", "factory"]:
        for im in pool:
            if im["type"] == pref and not im["name"].endswith("-efi.img.gz"):
                return im
    return pool[0]


def main(out, corpus=None, releases=None):
    index = []
    for rel in releases or RELEASES:
        for tgt, devs in (corpus or CORPUS).items():
            d = os.path.join(out, rel, tgt.replace("/", "-"))
            os.makedirs(d, exist_ok=True)
            base = ARCHIVE if rel in ARCHIVED else BASE
            u = f"{base}/{rel}/targets/{tgt}"
            stem = f"openwrt-{rel}-{tgt.replace('/', '-')}"
            for fn, src in [("bom.cdx.json", f"{stem}.bom.cdx.json"), ("manifest", f"{stem}.manifest"),
                            ("profiles.json", "profiles.json"), ("sha256sums", "sha256sums")]:
                p = os.path.join(d, fn)
                if not os.path.exists(p):
                    get(f"{u}/{src}", p)
            prof = json.load(open(os.path.join(d, "profiles.json")))
            for dev in devs:
                if dev not in prof["profiles"]:
                    print(f"SKIP {rel} {tgt} {dev}: no profile", flush=True)
                    continue
                im = pick_image(prof["profiles"][dev]["images"])
                p = os.path.join(d, im["name"])
                if not os.path.exists(p):
                    get(f"{u}/{im['name']}", p)
                h = hashlib.sha256(open(p, "rb").read()).hexdigest()
                ok = h == im["sha256"]
                print(f"{rel} {tgt} {dev} {im['name']} sha256_ok={ok}", flush=True)
                if not ok:
                    os.remove(p)
                    raise SystemExit("hash mismatch")
                index.append({"release": rel, "target": tgt, "device": dev, "image": p,
                              "sha256": h, "dir": d})
    json.dump(index, open(os.path.join(out, "corpus.json"), "w"), indent=1)
    print("DONE", len(index), flush=True)


if __name__ == "__main__":
    if "--heldout" in sys.argv:
        sys.argv.remove("--heldout")
        main(sys.argv[1] if len(sys.argv) > 1 else "data/openwrt-heldout", HELDOUT, HELDOUT_RELEASES)
    else:
        main(sys.argv[1] if len(sys.argv) > 1 else "data/openwrt")
