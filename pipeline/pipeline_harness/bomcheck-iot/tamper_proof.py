"""One-command proof that a verdict survives a lying device. Three tampered copies of the official image's root file
system are checked twice: once trusting the device's package database (the way package-database SBOM tools work)
and once against the publisher's signed packages (--reference). usage: tamper_proof.py <rootfs> <sbom> <work> <sibling>
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from bench.advbench import db_remove, db_strip, hardlink_copy, write_new  # noqa: E402
from bomcheck import bom, evidence, reference, refcheck, sbomcheck, unpack  # noqa: E402

root, sbom_path, work, sib_img = sys.argv[1:5]
ref = reference.Reference("24.10.8", "ath79/generic", os.path.join(work, "refcache")).load()
import hashlib  # noqa: E402
sup = unpack.unpack(sib_img, os.path.join(work, "proof", "sibling"))
sib = refcheck.sibling_reference(ref, sup.rootfs, hashlib.sha256(open(sib_img, "rb").read()).hexdigest())
doc = json.load(open(sbom_path))
case_root = os.path.join(work, "proof", "rootfs")


def check(r, d):
    p = os.path.join(work, "proof", "sbom.json")
    json.dump(d, open(p, "w"))
    b = bom.load(p)
    ev = evidence.collect(r, hash_kinds=None)
    trusting = sbomcheck.check(b, ev, schema=False)
    e2 = copy.deepcopy(ev)
    refcheck.apply(e2, ref, [c.name for c in b.components], profile="tplink_archer-c7-v2", sibling=sib)
    return trusting, sbomcheck.check(b, e2, schema=False) + refcheck.devicedb_findings(e2)


def hit(F, cls, subj):
    return any(f.cls == cls and f.subject == subj for f in F)


rows, ok = [], True
# 1 colluding: dropbear left out of the SBOM, and its database record deleted to match
d = copy.deepcopy(doc)
d["components"] = [c for c in d["components"] if c.get("name") != "dropbear"]
hardlink_copy(root, case_root)
db_remove(case_root, "dropbear")
t, r = check(case_root, d)
rows.append(("SSH server left out of the SBOM, database edited to agree", "SBOM-MISSING-COMPONENT dropbear",
             hit(t, "SBOM-MISSING-COMPONENT", "dropbear"), hit(r, "SBOM-MISSING-COMPONENT", "dropbear")))
# 2 stripped: same omission, package database deleted
hardlink_copy(root, case_root)
db_strip(case_root)
t, r = check(case_root, d)
rows.append(("Same omission, package database deleted", "SBOM-MISSING-COMPONENT dropbear",
             hit(t, "SBOM-MISSING-COMPONENT", "dropbear"), hit(r, "SBOM-MISSING-COMPONENT", "dropbear")))
# 3 unaware: one byte of the SSH server changed, SBOM and database untouched
hardlink_copy(root, case_root)
p = os.path.join(case_root, "usr/sbin/dropbear")
b = bytearray(open(p, "rb").read())
b[len(b) // 2] ^= 1
write_new(p, bytes(b))
t, r = check(case_root, doc)
rows.append(("One byte of the SSH server binary changed", "SBOM-INTEGRITY usr/sbin/dropbear",
             hit(t, "SBOM-INTEGRITY", "usr/sbin/dropbear"), hit(r, "SBOM-INTEGRITY", "usr/sbin/dropbear")))
lines = ["| tampering | expected finding | trusting the device DB | bomcheck --reference |", "|---|---|---|---|"]
for name, exp, a, b2 in rows:
    lines.append(f"| {name} | {exp} | {'found' if a else 'MISSED'} | {'found' if b2 else 'MISSED'} |")
    ok &= b2
md = "\n".join(lines)
print(md)
open(os.path.join(work, "tamper_proof.md"), "w").write(md + "\n")
if not ok:
    sys.exit("FAIL: a tampering was not caught in reference mode")
