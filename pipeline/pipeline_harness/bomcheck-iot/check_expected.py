"""Exit 0 when every expected (class, subject) finding is in the report; print what is missing otherwise."""
import json
import sys

rep = json.load(open(sys.argv[1]))
exp = json.load(open(sys.argv[2]))["expected"]
got = {(f["cls"], f["subject"]) for f in rep["findings"]}
miss = [e for e in exp if (e["cls"], e["subject"]) not in got]
for e in exp:
    print(("ok      " if (e["cls"], e["subject"]) not in [(m["cls"], m["subject"]) for m in miss] else "MISSING ")
          + f"{e['cls']:28} {e['subject']:28} {e.get('why', '')}")
if miss:
    sys.exit(f"FAIL: {len(miss)} expected findings not produced")
print(f"{len(exp)} expected findings produced ({len(rep['findings'])} findings in total)")
