"""Copy a report file, replacing the local work directory with a placeholder."""
import sys

src, dst, work = sys.argv[1:4]
open(dst, "w").write(open(src).read().replace(work, "$WORK"))
