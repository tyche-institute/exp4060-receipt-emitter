"""resolve-unwind.py <spec> <loops.txt>: map  func:bound / func@line:bound  rules onto the loop ids of a goto binary.
loops.txt is the output of  goto-instrument --show-loops ; prints  id:bound,id:bound,...  (unmatched loops: nothing)."""
import re, sys
spec, path = sys.argv[1], sys.argv[2]
rules = []
for item in spec.split(","):
    key, bound = item.rsplit(":", 1)
    fn, _, line = key.partition("@")
    rules.append((fn, line, bound))
out, cur = [], None
for ln in open(path):
    m = re.match(r"^Loop (\S+):", ln)
    if m: cur = m.group(1); continue
    m = re.match(r"^\s+file (.*) line (\d+) function (\S+)", ln)
    if m and cur:
        line, fn = m.group(2), m.group(3)
        for rf, rl, rb in rules:
            if rf == fn and (rl == "" or rl == line):
                out.append(f"{cur}:{rb}"); break
        cur = None
print(",".join(out))
