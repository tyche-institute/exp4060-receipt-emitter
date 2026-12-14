"""row-inputs.py -- the inputs digest of a run of a row of proofs/cbmc/modular.tsv (version 1.3.0).
Usage (from the folder above tools/):
    python3 -I -B tools/row-inputs.py [--src <dir>] <id> <proof|sanity> <model> <cbmc version line>
        prints the sha256 (64 hex digits) of the canonical text of that run; exit 3 if <id> is not a row
    python3 -I -B tools/row-inputs.py [--src <dir>] --all <model> <cbmc version line>
        prints "<id> <mode> <sha256>" for every run of the table (the proof run of every row, and the sanity run of
        every row that has one)
    python3 -I -B tools/row-inputs.py [--src <dir>] --source-sum
        prints the leading 16 hex digits of the sha256 of the 8 source files (the column source of results.tsv)
<dir> is the src/v2 folder of the run (default: src/v2 beside tools/); <model> is x86_64 or arm; the cbmc version line
is the top line of "cbmc --version".

tools/run-modular.sh computes the digest at the start of each run and writes it into <tag>.log.rc (6th field); its
table step and tools/recompute-table.py compute it afresh from the tree and mark a run whose recorded digest is
missing or differs as STALE. Both use this file, so the rule exists once.

The canonical text holds, one item per line: the mode, the model, the cbmc version line, the check flags of the runner
(the line FLAGS= of tools/run-modular.sh), the row fields harness, files, defines, patch, json, replace, preunwind,
unwind, xflags and engine, and then the name and sha256 of every input file, sorted by name: the harness and every file
of proofs/cbmc that it includes, at any depth (s1_value_actions_harness.c includes gram_value_inv_harness.c), every
file of the column files, the patch file and the loop-contract file (if the row has them), every *.h and *_stubs.c
of proofs/cbmc, every file of src/v2 (the harnesses include the .c files of src/v2 and b05_libcrypto_stubs.c), and
tools/resolve-unwind.py (it turns the unwind specs into the loop bounds of the run).
Not in it: timeout_s, expect, the properties label and the number of reachability points; a change of these does not
make a run STALE (the table step applies the expect and the point count of the current table to the log)."""
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROOFS = os.path.join(HERE, "proofs", "cbmc")
TSV = os.path.join(PROOFS, "modular.tsv")
RUNNER = os.path.join(HERE, "tools", "run-modular.sh")
FIELDS = ["harness", "files", "defines", "patch", "json", "replace", "preunwind", "unwind", "xflags", "engine"]
COLS = ["id", "properties", "harness", "files", "defines", "patch", "json", "replace", "preunwind", "unwind", "xflags",
        "engine", "timeout_s", "sanity", "expect"]
SOURCE_FILES = ["config2.h", "receipt2.h", "receipt2.c", "store2.h", "store2.c", "mandate2.h", "mandate2.c", "emitter2.c"]


def rows(tsv=TSV):
    """the rows of modular.tsv as dicts, in order"""
    out = []
    for ln in open(tsv):
        if ln.startswith("#") or not ln.strip():
            continue
        out.append(dict(zip(COLS, ln.rstrip("\n").split("\t"))))
    return out


def flags(runner=RUNNER):
    m = re.search(r'^FLAGS="([^"]*)"', open(runner).read(), re.M)
    if not m:
        sys.exit("row-inputs.py: no FLAGS= line in " + runner)
    return m.group(1)


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def input_files(r, src):
    """name -> path of every input file of row r"""
    files = {"proofs/cbmc/" + r["harness"]: os.path.join(PROOFS, r["harness"])}
    for f in r["files"].split():
        if f == "-":
            continue
        if f.endswith("_stubs.c"):
            files["proofs/cbmc/" + f] = os.path.join(PROOFS, f)
        else:
            files["src/v2/" + f] = os.path.join(src, f)
    if r["patch"] != "-":
        files["proofs/cbmc/" + r["patch"]] = os.path.join(PROOFS, r["patch"])
    if r["json"] != "-":
        files["proofs/cbmc/inv/" + r["json"]] = os.path.join(PROOFS, "inv", r["json"])
    for f in os.listdir(PROOFS):
        if f.endswith(".h") or f.endswith("_stubs.c"):
            files["proofs/cbmc/" + f] = os.path.join(PROOFS, f)
    # the files of proofs/cbmc that the harness includes, at any depth (a .h is in the list already)
    todo = [r["harness"]]
    while todo:
        p = os.path.join(PROOFS, todo.pop())
        if not os.path.isfile(p):
            continue
        for inc in re.findall(r'^[ \t]*#[ \t]*include[ \t]+"([^"]+)"', open(p).read(), re.M):
            if os.path.isfile(os.path.join(PROOFS, inc)) and "proofs/cbmc/" + inc not in files:
                files["proofs/cbmc/" + inc] = os.path.join(PROOFS, inc)
                todo.append(inc)
    for f in os.listdir(src):
        if os.path.isfile(os.path.join(src, f)):
            files["src/v2/" + f] = os.path.join(src, f)
    files["tools/resolve-unwind.py"] = os.path.join(HERE, "tools", "resolve-unwind.py")
    return files


def canonical(r, mode, model, version, src, fl):
    lines = ["row-inputs 2", "mode " + mode, "model " + model, "cbmc " + version, "flags " + fl]
    lines += [k + " " + r[k] for k in FIELDS]
    for name, path in sorted(input_files(r, src).items()):
        lines.append("file " + name + " " + (sha(path) if os.path.isfile(path) else "missing"))
    return "\n".join(lines) + "\n"


def digest(r, mode, model, version, src, fl=None):
    return hashlib.sha256(canonical(r, mode, model, version, src, fl if fl is not None else flags()).encode()).hexdigest()


def all_digests(model, version, src, tsv=TSV):
    """{(id, mode): digest} for every run of the table"""
    fl, out = flags(), {}
    for r in rows(tsv):
        out[(r["id"], "proof")] = digest(r, "proof", model, version, src, fl)
        if r["sanity"] != "no":
            out[(r["id"], "sanity")] = digest(r, "sanity", model, version, src, fl)
    return out


def source_sum(src):
    h = hashlib.sha256()
    for f in SOURCE_FILES:
        with open(os.path.join(src, f), "rb") as fh:
            h.update(fh.read())
    return h.hexdigest()[:16]


def main(argv):
    src = os.path.join(HERE, "src", "v2")
    if len(argv) >= 2 and argv[0] == "--src":
        src, argv = argv[1], argv[2:]
    if argv == ["--source-sum"]:
        print(source_sum(src))
        return 0
    if len(argv) == 3 and argv[0] == "--all":
        for (i, mode), d in all_digests(argv[1], argv[2], src).items():
            print(i, mode, d)
        return 0
    if len(argv) == 4 and argv[1] in ("proof", "sanity"):
        for r in rows():
            if r["id"] == argv[0]:
                print(digest(r, argv[1], argv[2], argv[3], src))
                return 0
        return 3
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
