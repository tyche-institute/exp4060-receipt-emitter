#!/bin/bash
# run-modular.sh -- the MODULAR CBMC proofs of bet B05 (loop invariants + contract stubs, full size), listed in
# proofs/cbmc/modular.tsv; writes results/modular-<cbmc version>-<machine model>/results.tsv and RESULTS.md.
# Research code on test keys (exp4060 format-2 board program, src/v2). Written 06.12.2026, bet B05 of "Tyche 2027".
#
#   CBMC_DIR=<folder>    holds cbmc, goto-cc, goto-instrument; default: the folder of "cbmc" on PATH
#                        (an extracted .deb also needs LD_LIBRARY_PATH=<root>/usr/lib, see tools/get-cbmc.sh)
#   SRC=<src/v2 folder>  default: src/v2 beside this folder if present, else the pinned source tree, extracted
#                        with "git archive" from the private repository of the work (tree id below)
#   JOBS=<n>             parallel runs, default 6
#   ONLY=<regex>         run only the ids that match (the table still lists every id, from the logs in LOGDIR)
#   MEMKB=<kB>           virtual memory cap per cbmc run, default 25165824 (24 GiB; row b64u-4412-mem needs about 13 GiB)
#   LOGDIR=<folder>      logs and goto binaries, default ${TMPDIR:-/tmp}/b05-modular-logs (not in git: large)
#   OUT=<folder>         default results/modular-<cbmc version>-<ARCH> (results/modular-6.11.0 is the table of 1.0.0)
#   STRICT_ONLY=1        the exit status looks only at the ids that match ONLY (default: at every row)
#   ARCH=<x86_64|arm>    the machine model of the proofs (version 1.3.0). x86_64 (default): goto-cc on the host, the
#                        64-bit model of CBMC (8-byte size_t, long and pointers, signed char). arm: the 32-bit
#                        little-endian ARM model, the word size of the board (4-byte size_t, long and pointers,
#                        unsigned char): every C file is preprocessed for armhf by ARM_CPP beforehand (the musl
#                        headers of its docker image), then goto-cc reads the preprocessed files with -mcpu=cortex-a9, which
#                        selects that model. Before the job list, proofs/cbmc/model_probe.c is
#                        built exactly as a row and CBMC reports the model; the run stops (exit 2) when the model is not
#                        the one ARCH asks for. The model goes into the console line, the header of RESULTS.md and the
#                        column model of results.tsv.
#   ARM_CPP=<command>    default tools/armhf-cpp.sh (docker image built from tools/armhf/Dockerfile: Alpine 3.21 for
#                        armhf, gcc 14.2.0, musl headers); called as  ARM_CPP <out dir> <mount>... -- <flags> -- <files>,
#                        and once as  ARM_CPP --describe  (one line for the header of RESULTS.md: the image tag, the
#                        local image id and the gcc version line; a replacement may print anything or nothing)
#
# Resources: the cbmc call runs under /usr/bin/time (if present) and with --verbosity 9, so the table also carries the
# CPU seconds (user + system) and the peak resident memory of the cbmc process, the largest "N variables, M clauses"
# of the log and the solver (the earliest "Solving with ..." line; CBMC 6.11.0 prints "N variables, M clauses" from
# verbosity 8 on, but the solver line only from 9 on). Column time_s stays the wall-clock time of the whole row (all
# steps).
#
# One run = one row of modular.tsv (plus a -DB05_SANITY run when its column sanity holds a number of points):
#   1 goto-cc --function harness <harness> <files> -D__CPROVER__ <defines>
#   2 goto-instrument --add-library                       (CBMC's C library models)
#   3 goto-instrument --remove-function-pointers          (the character-class pointers of quoted())
#   4 goto-instrument --replace-calls f:stub ...          (column replace: a call is replaced by its contract stub;
#                                                          every stub asserts the callee's precondition, and the
#                                                          callee's own row proves the postcondition the stub assumes)
#   5 goto-instrument --unwindset <preunwind>             (loops of helpers that end up inside a contracted loop
#                                                          after inlining are unrolled first, with unwinding assertions)
#   6 goto-instrument --apply-loop-contracts --loop-contracts-file inv/<json>  [--dfcc harness when engine=dfcc]
#                                                          (each loop of the json is replaced by its invariant:
#                                                          base case, step case and the use after the loop are checked)
#   7 cbmc --verbosity 9 --unwind 1 --unwindset <unwind> --unwinding-assertions <checks> [xflags]   (under /usr/bin/time)
# Unwind specs name loops by ORIGIN, "function:bound" or "function@line:bound" (tools/resolve-unwind.py), because loop
# numbers change when the contract pass inlines. Column patch: a unified diff applied to a COPY of src/v2 (negative
# tests: a seeded defect; rows whose id contains old-ll32: the line counter of version 1.2.0). Column expect, one of:
#   PROVEN                 the run succeeds;
#   FAILED:<text>          the run fails, and at least 1 failed property contains <text> in its printed description;
#   FAILED:expr=<text>     the run fails, and the EXPRESSION of at least 1 failed property EQUALS <text> (both trimmed
#                          of spaces), as printed by cbmc --show-properties on the final goto binary for that property
#                          id (the runner writes that list to <LOGDIR>/<id>.props.txt); for runs that print a property
#                          only as "assertion";
#   FAILEDONLY~<regex>     the run fails, and EVERY failed property line, as cbmc prints it without the trailing
#                          ": FAILURE" (so with its id, for example "[scan_chunk.overflow.2] line 201 arithmetic overflow
#                          on unsigned + in cs->ll + 1u"), matches the extended regular expression <regex> (grep -E here,
#                          Python re in tools/recompute-table.py; tools/mk-modular-tsv.py rejects syntax that the 2 read
#                          differently, and "|");
#   x86_64=<e>; arm=<e>    one expect per machine model (each <e> one of the forms above); the run uses the one of its
#                          model. In the sanity run of a row whose expect for the model is FAILEDONLY~<regex>, failures
#                          whose line matches <regex> do not count as other failures (they are reported in the sanity
#                          column).
# FAILED:<text> and FAILED:expr=<text> accept further, unrelated failed properties by design: a seeded defect may break
# several properties. FAILEDONLY~<regex> accepts none.
# Column sanity: "no", or the number of B05_REACHED points that the -DB05_SANITY run must reach (one number, or
# "x86_64=<n>; arm=<n>"). A sanity run is accepted only if every point is reached, their number equals that number and
# no other property fails; otherwise the sanity cell says CHECK and names both numbers.
# Inputs: at the start of each run the runner writes the digest of tools/row-inputs.py (mode, model, cbmc version line,
# check flags, the row fields that shape the run, and the sha256 of every input file) into <tag>.log.rc (6th field).
# The table step computes it afresh: a run whose digest is missing or differs is marked "STALE: inputs changed after
# this run" (ok = no; in the sanity cell STALE), and a log of another machine model is marked "ERROR model <m> in a
# <model> run". Column inputs of results.tsv: the leading 16 hex digits of the digest recorded with the proof run.
# Arm runs: the table step writes <OUT>/preprocessed.sha256, the sha256 of every preprocessed file of every run in
# LOGDIR ("<sha256>  <id>[.sanity]/<n>.i", from the step logs, sorted by name). Each sha256 is taken over the text of
# the file with the folder prefixes of the tree and of the source replaced by @TREE@ and @SRC@ (gcc -E writes absolute
# paths into its line markers), so it does not depend on the folders of the machine; CBMC reads the files unchanged.
# The inv/*.json files are generated by tools/gen-loop-contracts.py; this script checks that the committed files equal
# a fresh generation before it runs anything.
# The committed modular.tsv must equal a fresh output of tools/mk-modular-tsv.py (also checked before any run).
# Start order: the jobs (a proof run per row, and its sanity run) start in descending order of timeout_s, so that the
# longest rows do not start last; the sort is stable (equal timeouts keep the order of modular.tsv, a proof run starts
# before its sanity run). LOGDIR/jobs.txt lists the jobs in that order. The table, RESULTS.md and every other output
# keep the order of modular.tsv.
# Exit 0 only if every row meets its expect and every sanity run reaches the expected number of B05_REACHED points.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
PROOFS=$HERE/proofs/cbmc
TSV=$PROOFS/modular.tsv
PINNED_TREE=7860e44291a4eacbf71fd1548e28fa62b2837c59   # labs/opssat-exp4060/src/v2 with S-1, S-2, F-1 and the 64-bit line counter (lab revision 17, 13.12.2026);
                                                       # before: 36c1d93639afaf640dfa7489c2fe6fbae64fd311 (revision 16, 10.12.2026),
                                                       # 54287781c7df7bf6f1b3220b464c36c4973ed4b8 (revision 15, 09.12.2026),
                                                       # ada50cfad05e60898879e47f0207299ad59f5eed (origin/main 9226613b50, 05.12.2026)
CBMC_DIR=${CBMC_DIR:-$(dirname "$(command -v cbmc 2>/dev/null || echo /usr/bin/cbmc)")}
CBMC=$CBMC_DIR/cbmc; GOTOCC=$CBMC_DIR/goto-cc; GI=$CBMC_DIR/goto-instrument
JOBS=${JOBS:-6}
ONLY=${ONLY:-.}
MEMKB=${MEMKB:-25165824}
LOGDIR=${LOGDIR:-${TMPDIR:-/tmp}/b05-modular-logs}
ARCH=${ARCH:-x86_64}
case $ARCH in x86_64|arm) ;; *) echo "ARCH must be x86_64 or arm" >&2; exit 2;; esac
ARM_CPP=${ARM_CPP:-$HERE/tools/armhf-cpp.sh}
TIMEBIN=/usr/bin/time; [ -x "$TIMEBIN" ] || TIMEBIN=          # without it the resource columns stay empty
FLAGS="--bounds-check --pointer-check --pointer-overflow-check --signed-overflow-check --unsigned-overflow-check --div-by-zero-check --undefined-shift-check --unwinding-assertions"
PY="python3 -I -B"

expect_for() {   # expect_for <expect> <model>: the expect that applies in <model> (NONE if a per-model expect lacks it)
    case $1 in
        x86_64=*|arm=*) local e; e=$(printf '%s\n' "$1" | sed -E 's/; (x86_64|arm)=/\n\1=/g' | sed -n "s/^$2=//p" | head -1)
                        printf '%s' "${e:-NONE}" ;;
        *) printf '%s' "$1" ;;
    esac
}

expr_failed() {   # expr_failed <props.txt> <log> <text>: 0 if the expression of a property that failed in <log> equals <text>
    # cbmc --show-properties prints "Property <id>:", then indented lines (location, description, expression) and an
    # empty line; the expression is the last indented line of the block; both sides are compared without leading and
    # trailing spaces
    awk -v t="$3" 'BEGIN { gsub(/^ +| +$/, "", t) }
                   FNR == NR { if ($0 ~ /^Property [^ ]+:$/) { id = substr($2, 1, length($2) - 1); next }
                               if (id != "" && $0 ~ /^  /) { e = $0; gsub(/^ +| +$/, "", e); ex[id] = e } else if ($0 == "") id = ""
                               next }
                   /: FAILURE$/ && match($0, /^\[[^]]*\]/) { i = substr($0, 2, RLENGTH - 2); if ((i in ex) && ex[i] == t) f = 1 }
                   END { exit !f }' "$1" "$2"
}

resolve() {   # resolve <spec> <goto>: loop ids of <goto> for an origin spec ("-" or empty: nothing)
    [ -z "$1" ] || [ "$1" = - ] && return 0
    "$GI" --show-loops "$2" 2>/dev/null > "$2.loops.txt"
    $PY "$HERE/tools/resolve-unwind.py" "$1" "$2.loops.txt"
}

one() {   # one <id> <harness> <files> <defines> <patch> <json> <replace> <preunwind> <unwind> <xflags> <engine> <timeout> <expect> <mode>
    local id=$1 h=$2 files=$3 defs=$4 patch=$5 js=$6 rep=$7 pre=$8 uw=$9 xf=${10} eng=${11} tmo=${12} exp=${13} mode=${14}
    local tag=$id; [ "$mode" = sanity ] && tag=$id.sanity
    local w=$LOGDIR/work/$tag log=$LOGDIR/$tag.log steps=$LOGDIR/$tag.steps.log src=$SRC f
    rm -rf "$w"; mkdir -p "$w"; : > "$steps"
    local t0; t0=$(date +%s.%N)
    rm -f "$log.time"
    # the inputs digest of this run, taken before anything is built ("-" for a run that is not a row: the model probe)
    local inp; inp=$($PY "$HERE/tools/row-inputs.py" --src "$SRC" "$id" "$mode" "$ARCH" "$CBMC_LINE" 2>/dev/null) || inp=-
    fail() { echo "STEP FAILED: $1" > "$log"; printf '%s\t%s\t%s\t%.1f\t%s\t%s\n' "$id" "$mode" "step:$1" "$(echo "$(date +%s.%N) - $t0" | bc)" "${MODEL_NAME:-NA}" "$inp" > "$log.rc"; }
    if [ "$patch" != - ]; then
        src=$w/src; cp -r "$SRC" "$src"
        ( cd "$src" && patch -p1 --quiet < "$PROOFS/$patch" ) >> "$steps" 2>&1 || { fail patch; return; }
    fi
    local args=("$PROOFS/$h") d=()
    for f in $files; do [ "$f" = - ] && continue; case $f in *_stubs.c) args+=("$PROOFS/$f");; *) args+=("$src/$f");; esac; done
    [ "$defs" != - ] && read -r -a d <<< "$defs"
    [ "$mode" = sanity ] && d+=(-DB05_SANITY)
    if [ "$ARCH" = arm ]; then
        # the armhf preprocessor writes <w>/1.i, 2.i, ... in the order of args. The sha256 of each goes into the step
        # log, taken over its text with the folder prefixes replaced (the patched copy and the source by @SRC@, the
        # tree by @TREE@; gcc -E writes absolute paths into its line markers), so that the preprocessed text of a
        # rebuilt image, in any folder on any machine, can be compared with that of the recorded run
        "$ARM_CPP" "$w" "$HERE" "$LOGDIR" "$SRC" -- -D__CPROVER__ "${d[@]}" -I "$src" -I "$PROOFS" -- "${args[@]}" >> "$steps" 2>&1 || { fail armhf-cpp; return; }
        for f in $(seq 1 ${#args[@]}); do
            printf '%s  %s.i\n' "$(sed -e "s|$w/src/|@SRC@/|g" -e "s|$SRC/|@SRC@/|g" -e "s|$HERE/|@TREE@/|g" "$w/$f.i" | sha256sum | cut -c1-64)" "$f"
        done >> "$steps"
        # The musl time64 asm labels are dropped here. What: musl (32-bit ARM, 64-bit time_t) renames fstat, stat, time
        # and other functions to __fstat_time64 ... by asm labels; the sed below deletes every label of the form
        # __asm__("__<name>_time64"), so the calls keep their POSIX names; nothing else in the files changes. Why: CBMC
        # 6.11.0 has no model of the renamed symbols and aborts on them (DFCC stops on the body-less __fstat_time64),
        # and the file stubs of b05_io_stubs.h (--replace-calls fstat:b05_fstat) would stop applying. Limit: the calls
        # are then bound to CBMC's library models of the POSIX names, which use the 64-bit time_t layout of musl only by
        # accident; this would hide a real time64 difference in any C library function that the proofs do not stub.
        # Today only fstat is reached, and it is stubbed (b05_fstat).
        local pp=() i
        for i in $(seq 1 ${#args[@]}); do
            echo "time64 labels dropped in $i.i: $(grep -oE '__asm__\("__[A-Za-z0-9_]+_time64"\)' "$w/$i.i" | wc -l)" >> "$steps"
            sed -E -i 's/__asm__\("__[A-Za-z0-9_]+_time64"\)//g' "$w/$i.i"; pp+=("$w/$i.i")
        done
        "$GOTOCC" -mcpu=cortex-a9 --function harness "${pp[@]}" -o "$w/1.goto" >> "$steps" 2>&1 || { fail goto-cc; return; }
    else
        "$GOTOCC" --function harness "${args[@]}" -D__CPROVER__ "${d[@]}" -I "$src" -I "$PROOFS" -o "$w/1.goto" >> "$steps" 2>&1 || { fail goto-cc; return; }
    fi
    "$GI" --add-library "$w/1.goto" "$w/2.goto" >> "$steps" 2>&1 || { fail add-library; return; }
    "$GI" --remove-function-pointers "$w/2.goto" "$w/3.goto" >> "$steps" 2>&1 || { fail remove-function-pointers; return; }
    local cur=$w/3.goto ra=() r s
    if [ "$rep" != - ]; then
        for r in ${rep//,/ }; do ra+=(--replace-calls "$r"); done
        "$GI" "${ra[@]}" "$cur" "$w/4.goto" >> "$steps" 2>&1 || { fail replace-calls; return; }
        cur=$w/4.goto
    fi
    if [ "$pre" != - ]; then
        s=$(resolve "$pre" "$cur"); echo "preunwind: $s" >> "$steps"
        if [ -n "$s" ]; then "$GI" --unwindset "$s" --unwinding-assertions "$cur" "$w/5.goto" >> "$steps" 2>&1 || { fail preunwind; return; }; cur=$w/5.goto; fi
    fi
    if [ "$js" != - ]; then
        local ea=(); [ "$eng" = dfcc ] && ea=(--dfcc harness)
        "$GI" "${ea[@]}" --loop-contracts-file "$PROOFS/inv/$js" --apply-loop-contracts "$cur" "$w/6.goto" >> "$steps" 2>&1 || { fail loop-contracts; return; }
        cur=$w/6.goto
    fi
    local ua=(); s=$(resolve "$uw" "$cur"); echo "unwindset: $s" >> "$steps"; [ -n "$s" ] && ua=(--unwindset "$s")
    local xa=(); [ "$xf" != - ] && read -r -a xa <<< "$xf"
    local ta=(); [ -n "$TIMEBIN" ] && ta=("$TIMEBIN" -f '%e\t%U\t%S\t%M' -o "$log.time")
    ( ulimit -v "$MEMKB"; "${ta[@]}" timeout "$tmo" "$CBMC" "$cur" --verbosity 9 --unwind 1 "${ua[@]}" $FLAGS "${xa[@]}" ) > "$log" 2>&1
    local rc=$?
    # expect FAILED:expr=<text>: the list of properties of the same goto binary with the same flags, to map a failed
    # property id to its expression
    case $(expect_for "$exp" "$ARCH") in
        FAILED:expr=*) [ "$mode" = proof ] && ( ulimit -v "$MEMKB"; timeout "$tmo" "$CBMC" "$cur" --show-properties --unwind 1 "${ua[@]}" $FLAGS "${xa[@]}" ) > "$LOGDIR/$tag.props.txt" 2>&1 ;;
    esac
    printf '%s\t%s\t%s\t%.1f\t%s\t%s\n' "$id" "$mode" "$rc" "$(echo "$(date +%s.%N) - $t0" | bc)" "${MODEL_NAME:-NA}" "$inp" > "$log.rc"
    rm -f "$w"/*.goto
}

if [ "${1:-}" = --one ]; then shift; one "$@"; exit 0; fi

for b in "$CBMC" "$GOTOCC" "$GI"; do [ -x "$b" ] || { echo "missing $b (set CBMC_DIR)" >&2; exit 2; }; done
mkdir -p "$LOGDIR"
if [ -z "${SRC:-}" ] && [ -f "$HERE/src/v2/emitter2.c" ]; then SRC=$HERE/src/v2; fi   # a copy that carries src/v2
if [ -z "${SRC:-}" ]; then
    SRC=$(mktemp -d "${TMPDIR:-/tmp}/b05-src-XXXXXX")
    git -C "$(git -C "$HERE" rev-parse --show-toplevel)" archive --format=tar "$PINNED_TREE" | tar -x -C "$SRC" && [ -f "$SRC/emitter2.c" ] || { echo "cannot extract tree $PINNED_TREE; set SRC" >&2; exit 2; }
fi
# the committed rows and loop contracts must be exactly what the generators write
$PY "$HERE/tools/mk-modular-tsv.py" "$LOGDIR/modular-check.tsv" > /dev/null || exit 2
cmp -s "$LOGDIR/modular-check.tsv" "$TSV" || { echo "proofs/cbmc/modular.tsv differs from tools/mk-modular-tsv.py output; regenerate" >&2; exit 2; }
rm -rf "$LOGDIR/inv-check"; $PY "$HERE/tools/gen-loop-contracts.py" "$LOGDIR/inv-check" > /dev/null || exit 2
diff -r "$LOGDIR/inv-check" "$PROOFS/inv" > /dev/null || { echo "proofs/cbmc/inv differs from tools/gen-loop-contracts.py output; regenerate" >&2; exit 2; }
CBMC_LINE=$("$CBMC" --version 2>&1 | head -1)            # the version line, an input of every run (tools/row-inputs.py)
VERSION=$(echo "$CBMC_LINE" | awk '{print $1}')
OUT=${OUT:-$HERE/results/modular-$VERSION-$ARCH}
mkdir -p "$OUT"
export SRC CBMC_DIR CBMC GOTOCC GI MEMKB LOGDIR PROOFS FLAGS HERE PY ARCH ARM_CPP TIMEBIN CBMC_LINE
SRCSUM=$($PY "$HERE/tools/row-inputs.py" --src "$SRC" --source-sum) || exit 2   # sha256 of the 8 source files, leading 16 hex digits

# the machine model, measured: proofs/cbmc/model_probe.c built and checked exactly as a row
"$0" --one model-probe model_probe.c - - - - - - - - classic 600 PROVEN proof
fact() { grep -q "MODEL $1: SUCCESS\$" "$LOGDIR/model-probe.log" 2>/dev/null; }
MF="size_t $(fact 'size_t 4' && echo 4)$(fact 'size_t 8' && echo 8), pointer $(fact 'pointer 4' && echo 4)$(fact 'pointer 8' && echo 8), long $(fact 'long 4' && echo 4)$(fact 'long 8' && echo 8) bytes; char $(fact 'char signed' && echo signed)$(fact 'char unsigned' && echo unsigned); $(fact little-endian && echo little-endian)$(fact big-endian && echo big-endian)"
case $MF in
    "size_t 8, pointer 8, long 8 bytes; char signed; little-endian") MODEL_NAME=x86_64 ;;
    "size_t 4, pointer 4, long 4 bytes; char unsigned; little-endian") MODEL_NAME=arm ;;
    *) MODEL_NAME=unknown ;;
esac
if [ "$MODEL_NAME" != "$ARCH" ]; then
    echo "ARCH=$ARCH but the model probe measured: $MF (log $LOGDIR/model-probe.log); stop" >&2; exit 2
fi
export MODEL_NAME
PPDESC=
if [ "$ARCH" = arm ]; then PPDESC=$("$ARM_CPP" --describe 2>/dev/null | head -1); fi
echo "CBMC $VERSION ($CBMC_DIR); source $SRC (sha256 of 8 files, leading 16 hex digits: $SRCSUM); machine model $MODEL_NAME ($MF); $JOBS jobs; logs $LOGDIR"

# job list, in start order: timeout_s descending; stable, so rows of equal timeout keep the order of modular.tsv and a
# proof run comes before its sanity run. $LOGDIR/jobs.txt lists the jobs in that order (id, mode, timeout_s).
grep -v '^#' "$TSV" | awk -F'\t' -v OFS='\x1f' -v only="$ONLY" 'NF && $1 ~ only {$1=$1; print}' | while IFS=$'\x1f' read -r id props h files defs patch js rep pre uw xf eng tmo san exp; do
    printf '%s\x1f' "$tmo" "$id" "$h" "$files" "$defs" "$patch" "$js" "$rep" "$pre" "$uw" "$xf" "$eng" "$tmo" "$exp"; printf 'proof\n'
    if [ "$san" != no ]; then printf '%s\x1f' "$tmo" "$id" "$h" "$files" "$defs" "$patch" "$js" "$rep" "$pre" "$uw" "$xf" "$eng" "$tmo" "$exp"; printf 'sanity\n'; fi
done | LC_ALL=C sort -s -t $'\x1f' -k1,1nr | cut -d $'\x1f' -f2- > "$LOGDIR/jobs.list"
awk -F'\037' -v OFS='\t' '{print $1, $14, $12}' "$LOGDIR/jobs.list" > "$LOGDIR/jobs.txt"
xargs -d '\n' -P "$JOBS" -I{} bash -c 'IFS=$'"'"'\x1f'"'"' read -r -a a <<< "$1"; "$0" --one "${a[@]}"' "$0" {} < "$LOGDIR/jobs.list"

# table: every id of modular.tsv, from the logs in LOGDIR
# the inputs digest of every run as the tree is now (tools/row-inputs.py: the same code as tools/recompute-table.py)
declare -A DIG
while read -r a b c; do DIG["$a $b"]=$c; done < <($PY "$HERE/tools/row-inputs.py" --src "$SRC" --all "$MODEL_NAME" "$CBMC_LINE")
OUTT=$OUT/results.tsv
printf 'id\tproperties\tharness\tdefines\tpatch\tjson\treplace\texpect\tverdict\tok\tchecks\ttime_s\tsanity\tcbmc\tsource\tcpu_s\tmaxrss_mib\tvars\tclauses\tsolver\tmodel\tinputs\n' > "$OUTT"
STALE="STALE: inputs changed after this run"
grep -v '^#' "$TSV" | awk -F'\t' -v OFS='\x1f' 'NF {$1=$1; print}' | while IFS=$'\x1f' read -r id props h files defs patch js rep pre uw xf eng tmo san exp; do
    ee=$(expect_for "$exp" "$MODEL_NAME")       # the expect of this model
    log=$LOGDIR/$id.log; rc=NA; secs=NA; model=; inp=
    { read -r _ _ rc secs model inp < "$log.rc"; } 2>/dev/null
    [ -n "${model:-}" ] || model=NA; [ -n "${inp:-}" ] || inp=-
    # resources of the cbmc process (proof run): /usr/bin/time puts "Command exited with ..." before the numbers when rc != 0
    cpu=; rss=; vars=; cls=; solver=
    if [ -s "$log.time" ] && tail -1 "$log.time" | grep -qE '^[0-9.]+	[0-9.]+	[0-9.]+	[0-9]+$'; then
        IFS=$'\t' read -r _ tu tsy tm < <(tail -1 "$log.time")
        cpu=$(printf '%.2f' "$(echo "$tu + $tsy" | bc)"); rss=$(( (tm + 512) / 1024 ))
    fi
    if [ -f "$log" ]; then
        read -r vars cls < <(grep -oE '^[0-9]+ variables, [0-9]+ clauses' "$log" | awk '{if ($3 + 0 >= m) {m = $3 + 0; v = $1}} END {if (m) print v, m}')
        solver=$(grep -m1 '^Solving with ' "$log" | sed -E 's/^Solving with //; s/ with simplifier$//')
    fi
    checks=$(grep -oE '[0-9]+ of [0-9]+ failed' "$log" 2>/dev/null | tail -1)
    fl=$(grep ': FAILURE$' "$log" 2>/dev/null | sed 's/^\[[^]]*\] //; s/: FAILURE$//')       # without the property id
    fli=$(grep ': FAILURE$' "$log" 2>/dev/null | sed 's/: FAILURE$//')                       # with the property id
    if [ ! -f "$log" ]; then v="NOT RUN"
    elif [ "$model" != NA ] && [ "$model" != "$MODEL_NAME" ]; then v="ERROR model $model in a $MODEL_NAME run"
    elif [ "$inp" != "${DIG["$id proof"]:-none}" ]; then v=$STALE
    else
        if [[ $rc == step:* ]]; then v="ERROR ${rc}"
        elif [ "$rc" = 0 ] && grep -q 'VERIFICATION SUCCESSFUL' "$log"; then v=PROVEN
        elif grep -q 'VERIFICATION FAILED' "$log"; then v="FAILED: $([ -n "$fl" ] && echo "$fl" | head -3 | tr '\n' ';')"
        elif [ "$rc" = 124 ]; then v="TIMEOUT ${tmo}s"
        else v="ERROR rc=$rc: $(grep -iE 'out of memory|error' "$log" | head -1 | cut -c1-80)"; fi
        nb=$(grep -oE 'no body for (callee|function) [A-Za-z0-9_]+' "$log" 2>/dev/null | sort -u | awk '{print $NF}' | tr '\n' ' ')
        [ -n "$nb" ] && v="$v (no body: $nb)"
    fi
    ok=no
    case $ee in
        PROVEN) [ "$v" = PROVEN ] && ok=yes ;;
        FAILED:expr=*) [[ $v == FAILED:* ]] && expr_failed "$LOGDIR/$id.props.txt" "$log" "${ee#FAILED:expr=}" && ok=yes ;;
        FAILEDONLY~*) [[ $v == FAILED:* ]] && [ -n "$fli" ] && ! printf '%s\n' "$fli" | grep -Evq -- "${ee#FAILEDONLY~}" && ok=yes ;;
        FAILED:*) [[ $v == FAILED:* ]] && echo "$fl" | grep -qF -- "${ee#FAILED:}" && ok=yes ;;
    esac
    s=-
    if [ "$san" != no ]; then
        want=$(expect_for "$san" "$MODEL_NAME")    # the number of points this run must reach
        sl=$LOGDIR/$id.sanity.log; src_rc=NA; smodel=; sinp=
        { read -r _ _ src_rc _ smodel sinp < "$sl.rc"; } 2>/dev/null
        [ -n "${smodel:-}" ] || smodel=NA; [ -n "${sinp:-}" ] || sinp=-
        if [ ! -f "$sl" ]; then s="NOT RUN"
        elif [ "$smodel" != NA ] && [ "$smodel" != "$MODEL_NAME" ]; then s="ERROR model $smodel in a $MODEL_NAME run"
        elif [ "$sinp" != "${DIG["$id sanity"]:-none}" ]; then s=$STALE
        else
            tot=$(grep -c 'SANITY .*: \(SUCCESS\|FAILURE\)$' "$sl"); reached=$(grep -c 'SANITY .*: FAILURE$' "$sl")
            other=$(grep ': FAILURE$' "$sl" | grep -vc 'SANITY'); known=0
            if [[ $ee == FAILEDONLY~* ]]; then    # failures of the expected kind are not counted as other failures
                known=$(grep ': FAILURE$' "$sl" | grep -v 'SANITY' | sed 's/: FAILURE$//' | grep -cE -- "${ee#FAILEDONLY~}"); other=$((other - known))
            fi
            if [ "$tot" -gt 0 ] && [ "$tot" = "$reached" ] && [ "$tot" = "$want" ] && [ "$other" = 0 ] && [ "$known" = 0 ]; then s="reached $reached/$tot"
            elif [ "$tot" -gt 0 ] && [ "$tot" = "$reached" ] && [ "$tot" = "$want" ] && [ "$other" = 0 ]; then s="reached $reached/$tot, expected failures $known"
            elif [ "$src_rc" = 124 ]; then s="TIMEOUT ${tmo}s"
            else s="CHECK: reached $reached/$tot, expected points $want, other failures $other"; fi
        fi
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$props" "$h" "$defs" "$patch" "$js" "$rep" "$exp" "$v" "$ok" "$checks" "$secs" "$s" "$VERSION" "$SRCSUM" "$cpu" "$rss" "${vars:-}" "${cls:-}" "$solver" "$model" "${inp:0:16}" >> "$OUTT"
done
# arm: the sha256 of every preprocessed file, from the step logs (tools/recompute-table.py compares this file with them)
if [ "$ARCH" = arm ]; then
    grep -v '^#' "$TSV" | cut -f1 | while read -r id; do
        for tag in "$id" "$id.sanity"; do
            [ -f "$LOGDIR/$tag.steps.log" ] || continue
            grep -E '^[0-9a-f]{64}  [0-9]+\.i$' "$LOGDIR/$tag.steps.log" | awk -v t="$tag" '{print $1 "  " t "/" $2}'
        done
    done | LC_ALL=C sort -k2,2 > "$OUT/preprocessed.sha256"
fi
{
    echo "# B05 modular CBMC results"
    echo
    echo "Generated by \`tools/run-modular.sh\` on $(date -u +%Y-%m-%dT%H:%MZ); CBMC $VERSION; source tree $PINNED_TREE (sha256 of 8 files, leading 16 hex digits: $SRCSUM)."
    echo "CBMC version line: \`$CBMC_LINE\`."
    echo "Checks on in every run: \`$FLAGS\`, \`--unwind 1\` plus the unwindset (every loop not named and not replaced by its invariant has bound 1 and an unwinding assertion)."
    echo "Machine model: $MODEL_NAME ($MF), measured by \`proofs/cbmc/model_probe.c\`, built and checked exactly as a row (ARCH=$ARCH)."
    [ "$ARCH" = arm ] && echo "Preprocessor of the arm model: ARM_CPP=${ARM_CPP#"$HERE"/}; ${PPDESC:-it printed no description}. The sha256 of every preprocessed file: \`preprocessed.sha256\` in this folder."
    echo "Limits: $JOBS parallel jobs; memory cap per cbmc run $MEMKB kB (ulimit -v); each cbmc run is stopped after the timeout_s of its row in proofs/cbmc/modular.tsv (GNU timeout), and a stopped run is recorded as TIMEOUT."
    echo "Expect: PROVEN; FAILED:<text> (a failed property contains <text>); FAILED:expr=<text> (the expression of a failed property, from cbmc --show-properties, equals <text>); FAILEDONLY~<regex> (every failed property line, with its id and without \": FAILURE\", matches the extended regular expression <regex>); x86_64=<e>; arm=<e> (one expect per machine model; this table uses the one of $MODEL_NAME). FAILED:<text> and FAILED:expr=<text> accept further failed properties by design (a seeded defect may break several)."
    echo "Sanity: a reachability run (-DB05_SANITY) is accepted only if every B05_REACHED point is reached, their number equals the number in column sanity of proofs/cbmc/modular.tsv, and no other property fails; otherwise the cell says CHECK with both numbers."
    echo "Inputs: column inputs holds the leading 16 hex digits of the inputs digest (tools/row-inputs.py) recorded at the start of the proof run; a run whose digest differs from the one of the tree as it is now is marked STALE, and a log of another machine model is marked ERROR."
    echo "Loop contracts: \`proofs/cbmc/inv/\` (generated by \`tools/gen-loop-contracts.py\`). Termination: 11 of the 12 loops replaced by their invariant carry a decreases clause, which CBMC checks on every step: the loop of quoted (receipt2.c), the 4 loops of receipt_parse (receipt2.c), the byte loop of scan_chunk (store2.c) and the 5 loops of mandate_parse (mandate2.c). The read loop of log_scan (store2.c) has none, and its termination is NOT checked in row log_scan: read() may fail with EINTR again and again in the model, and the loop then retries with no state changed. Row log_scan-term-assume-finite-eintr checks the termination of that loop only under 2 assumptions on the environment: read() fails with EINTR only finitely often in one scan (-DB05_EINTR_BUDGET), and one scan reads at most 2^40 bytes (B05_MAX_FILE of b05_io_stubs.h); it is not unconditional termination."
    echo "Times: column time s is the wall-clock time of the whole row (goto-cc, goto-instrument and cbmc); cpu s (user + system) and max RSS MiB (kB / 1024) are those of the cbmc process, from /usr/bin/time; vars and clauses: the largest formula of the log (cbmc --verbosity 9)."
    echo
    echo "| id | properties | harness | defines | expect | verdict | ok | checks failed | wall-clock s | cpu s | max RSS MiB | vars | clauses | solver | sanity | inputs |"
    echo "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"
    tail -n +2 "$OUTT" | awk -F'\t' '{printf "| %s | %s | `%s` | `%s` | `%s` | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $8, $9, $10, $11, $12, $16, $17, $18, $19, $20, $13, $22}'
    echo
    tail -n +2 "$OUTT" | awk -F'\t' '{n++; if ($10=="yes") ok++; if ($13 != "-") {s++; if ($13 ~ /^reached/) sr++}} END {printf "RESULT_MODULAR rows %d, meet their expect %d; sanity runs %d, all points reached %d\n", n, ok, s, sr}'
} > "$OUT/RESULTS.md"
tail -1 "$OUT/RESULTS.md"
# STRICT_ONLY=1: the exit status looks only at the ids that match ONLY (a CI job that runs a part of the rows)
awk -F'\t' -v only="${STRICT_ONLY:+$ONLY}" 'NR>1 && (only == "" || $1 ~ only) {n++; if ($10 != "yes" || ($13 != "-" && $13 !~ /^reached/)) {bad++; print "NOT OK: " $1 " -- " $9 " / sanity " $13}} END {printf "RESULT_EXIT rows looked at %d, not ok %d\n", n, bad; exit bad>0}' "$OUTT"
