#!/bin/bash
# run-proofs.sh -- runs every CBMC proof of bet B05 listed in proofs/cbmc/proofs.tsv and writes the results table.
# Research code on test keys (exp4060 format-2 board program, src/v2). Written 06.12.2026, bet B05 of "Tyche 2027".
#
#   CBMC=<cbmc binary>   default: cbmc on PATH (the CI installs the pinned CBMC 6.11.0 .deb; see .github/workflows/cbmc.yml)
#   SRC=<src/v2 folder>  default: src/v2 beside this folder if present, else the pinned source tree, extracted
#                        with "git archive" from the private repository of the work (tree id below)
#   JOBS=<n>             parallel proofs, default 6
#   ONLY=<regex>         run only the ids that match
#   MEMKB=<kB>           virtual memory cap per proof, default 20971520 (20 GB) -- a shared machine
#   LOGDIR=<folder>      full CBMC logs, default ${TMPDIR:-/tmp}/b05-cbmc-logs (not kept in git: large)
# Output: results/results.tsv and results/RESULTS.md next to this folder. Exit 0 only if every proof run is
# PROVEN and every sanity run shows each B05_REACHED point reachable.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
PROOFS=$HERE/proofs/cbmc
TSV=$PROOFS/proofs.tsv
RES=$HERE/results
PINNED_TREE=ada50cfad05e60898879e47f0207299ad59f5eed   # labs/opssat-exp4060/src/v2 in origin/main 9226613b50 (05.12.2026)
CBMC=${CBMC:-cbmc}
JOBS=${JOBS:-6}
ONLY=${ONLY:-.}
MEMKB=${MEMKB:-20971520}
LOGDIR=${LOGDIR:-${TMPDIR:-/tmp}/b05-cbmc-logs}
FLAGS="--bounds-check --pointer-check --pointer-overflow-check --signed-overflow-check --unsigned-overflow-check --div-by-zero-check --undefined-shift-check --unwinding-assertions"

one() {   # one <id> <harness> <files> <defines> <unwindset> <timeout> <sanity-flag>
    local id=$1 h=$2 files=$3 defs=$4 uws=$5 tmo=$6 mode=$7
    local args=("$PROOFS/$h") f
    for f in $files; do case $f in *_stubs.c) args+=("$PROOFS/$f");; *) args+=("$SRC/$f");; esac; done
    local log=$LOGDIR/$id.log extra=()
    [ "$mode" = sanity ] && { log=$LOGDIR/$id.sanity.log; extra=(-DB05_SANITY); }
    [ -n "$uws" ] && extra+=(--unwindset "$uws")
    local t0; t0=$(date +%s.%N)
    ( ulimit -v "$MEMKB"; timeout "$tmo" "$CBMC" "${args[@]}" -I "$SRC" -I "$PROOFS" $defs --function harness --unwind 1 \
        "${extra[@]}" $FLAGS ) > "$log" 2>&1
    local rc=$? t1; t1=$(date +%s.%N)
    printf '%s\t%s\t%s\t%.1f\n' "$id" "$mode" "$rc" "$(echo "$t1 - $t0" | bc)" > "$log.rc"
}

if [ "${1:-}" = --one ]; then shift; one "$@"; exit 0; fi

mkdir -p "$RES" "$LOGDIR"
if [ -z "${SRC:-}" ] && [ -f "$HERE/src/v2/emitter2.c" ]; then SRC=$HERE/src/v2; fi   # a copy that carries src/v2
if [ -z "${SRC:-}" ]; then
    SRC=$(mktemp -d "${TMPDIR:-/tmp}/b05-src-XXXXXX")
    git -C "$(git -C "$HERE" rev-parse --show-toplevel)" archive --format=tar "$PINNED_TREE" | tar -x -C "$SRC" && [ -f "$SRC/emitter2.c" ] || { echo "cannot extract tree $PINNED_TREE; set SRC" >&2; exit 2; }
fi
export SRC CBMC MEMKB LOGDIR PROOFS FLAGS
VERSION=$("$CBMC" --version 2>&1 | head -1)
SRCSUM=$(cd "$SRC" && cat config2.h receipt2.h receipt2.c store2.h store2.c mandate2.h mandate2.c emitter2.c | sha256sum | cut -c1-16)
echo "CBMC $VERSION; source $SRC (sha256 of 8 files, first 16: $SRCSUM); $JOBS jobs; logs $LOGDIR"

# job list: id harness files defines unwindset timeout mode
grep -v '^#' "$TSV" | awk -F'\t' -v OFS='\x1f' -v only="$ONLY" '$1 ~ only {$1=$1; print}' | while IFS=$'\x1f' read -r id props h files defs uws tmo san; do
    printf '%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1fproof\n' "$id" "$h" "$files" "$defs" "$uws" "$tmo"
    [ "$san" = yes ] && printf '%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1fsanity\n' "$id" "$h" "$files" "$defs" "$uws" "$tmo"
done | xargs -d '\n' -P "$JOBS" -I{} bash -c 'IFS=$'"'"'\x1f'"'"' read -r a b c d e f g <<< "$1"; "$0" --one "$a" "$b" "$c" "$d" "$e" "$f" "$g"' "$0" {}

# table
OUTT=$RES/results.tsv; fail=0
printf 'id\tproperties\tharness\tdefines\tunwindset\tverdict\tchecks\ttime_s\tsanity\tcbmc\tsource\n' > "$OUTT"
# the table covers EVERY id of proofs.tsv from the logs in LOGDIR (a run with ONLY refreshes some of them)
grep -v '^#' "$TSV" | awk -F'\t' -v OFS='\x1f' '{$1=$1; print}' | while IFS=$'\x1f' read -r id props h files defs uws tmo san; do
    log=$LOGDIR/$id.log; read -r _ _ rc secs < "$log.rc" 2>/dev/null || { rc=NA; secs=NA; }
    checks=$(grep -oE '[0-9]+ of [0-9]+ failed' "$log" | tail -1)
    if [ "$rc" = 0 ] && grep -q 'VERIFICATION SUCCESSFUL' "$log"; then v=PROVEN
    elif grep -q 'VERIFICATION FAILED' "$log"; then v="FAILED: $(grep ': FAILURE$' "$log" | sed 's/^\[[^]]*\] //; s/: FAILURE$//' | head -3 | tr '\n' ';')"
    elif [ "$rc" = 124 ]; then v="TIMEOUT ${tmo}s"
    elif [ ! -f "$log" ]; then v="NOT RUN"
    else v="ERROR rc=$rc: $(grep -iE 'out of memory|error' "$log" | head -1 | cut -c1-80)"; fi
    nb=$(grep -oE 'no body for (callee|function) [A-Za-z0-9_]+' "$log" | sort -u | awk '{print $NF}' | tr '\n' ' ')
    [ -n "$nb" ] && v="$v (no body: $nb)"
    s=-
    if [ "$san" = yes ]; then
        sl=$LOGDIR/$id.sanity.log
        tot=$(grep -c 'SANITY .*: \(SUCCESS\|FAILURE\)$' "$sl"); reached=$(grep -c 'SANITY .*: FAILURE$' "$sl")
        other=$(grep ': FAILURE$' "$sl" | grep -vc 'SANITY')
        if [ "$tot" -gt 0 ] && [ "$tot" = "$reached" ] && [ "$other" = 0 ]; then s="reached $reached/$tot"
        else s="CHECK: reached $reached/$tot, other failures $other"; fi
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$props" "$h" "$defs" "$uws" "$v" "$checks" "$secs" "$s" "$VERSION" "$SRCSUM" >> "$OUTT"
done
{
    echo "# B05 CBMC results"
    echo
    echo "Generated by \`tools/run-proofs.sh\` on $(date -u +%Y-%m-%dT%H:%MZ); CBMC $VERSION; source tree $PINNED_TREE (sha256 of 8 files, first 16: $SRCSUM)."
    echo "Checks on in every run: \`$FLAGS\`, \`--unwind 1\` plus the unwindset (so every loop not named has bound 1 and an unwinding assertion)."
    echo
    echo "| id | properties | harness | defines | verdict | checks failed | time s | sanity |"
    echo "|---|---|---|---|---|---|---|---|"
    tail -n +2 "$OUTT" | awk -F'\t' '{printf "| %s | %s | `%s` | `%s` | %s | %s | %s | %s |\n", $1, $2, $3, $4, $6, $7, $8, $9}'
} > "$RES/RESULTS.md"
cat "$RES/RESULTS.md" | tail -n +6
awk -F'\t' 'NR>1 && ($6 != "PROVEN" || ($9 != "-" && $9 !~ /^reached/)) {bad++} END {exit bad>0}' "$OUTT"
