# Changes in 1.3.0

The source in `src/v2/` differs from that of 1.2.0 in 1 line of `store2.c`, the fix of finding F-2 (item 15); the
other 13 files are the same, byte for byte (SHA-256 compared). What changes besides is the way the proofs are run and
what they check. Each item below says what changed, why, and what was run to show it.

The table has 218 rows: 27 negative rows (ids `neg-*`), 23 rows with a patch (19 seeded defects and the 4 rows on a
copy with the line counter of 1.2.0, item 15), and 189 reachability runs; `proofs/cbmc/ci-rows.txt` holds
119 of the rows. The full table was run in both machine models (item 16): every row meets its expect,
every reachability run reaches every point, and `tools/recompute-table.py` finds 0 differences between the 2 tables
and their raw logs. Items 1 to 14 record the work as it went, on the source of 1.2.0 and before the fix of item 15:
the rows, counts and results that they name are those of that time, and item 15 says which rows changed afterwards.
The quick runs of item 9 are 72 rows, run once in each machine model with `JOBS=4 STRICT_ONLY=1` and the default
memory cap.

## 1. Two machine models

Until 1.2.0 every run used the machine model of the host: x86-64, with 8-byte `size_t`, `long` and pointers and a
signed `char`. The board is 32-bit ARM (armhf): 4-byte `size_t`, `long` and pointers, unsigned `char`.

- `tools/run-modular.sh` has the setting `ARCH=x86_64|arm` (default `x86_64`). With `ARCH=arm` every C file is
  preprocessed for armhf by `ARM_CPP` (default `tools/armhf-cpp.sh`: gcc 14.2.0 and the musl headers of Alpine 3.21
  for armhf, in the docker image built from `tools/armhf/Dockerfile`), and `goto-cc -mcpu=cortex-a9` reads the
  preprocessed files, which selects the 32-bit ARM model of CBMC. The default `OUT` is
  `results/modular-<cbmc version>-<model>` (`results/modular-6.11.0` holds the table of 1.0.0).
- musl renames `fstat`, `stat`, `time` and other functions to `__fstat_time64` and so on by asm labels. CBMC has no
  model of those names, so the stubs of `proofs/cbmc/b05_io_stubs.h` did not apply and the DFCC step of CBMC (dynamic
  frame
  condition checking, its instrumentation for contracts) stopped
  on the body-less `__fstat_time64` when the labels were kept. The runner drops these labels from the preprocessed
  files, so the calls keep their POSIX names, as in the x86_64 model; each step log counts the labels it dropped (19
  in the `log_scan` row). Limit, stated in the runner: the calls are then bound to CBMC's library models of the POSIX
  names, so a real time64 difference in a C library function that the proofs do not stub would be hidden. Today only
  `fstat` is reached, and it is stubbed.
- A model probe runs before the job list in both modes: `proofs/cbmc/model_probe.c` is built and checked exactly as
  a row, and CBMC reports the size of `size_t`, of a pointer and of `long`, the signedness of `char` and the byte
  order. The run stops with exit 2 when the measured model is not the one `ARCH` asks for. The model goes into the
  console line, into the header of `RESULTS.md` ("Machine model: ...") and into the new last column `model` of
  `results.tsv`, and each `<row>.log.rc` carries it. Measured: `x86_64 (size_t 8, pointer 8, long 8 bytes; char
  signed; little-endian)` and `arm (size_t 4, pointer 4, long 4 bytes; char unsigned; little-endian)`.
- `tools/armhf/Dockerfile` pins the base image by the digest of its linux/arm/v6 manifest (alpine 3.21.10) and the 4
  packages by version (`gcc=14.2.0-r4`, `musl-dev=1.2.5-r12`, `openssl-dev=3.3.7-r2`, `linux-headers=6.6-r1`, the
  versions of the image the runs used). The 4 versions are build arguments (`GCC_VERSION`, `MUSL_DEV_VERSION`,
  `OPENSSL_DEV_VERSION`, `LINUX_HEADERS_VERSION`) with these values as defaults; an empty argument builds without that
  pin, for the day when Alpine no longer serves a pinned build (it keeps only the latest build of a package in a
  branch). `tools/armhf-cpp.sh` takes the image from `ARMHF_IMAGE` (default `exp4060-armhf-cpp:3.21`).
- The runner writes the SHA-256 of every preprocessed file into `<row>.steps.log`, and the table step of an arm run
  writes them all into `<OUT>/preprocessed.sha256` (one line per file: SHA-256, then `<id>[.sanity]/<n>.i`, sorted by
  name), so a published arm table carries them; `tools/recompute-table.py` compares that file with the step logs.
  `gcc -E` writes the absolute path of every file into its line markers, so each SHA-256 is taken over the text with
  the folder prefixes replaced: the source (or the patched copy of a negative row) by `@SRC@`, the tree by `@TREE@`.
  CBMC reads the files as written. The hashes then do not depend on the folders of the machine: the same rows run in
  2 copies of the tree at different depths with 2 log folders give byte-equal `preprocessed.sha256` files.
  The `RESULTS.md` of an arm run names the image (tag and local image id) and its gcc version line
  (`tools/armhf-cpp.sh --describe`).
- Image check: the image was built from the Dockerfile with the pins and once with all 4 arguments empty. Both builds
  installed the same 4 versions as the pins. For 3 rows (`emitter_statics-3`, `fold-from-parse` and
  `log_scan-term-assume-finite-eintr`, with their reachability runs: 16 preprocessed files) each rebuilt image gave
  the same SHA-256 for every preprocessed file as the image of the runs.
- `docs/tool-notes/machine-model.md` describes the 2 models and the finding of item 10.

Result: see items 9 and 16.

## 2. Termination of the loops replaced by an invariant

Until 1.2.0 no loop replaced by its invariant had a termination check. CBMC 6.11.0 reads a `decreases` key from the
loop-contract file and checks the measure on every step.

- `tools/gen-loop-contracts.py` gives a measure to 11 of the 12 loops: the loop of `quoted` (`~q`), the 4 loops of
  `receipt_parse` (`i` for the loop that counts down, `~i` for the others), the byte loop of `scan_chunk` (`~i`) and
  the 5 loops of `mandate_parse` (`~p`, `~i`). `~c` (bitwise not) falls strictly while an unsigned counter `c` grows
  without wrapping; the files hold no subtraction.
- The read loop of `log_scan` has no measure, and row `log_scan` does not check its termination: `read()` may fail
  with `EINTR` again and again in the model, and the loop then retries with no state changed, so no function of the
  state falls on every step. The generator comment and the header of `RESULTS.md` say so.
- New row `log_scan-term-assume-finite-eintr`: the same loop with the measure `~total, b05_eintr_left`, under 2
  assumptions on the environment, not 1: `read()` fails with `EINTR` only finitely often in one scan
  (`-DB05_EINTR_BUDGET`; the harness gives the budget any start value), and one scan reads at most 2^40 bytes
  (`B05_MAX_FILE` of `proofs/cbmc/b05_io_stubs.h`). The measure `~total` falls on a read of n > 0 bytes only because
  `total` stays at most 2^40, and once 2^40 bytes were read the read stub can return only 0 bytes, `EINTR` or `EIO`; a
  file that keeps growing would keep the loop running with no `EINTR` at all. It is not unconditional termination; its
  id and its property text say so, and so do the generator, the comment above the row and the header of `RESULTS.md`.
  A reachability point "read interrupted" in the stub shows that interrupted reads still happen under the
  assumptions.
- 3 new negative tests: `neg-quoted-decreases-wrong` (measure `q`, classic engine, must fail on "Check decreases
  clause"), `neg-scan_chunk-decreases-wrong` (measure `i`, DFCC, must fail on "variant decreases") and
  `neg-log_scan-term-no-measure` (measure `~total` without the `EINTR` assumption, must fail). In this DFCC run with
  `--slice-formula` CBMC prints every loop-contract property as plain "assertion", 17 of them in `log_scan`, so a
  description cannot name the measure check. The expect is `FAILED:expr=tmp_cc$0 < tmp_cc`: the run must fail, and
  the expression of a failed property must equal `tmp_cc$0 < tmp_cc` (the new measure value below the old one), as
  printed by `cbmc --show-properties` on the final goto binary (the runner writes that list to
  `<LOGDIR>/<id>.props.txt`). The lexicographic measure of the row `log_scan-term-assume-finite-eintr` contains this
  text but is not equal to it. In both models the failed property is `log_scan.17` (818 properties), and no other
  property has that expression. A mutation of this row with no measure at all and a wrong invariant
  (`sc->lastlen <= 5692`) fails on another property, whose expression is `!(sc->lastlen >= 5693ul)` in x86_64, and no
  longer meets the expect (`ok` = no in both models; `tools/recompute-table.py` agrees).
- The rows are written by `tools/mk-modular-tsv.py`. The runner now checks that `proofs/cbmc/modular.tsv` equals a
  fresh output of that script, as it already did for `proofs/cbmc/inv/`.
- The measures add checks to the rows that use the changed contract files, so their check counts grow (for example
  `quoted`: 38,116 in 1.2.0, 38,142 now).

`mandate_parse` and its 2 negative rows, with the 5 new measures (`JOBS=3`, `MEMKB=25165824`; wall-clock and CPU
seconds and peak memory of the cbmc process):

| row | x86_64 | arm |
|---|---|---|
| `mandate_parse` | PROVEN, 0 of 1,811 failed, reached 6/6; 1,155 s, CPU 1,148 s, 4,555 MiB | PROVEN, 0 of 1,811 failed, reached 6/6; 461 s, CPU 458 s, 3,929 MiB |
| `neg-mandate_parse-copies-quotes` | fails as expected, 5 of 1,820; 693 s, CPU 690 s, 4,561 MiB | fails as expected, 5 of 1,820; 355 s, CPU 353 s, 3,926 MiB |
| `neg-mandate_parse-no-mseq-check` | fails as expected, 1 of 1,805; 1,275 s, CPU 1,268 s, 4,554 MiB | fails as expected, 1 of 1,805; 794 s, CPU 787 s, 3,934 MiB |

Each has 10 checks more than in the 1.2.0 table (1,801, 1,810, 1,795): the 5 measures. The 5 checks "Check variant
decreases after step" of `mandate_parse` hold.

## 3. Reachability of an accepted receipt

`proofs/cbmc/receipt_parse_harness.c` guarded the point "receipt accepted" with `#if RPTYPE < T_NTYPES`. `T_NTYPES`
is an enum constant, which the preprocessor reads as 0, so the point was compiled out in all 8 rows: no reachability
run showed that the branch with the P-R6 assertions is reachable. The guard is now `#if RPTYPE < 7`, with
`_Static_assert(T_NTYPES == 7, ...)` after the includes. A point "receipt refused" is added on the other branch.

Of the 17 reachability runs that marked only the point "end", these got more points:

- `receipt_parse-t0` to `t6`: "receipt accepted" and "receipt refused"; `receipt_parse-t7`: "receipt refused";
- `f_rules-t0` to `t5`: "rules hold" and "rules refused"; `f_rules-t6`: "rules hold" (`f_rules` has no rule for the
  fault type and returns 0 in its default case);
- `int_value-full`: "value accepted" and "value refused";
- `fold-from-parse`: "newer op check takes over" (the branch of P-S4 that changes the high-water mark).

## 4. Resources per row

The cbmc call runs under `/usr/bin/time -f '%e\t%U\t%S\t%M'` (inside the `ulimit` subshell, around `timeout`; without
`/usr/bin/time` the columns stay empty) and with `--verbosity 9`. New columns of `results.tsv`, before `model`:
`cpu_s` (user + system seconds of the cbmc process), `maxrss_mib` (its peak resident memory in MiB, kB / 1024),
`vars` and `clauses`
(the largest "N variables, M clauses" of the log) and `solver` (the "Solving with ..." line without "with
simplifier"). `time_s` stays the wall-clock time of the whole row; the header of `RESULTS.md` says so. Verbosity 9,
not 8: CBMC 6.11.0 prints "N variables, M clauses" from 8 on but the solver line only from 9 on (checked on the model
probe and on 4 rows); 9 adds about 50 to 190 lines to a log, and more in rows that unwind long loops ("Unwinding loop
... iteration N", 5,534 lines in `b64u-4412-mem`).

Check that the verdict parsing is unchanged: 6 rows that no other item touches (`int_value-full`, `f_rules-t5`,
`bytewise_less`, `neg-bytewise_less-not-strict`, `fold-from-parse`, `neg-mandate_lists-skips-first`; MiniSat and
CaDiCaL, proofs and negative tests) were run with the new runner: the same verdict, `ok` and check count as the 1.2.0
table for all 6 (the sanity counts differ only by the points of item 3).

## 5. One table for every function

The whole-function rows of P-R1, P-R2, P-R3, P-J1, P-C1 to P-C4 and P-E1 (14 rows, every PROVEN row of these
properties in `results/cbmc-6.11.0/results.tsv`) are now rows of `modular.tsv`, written by `tools/mk-modular-tsv.py`
with the same ids, harnesses and defines (their timeouts: item 11). The unwind specs
name loops by function; `harness@line` is used where 2 loops of one harness have different bounds (`hex-*`: the loop
at line 53; `b64u-4412-mem`: only the loop at line 29 is named, as before; `emitter_statics-1`: lines 32 and 33). The
2 rows that had no reachability run (`b64u-4412-mem`, `b64u_enc-3309`) still have none. `jb_put_harness.c`: the
point "jb_put appended" is compiled only without `-DHUGE`, where an append is possible (with `-DHUGE` the length is at
least 1,400 and the point was unreachable by construction: "reached 1/2" in the 1.0.0 record).
`proofs.tsv`, `tools/run-proofs.sh` and the old result folders stay as the record.

Result: see items 9 and 16.

## 6. Stub preconditions

`b05_value_stub`, `b05_gram_match_stub` (`proofs/cbmc/b05_stubs.h`) and `b05_quoted_stub`
(`proofs/cbmc/s1_split_harness.c`) now assert `n == 0 || __CPROVER_r_ok(s, n)`, as the other stubs do. Each caller
must now show that the bytes it hands on are readable. Rows that use these stubs gain checks: for example
`actions_split` (run on its own, x86_64): PROVEN, 0 of 2,527 failed (1.2.0: 0 of 2,522), reachability 5/5, 929 s.

## 7. Table check in the tree

`tools/recompute-table.py <modular.tsv> <results.tsv> <logdir> [<source checksum>] [--cbmc-line <line>] [--model <m>]`
rebuilds verdict, check count, `ok`, the sanity cell, wall-clock time and the resource and model columns of every row
from the raw logs, without the runner, and compares them with the table. It also compares the columns `properties`,
`harness`, `defines`, `patch`, `json`, `replace` and `expect` with `proofs/cbmc/modular.tsv`, and, when the 4th
argument is given, the column `source` of every row with it (`tools/row-inputs.py --source-sum` computes it from the
tree). It knows every expect form of the runner and the rules of item 11: the number of reachability points, the
inputs digest (it recomputes the digest of every run from the tree with the same code as the runner, and compares it
with the log and with the column `inputs`), and a log of another machine model ("ERROR model <m> in a <model> run",
also printed as a CAUSE line). It compares the column `cbmc` with the version line in the header of `RESULTS.md`, or
with `--cbmc-line`, and for an arm table it compares `preprocessed.sha256` with the step logs. Exit 1 on any
difference. Its usage text lists what it cannot see: whether a log came from a real cbmc run, inputs outside the
digest (the runner apart from its check flags, the other tools apart from `tools/resolve-unwind.py`, the settings
`ARM_CPP` and `ARMHF_IMAGE`, the CBMC binaries apart from their version line, the docker image), the timeout, label
and expect of a row (not inputs of a run), whether every row was run, the resolved
unwindset, and the source checksum when the 4th argument is left out.
Checked on forged tables and log folders (each exit 1 unless said): a table altered in 1 cell; the properties text and
an expect cut (2 differences); a wrong source checksum (1 difference per row); a forged `cbmc` cell; a forged
`inputs` cell; a STALE row set back to PROVEN; a line of `preprocessed.sha256` changed; another `--cbmc-line` (every
row with a log STALE); an x86_64 log in an arm log folder and the other way round (the runner writes "ERROR model
x86_64 in a arm run", recompute agrees and prints the cause, exit 0). The tables of item 9 give 0 differences, and so
do the 2 tables of the full run (item 16).

## 8. Tool notes

`docs/tool-notes/` holds 2 self-contained C files and a README with the exact commands and the output of CBMC 6.11.0:
`row-pointer-counterexample.c` (H-23: a counterexample that no execution can produce; `** 1 of 52
failed`) and `row-bound-through-pointer.c` (H-28: a write 1 byte past a row is caught for a plain array, a structure
member and a 1-dimensional row, and not through a pointer to the structure: `** 0 of 14 failed`). The comment in
`proofs/cbmc/s1_aux_harness.c` points to the new path. The README of the notes also names the known defect of CBMC
that
H-23 matches (CBMC issue 9391: a read through a pointer to a row of an array of arrays with a symbolic row index is
unconstrained, and a write through it is lost), shows the lost write on the structure of the note in 11 lines, and
says why no proof of this release meets it: the proofs take a pointer to a name row of `act`, the only such array of
the program, only with a constant index. That rests on reading; the table was not run on a CBMC with the fix.

## 9. Quick runs in both models

Command (from this folder; `<rows>` is the list of the 72 ids joined by `|`: every row recorded at 30 s or less in the
earlier quick runs of this version, every row whose inputs item 10 changed, and every new row of item 10):

    ARCH=x86_64 ONLY="^(<rows>)$" JOBS=4 STRICT_ONLY=1 LOGDIR=<logs x86_64> OUT=<out x86_64> tools/run-modular.sh
    ARCH=arm    ONLY="^(<rows>)$" JOBS=4 STRICT_ONLY=1 LOGDIR=<logs arm>    OUT=<out arm>    tools/run-modular.sh
    python3 -I -B tools/recompute-table.py proofs/cbmc/modular.tsv <out>/results.tsv <logs> \
        "$(python3 -I -B tools/row-inputs.py --source-sum)" --cbmc-line "$(cbmc --version | head -1)"

The default memory cap (24 GiB) was used; both models ran at the same time on one machine, next to other work, so the
times are longer than on an idle machine (for example `parse_line`: 2,354 s in x86_64 and 1,820 s in arm, against a
timeout of 3,600 s at the time). `tools/recompute-table.py` found 0 differences in both tables (216 rows each, 72 with
a log, no row STALE), with the source checksum and the cbmc version line given; for the arm table it also checked the
151 lines of `preprocessed.sha256` against the step logs. After the timeouts and the start order of item 11 changed
(neither is an input of a run), the table step of the final runner rebuilt both tables from the same logs byte for
byte, and `tools/recompute-table.py` again found 0 differences.

| | x86_64 | arm |
|---|---|---|
| rows run | 72 | 72 |
| meet their expect | 72 | 72 |
| PROVEN, as expected | 57 (including `neg-scan_chunk-run-bound-2e32`, which expects PROVEN in x86_64) | 55 |
| `scan_chunk` and `neg-scan_chunk-run-bound-2e32`: fail only on the counter property (`FAILEDONLY~`, item 10) | - | 2 of 2 |
| negative rows failing as they must | 15 of 15 | 15 of 15, besides `neg-scan_chunk-run-bound-2e32` above |
| reachability runs with every point reached, the expected number of points and no other failure | 51 of 51 | 51 of 51 (`scan_chunk`: "reached 3/3, expected failures 2") |

Against the earlier quick runs (67 rows in both): 56 rows have the same verdict, `ok`, check count and reachability
in both models. The 11 others are the rows of `scan_chunk` and `log_scan` whose harness, stub or loop invariant item
10
changed: `scan_chunk`, its fix row and its 3 old negative rows have 54 checks more (`scan_chunk` and its fix row 689
instead of 635; `neg-scan_chunk-over-ignored` 671, `neg-scan_chunk-inv-no-prevseq-bound` 670 and
`neg-scan_chunk-decreases-wrong` 689; the new assertion "keeps sc->size", the new invariant clause and the pointer
checks of the new reads of `sc->size`); `log_scan`, `log_scan-term-assume-finite-eintr`, their 2 fix rows and their 2
old negative rows have 53 more (`log_scan` and its fix row 817, `log_scan-term-assume-finite-eintr` and its fix row
834, `neg-log_scan-no-tail-check` 811 and `neg-log_scan-term-no-measure` 818); the 4 positive `log_scan` rows have 1
reachability point more ("long run possible");
some verdict texts name other line numbers of the harnesses. Every verdict and `ok` is the same. `parse_line` (0 of
3,816, reached 2/2 in both models) and 4 rows of item 10 (`scan_chunk-run-below-2e32`,
`neg-scan_chunk-run-bound-2e32`, `neg-log_scan-no-total-check` and `neg-log_scan-no-size-check`) had not run before.

**Check counts that differ between the 2 models** (same verdict): the 18 `value-*` rows of these runs and the 2
negative rows built on them have 95 more checks in the arm model (for example `value-H64`: 51,422 and 51,517). In the
32-bit model CBMC writes the index of `s[st + b05_wit_k]` in the invariant of `quoted` as
`s + (signed int)st + (signed int)b05_wit_k`, with a signed-overflow check for the addition (29 more in that
expression) and more pointer checks in `quoted`; all of them hold. The 3 old negative rows of `scan_chunk` fail on
more
checks in the arm model (the counter property of item 10 comes on top of the seeded defect); each still fails on the
property it was written to break. Every other row, the negative rows of `log_scan` included, has the same check count
and reachability in both models and the same failed properties, except `scan_chunk` and
`neg-scan_chunk-run-bound-2e32` (item 10).

**Changes against the 1.2.0 table** (x86_64 model; rows of the earlier quick runs and of these runs):

- more checks, same verdict: `quoted` and its 3 old negative rows (+26: the measure), 22 `value-*` rows and 2 of their
  negative rows (+35: the measure of `quoted`, inlined), `value-ACTIONS` and its negative row (+30), `scan_chunk`
  and its 2 old negative rows (+55: the measure, and the assertions and invariant clause on `sc->size` of item 10),
  `log_scan` and `neg-log_scan-no-tail-check` (+53: the assertions, the ghost and the invariant clauses of item 10),
  the 46 `gram_match-*` rows of the quick set (+10: the readability check of the `value` stub), the 8
  `receipt_parse-*` rows and `neg-receipt_parse-int-refusal-ignored` (+24: 4 measures and the readability check of
  the `gram_match` stub), `parse_line` (+25: the assertion "keeps sc->size" and the 24 pointer checks of its reads of
  `sc->size`);
- more reachability points: `receipt_parse-t0` to `t6` 3 of 3 (1.2.0: 1 of 1), `t7` 2 of 2, `f_rules-t0` to `t5`
  3 of 3, `f_rules-t6` 2 of 2, `int_value-full` 3 of 3, `fold-from-parse` 2 of 2, `log_scan` 4 of 4; every new point
  is reached;
- the rows that neither the measures nor the stubs touch (`int_value-full`, `f_rules-*`, `fold-from-parse`,
  `bytewise_less`, `mandate_lists` and their negative rows): the same check count as in 1.2.0.

**The 14 rows from the whole-function table**: all PROVEN in both models, with the same check count in both. Against
the record of 1.0.0, the rows that compile only `receipt2.c` have 19 more checks (for example `hex-sym` 2,097 and
2,078) and the 3 `emitter_statics` rows have 1 or 7 fewer (4,635 and 4,636; 3,895 and 3,902; 3,801 and 3,808). The
cause is the source, not the new route: `tools/run-proofs.sh`'s own command (`cbmc` on the C files) gives the same
counts on the source of 1.2.0 (`hex-sym` 2,097, `emitter_statics-3` 3,801). The whole files are compiled into these
harnesses, and S-1, S-2 and F-1 changed `receipt2.c`, `store2.c` and `mandate2.c`. `jb_put-huge` now reaches its 1
point (1.0.0: 1 of 2, see item 5).

## 10. The 32-bit line counter of `scan_chunk` (arm model)

This item is the record of the finding, on the source of 1.2.0. Item 15 applies the fix to `src/v2` and moves the rows
of this item that are about the 4-byte counter onto a copy of the source.

`store2.c` keeps the length of the open line in `struct chunk_st { size_t ll; ... }`, and line 201 does `cs->ll++`
for every byte of a line longer than `MAX_RLINE - 1` (5,693) bytes. The proof of `scan_chunk` allows a counter of up
to
2^40 (`B05_MAX_FILE`). In the arm model `size_t` has 4 bytes, so the counter wraps at the 2^32-th byte after the
last line feed; in the x86_64 model (8 bytes) it cannot wrap below that bound, so no host run could show it. Details:
`docs/tool-notes/machine-model.md`.

- Proof-side sums made 64-bit, in every model: `ll0` and the bound "ll and nlines grow by at most n" in
  `proofs/cbmc/s2_chunk_harness.c`, the same bound in the contract stub of `scan_chunk` in
  `proofs/cbmc/s2_logscan_harness.c`, and the bound on `ll` in the loop invariant of `scan_chunk`
  (`(unsigned long long)cs->ll <= (unsigned long long)__CPROVER_loop_entry(cs->ll) + (unsigned long long)i`, in
  `tools/gen-loop-contracts.py`). Before, the arm run failed on these sums too (6 failed checks in `scan_chunk`, 1 in
  each `log_scan` row). In the x86_64 model every verdict and check count of these rows and their negative rows is the
  same as before.
- Before that change the arm run of `scan_chunk` failed on 6 checks: 3 proof-side sums (`harness.overflow.1`,
  `_fn.overflow.5`, `_fn.overflow.7`), 1 step check of the 32-bit invariant (`scan_chunk.loop_invariant_step.4`) and
  the 2 checks of the program at line 201; each `log_scan` row failed on 1 check (the sum `ll0 + n` in the stub).
- Result in the arm model: `scan_chunk` fails on 2 of 689 checks, both the property of the program `arithmetic
  overflow on unsigned + in cs->ll + 1u` at `store2.c` line 201 (2 property ids for the 2 copies of the loop body that
  the loop-contract step makes), and on nothing else. `log_scan` and `log_scan-term-assume-finite-eintr` are PROVEN in
  the arm model (0 of 817, 0 of 834).
- Row `scan_chunk` has one expect per model (item 11), tied to the program location by the property id and the line:

      x86_64=PROVEN; arm=FAILEDONLY~^\[scan_chunk\.overflow\.[0-9]+\] line 201 arithmetic overflow on unsigned \+ in cs->ll \+ 1u$

  The guarded `line[cs->ll++]` at line 200 prints the same description, and so could a property of the harness; a
  failure there does not meet this expect (3 forged logs: the failure moved to line 200, to a harness property, or
  only its property id changed: `ok` = no in the runner and in `tools/recompute-table.py`). Its reachability run in
  the arm model fails on the same
  property, which is not counted as an other failure there ("reached 3/3, expected failures 2").
- The negative rows of `scan_chunk` and `log_scan` keep their expects: each names a property of its own seeded defect
  (`stub parse_line: precondition len <= MAX_RLINE - 1`, `precondition *prevseq <= 2^53-1`, `variant decreases`,
  `P-S6 the last line and the torn tail fit MAX_RLINE - 1`, the measure expression of item 2), and each of these
  properties holds in the unmodified row in both models, so none of them can be met by the counter wrap. In the arm
  model the 3 negative rows of `scan_chunk` also fail on the counter property, in addition; the negative rows of
  `log_scan`, where `scan_chunk` is replaced by its contract stub, do not.
- A proposed fix, NOT applied to `src/v2`: `proofs/cbmc/fix/ll-counter-64bit.patch` (1 line: `uint64_t ll`). New rows
  `scan_chunk-fix-ll64`, `log_scan-fix-ll64` and `log_scan-term-assume-finite-eintr-fix-ll64` apply it to a copy of
  `src/v2` through the column `patch` and expect PROVEN in both models, each with its reachability run. The patch
  file has 1 line of context. Compiled with `gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -Wno-unused-parameter
  -O2 -c store2.c`: no new warning on the x86_64 host (gcc 13.3.0; the 2 object files are byte-identical) or in the
  armhf image (gcc 14.2.0; the text section grows by 48 bytes, from 4,178 to 4,226). "No new warning" holds for these
  flags: with `-Wconversion` added, the armhf build of the patched file reports 1 narrowing at `store2.c` line 198
  (`cs->ll`, now `uint64_t`, passed as the `size_t` length to `parse_line`). It is harmless, because that call happens
  only when `over == 0`, and then `ll` is at most 5,693. The unpatched file has no such warning.
- A scan in which the counter can wrap returns 2 (machine-checked in both models; `docs/tool-notes/machine-model.md`):
  - `parse_line` and `scan_chunk` keep `sc->size`. Row `parse_line` asserts "P-S6 parse_line keeps sc->size" and row
    `scan_chunk` asserts "S2-A scan_chunk keeps sc->size" (both `sc->size == sz0`); the contract stubs of the 2
    functions assume `sc->size == sz0`, the same form, and the loop invariants of `scan_chunk` and of the read loop
    (`tools/gen-loop-contracts.py`) carry `sc->size == __CPROVER_loop_entry(sc->size)`. These are the only 2 new
    `__CPROVER_assume` lines of the stubs; each callee's own row proves what the stub assumes.
  - Rows `log_scan` and `log_scan-term-assume-finite-eintr` (and their fix rows) assert "P-S6 a scan that does not
    return 2 has read at most MAX_LOG - MAX_RUN_BYTES bytes" and "P-S6 a scan in which more than 2^32 - 1 bytes may
    follow the last line feed returns 2". The second uses the ghost variable `b05_long_run` of
    `proofs/cbmc/s2_logscan_harness.c`, which the contract stub of `scan_chunk` sets when `B05_LONG_RUN(ll0, n)` holds
    (`ll0 + n > 4294967295`, a macro of `proofs/cbmc/b05_scan_stubs.h`; the same bound in both models), and the
    read-loop invariant `b05_long_run == 0 || total > 4294967295`. Both hold in
    both models, and the new reachability point "long run possible" is reached in both. In the arm model this covers
    every chunk in which the 4-byte counter can wrap; in the x86_64 model it is a true statement about very long
    lines.
  - New row `scan_chunk-run-below-2e32` (`-DB05_RUN_BELOW_2E32`: the harness assumes `!B05_LONG_RUN(ll0, n)`, the
    negation of the same macro, only under this define) is PROVEN in both models, the addition at line 201 included:
    without the ghost condition the
    counter does not wrap. New negative row `neg-scan_chunk-run-bound-2e32` (the bound 4294967296,
    `-DB05_RUN_LIMIT=4294967296ull`) expects `x86_64=PROVEN; arm=FAILEDONLY~` with the same expression as
    `scan_chunk`,
    and meets it: the bound is tight.
  - New negative rows `neg-log_scan-no-total-check` (`proofs/cbmc/neg/ls-no-total-check.patch` deletes `if (total !=
    sc->size) return 2;`, line 225) and `neg-log_scan-no-size-check` (`proofs/cbmc/neg/ls-no-size-check.patch`
    deletes the check of `MAX_LOG - MAX_RUN_BYTES`, line 213) expect a failure of the assertion on the long run; each
    fails on both new assertions, in both models.
  - The condition of the ghost and the assumption of row `scan_chunk-run-below-2e32` are one macro, so the 2 halves of
    the argument cannot drift apart (with 2 separate comparisons, a ghost bound set 1 too high left every row
    PROVEN). What still rests on reading, as before: that `parse_line` writes no object other than those its row
    checks.

At the time of this item the program in `src/v2` was unchanged. Item 15 changes it.

## 11. Expect forms, reachability counts, inputs digest, memory cap and the header of `RESULTS.md`

- The column `expect` of `proofs/cbmc/modular.tsv` takes, besides `PROVEN` and `FAILED:<text>`:
  - `FAILED:expr=<text>`: the run fails, and the expression of a failed property, from `cbmc --show-properties` on
    the final goto binary (written to `<LOGDIR>/<id>.props.txt`), equals `<text>` (both trimmed of spaces);
  - `FAILEDONLY~<regex>`: the run fails, and every failed property line, as cbmc prints it without ": FAILURE" (so
    with its property id, for example `[scan_chunk.overflow.2] line 201 arithmetic overflow on unsigned + in cs->ll +
    1u`), matches the extended regular expression `<regex>` (`grep -E` in the runner, Python `re` in
    `tools/recompute-table.py`);
  - one expect per machine model, `x86_64=<expect>; arm=<expect>` (no `|`, so the Markdown table of `RESULTS.md`
    stays intact).
  `FAILED:<text>` and `FAILED:expr=<text>` accept further, unrelated failed properties by design: a seeded defect may
  break several. `tools/mk-modular-tsv.py` stops with exit 1 on a malformed cell: a per-model expect that does not
  name exactly the 2 models once each, an unknown form, a `|` or a tab, and a regular expression with syntax that
  `grep -E` and Python `re` read differently: `(?`, a backslash inside `[...]` (a plain character for `grep -E`, an
  escape for Python), a backslash before anything but `. [ ] ( ) * + ? { } ^ $ \` (`grep -E` reads `\<`, `\>`, `\b`,
  `\w` as operators), `[:`, `[=` or `[.` inside `[...]`, and a quantifier right after a quantifier (`+?`, `*+` and
  the like: lazy or possessive for Python, 2 quantifiers for `grep -E`). A `FAILEDONLY~` regular expression must
  start with `^` and end with `$`, so that every failed line must match whole. `tools/run-modular.sh`,
  `tools/mk-modular-tsv.py` and `tools/recompute-table.py` share these rules.
- The column `sanity` holds the number of reachability points that the `-DB05_SANITY` run must reach (or `no`),
  written at each row of the generator (one number per model is possible; no row needs it). The numbers come from the
  logs of this version where a row had run, and from `cbmc --show-properties` on the sanity goto binary of every row
  in both models (the properties whose description starts with "SANITY "); the 2 sources agree, and both models give
  the same numbers. A reachability run is accepted only if every point is reached and their number is this number;
  otherwise the cell says `CHECK: reached <k>/<n>, expected points <m>, other failures <f>`. A run of `scan_chunk`
  with
  1 point removed from the harness gives `CHECK: reached 2/2, expected points 3, other failures 0`.
- Inputs digest (`tools/row-inputs.py`): at the start of each run the runner writes, as the 6th field of
  `<tag>.log.rc`, the sha256 of a canonical text of the mode, the model, the cbmc version line, the check flags, the
  row
  fields harness, files, defines, patch, json, replace, preunwind, unwind, xflags and engine, and the name and sha256
  of every input file (the harness and the files of `proofs/cbmc` that it includes, at any depth, the files of the
  column `files`, the patch and loop-contract files, every `*.h` and `*_stubs.c` of `proofs/cbmc`, every file of
  `src/v2`, and `tools/resolve-unwind.py`, which turns the unwind specs into loop bounds). The table step computes it
  afresh for every run: a missing or
  different digest makes the verdict `STALE: inputs changed after this run` (`ok` = no; in the sanity cell `STALE`).
  `results.tsv` has a new last column `inputs` (the leading 16 hex digits). Timeout, expect, the properties label and
  the number of points are not in the digest. Checked on copies of the log folders of item 9 (72 rows): a changed
  header of `proofs/cbmc` makes all 72 rows and their 51 reachability runs STALE; a changed `s2_chunk_harness.c` makes
  exactly its 7 rows STALE; a changed loop contract file makes exactly the rows that use it STALE (1 in the test), a
  changed define or unwind value exactly that row; a changed timeout and label make none STALE. A changed
  `gram_value_inv_harness.c`, which `s1_value_actions_harness.c` includes, makes the runs of `value-ACTIONS` and
  `neg-value-ACTIONS-len-short` STALE as well as those of the `value-*` rows.
- A log whose `.rc` names another machine model than the run gets the verdict `ERROR model <m> in a <model> run`.
- The default memory cap of `tools/run-modular.sh` is now `MEMKB=25165824` (24 GiB; before: 12 GiB, too small for
  `b64u-4412-mem`, which needs about 13 GiB). The header of `RESULTS.md` names the number of jobs, the memory cap per
  cbmc run, the timeout rule (each cbmc run stops after the `timeout_s` of its row and is recorded as TIMEOUT), the
  cbmc
  version line, and the rules for the expect, the reachability count and the inputs digest.
- The column `maxrss_mb` is renamed `maxrss_mib`: the value is kB / 1024.
- Timeouts, by 1 rule, written at each row of `tools/mk-modular-tsv.py` (`TIMEOUT_S`): the larger of the earlier
  value and 3 times the longest wall-clock time recorded for the row or its reachability run, in the result tables of
  1.2.0 (the 2 whole-function tables included, for rows of the same id) or in any run of this version (a run that was
  cut or hit its timeout counts with the time it reached),
  rounded up to a multiple of 600 s, and at least 14,400 s for `value-ENUM-RFR` and `value-ENUM-CHR`. 35 rows get a
  longer timeout: `value-ENUM-CHR` 15,600 s (5,012 s in 1.2.0), `value-ENUM-RFR` 14,400 s (it reached its 3,600 s in
  the arm model under load), 12 rows of `gram_match` G_M from 12,000 to 21,600 s (up to 7,194 s in 1.2.0), and
  `actions_split`, `value-ACTIONS`, `parse_line`, `b64u-4412-mem`, `b64u_enc-3309`, 3 rows of `receipt_parse`, 3 of
  `gram_match` G_RS, `neg-mandate_parse-no-mseq-check`, `quoted`, `value-ENUM-RSR` and 7 other `value-*` rows. A
  timeout is not an input of a run (it does not change what a row proves), so no run became STALE. After part 1 of the
  first full run 48 rows of `gram_match` got a longer timeout again (item 16).
- Solver: `value-ENUM-RFR` and `value-ENUM-CHR` now run with CaDiCaL (`--sat-solver cadical`), as `actions_split`,
  `value-ACTIONS`, `bytewise_less`, `mandate_lists` and `mandate_parse` already did. Each of the 2 rows ran in both
  models with both solvers, 8 runs at the same time on one machine; all were PROVEN with the same check counts.
  MiniSat
  took 1,275 s (x86_64) and 2,127 s (arm) for `value-ENUM-RFR` and 1,934 s and 2,307 s for `value-ENUM-CHR`;
  CaDiCaL took 431 s and 322 s, and 623 s and 531 s. The same comparison on 2 rows of `gram_match` G_M, the slowest
  and the fastest of the 1.2.0 table, gave little: `G_M-18` took 2,981 s and 2,639 s with MiniSat (x86_64 and arm) and
  2,870 s and 2,207 s with CaDiCaL; `G_M-13` took 3,424 s with MiniSat in the arm model and 3,391 s and 3,245 s with
  CaDiCaL (the x86_64 MiniSat run was stopped at 3,430 s). CaDiCaL needed about 3 times the peak memory (5.2 to 6.6 GB
  against 1.6 to 2.0 GB), so the G_M rows stay with MiniSat.
- Start order: `tools/run-modular.sh` starts the jobs in descending order of `timeout_s` (stable: rows of equal
  timeout keep the order of `modular.tsv`, and a proof run starts before its reachability run), so that a long row
  does not start last and finish hours after the rest. `LOGDIR/jobs.txt` lists the jobs in that order. The table,
  `RESULTS.md` and every other output keep the order of `modular.tsv`. Checked on 8 rows (15 jobs, x86_64): the jobs
  started in the order of `jobs.txt`, none was dropped or run twice, and the table equals the one of item 9 for
  these rows apart from the time and resource columns.

## 12. Continuous integration

`.github/workflows/cbmc.yml` has 2 jobs: `cbmc` (the x86_64 model, as before) and `cbmc-arm` (the arm model: QEMU user
emulation through `docker/setup-qemu-action`, pinned by commit; the action pulls its binfmt image by tag, not by
digest). The arm job builds the image from `tools/armhf/Dockerfile` with the pins; if that build fails, it builds the
image again without the pins and prints a warning annotation that says so. It then runs the same rows with `ARCH=arm`,
and compares the SHA-256 of the preprocessed files of the rows that ran (taken with the folder prefixes replaced, item
1, so the folders of the runner do not matter) with the recorded file `results/modular-6.11.0-arm/preprocessed.sha256`
(only the lines of those rows): a difference is a warning annotation that lists the rows, not a failure; a row of the
job that the record does not hold is named in a warning of its own. The proofs of the job then hold for the C library
headers of that day, and the artifact carries the new hashes. A missing recorded file is a warning too. Both jobs run
`tools/recompute-table.py` on their table with the source checksum of the tree (`tools/row-inputs.py --source-sum`)
and the version line of the installed cbmc. Before it runs the rows, each job checks that every id of
`proofs/cbmc/ci-rows.txt` is a row of the table, because the runner skips an id that it does not know.
`proofs/cbmc/ci-rows.txt` holds 119 rows, by 1
rule: every row of `modular.tsv` whose proof run and whose reachability run, if it has one, each took 120 s or less of
wall-clock time in both machine models in the full run (item 16; the 4th field of `<id>.log.rc` and
`<id>.sanity.log.rc` in the 2 log folders). 97 of these rows have a reachability run. In the full run all their runs
together took 1.3 hours in the x86_64 model and 1.8 hours in the arm model, with a peak resident memory of at most 2.7
GiB. The `run:` blocks of the 2 jobs were run once on the machine of the full run, on 2 copies of this tree at the
same time, with `CBMC_DIR` set to the folder of the same CBMC package; the installation step, the QEMU action and the
image build were not run (the image of the full run was used). In both jobs every row met its expect and every
reachability point was reached, `tools/recompute-table.py` found 0 differences, and the comparison of the preprocessed
text in the arm job gave no warning. The x86_64 job took 58 minutes and the arm job 55 minutes, and no cbmc run used
more than 2.7 GiB of resident memory under the cap of 6 GiB of virtual memory. The commands of the README
("Reproduce", items 1 to 3) were run word for word at the same time on 2 more copies, in an empty environment with
CBMC unpacked by `tools/get-cbmc.sh`: each ended as the README says. The arm job has not run on GitHub yet. Checked on
this machine: the YAML parses (2 jobs, 6 and 9 steps); the comparison step gives no warning on equal hashes, a warning
naming the row on a changed hash and a warning on a missing recorded file; the image build with and without the pins
(item 1). Not run here: the QEMU action and the fallback branch of the build step.

## 13. Text corrections

- `docs/FINDINGS.md`, F-1: up to 1.2.0 it said that the counterexample `q = 2^64 - 6`, `n = 0` passes the length
  check `q + 9 <= n`. It does not: `q + 9` wraps to 3, and 3 > 0. CBMC reported the overflow of `q + 9` with that
  trace; for every `n >= 3` the wrapped check passes and `value` reads from 6 bytes before `s`. The entry now says
  which property each value shows.
- `README.md`, "Changes in 1.1.0": the 2 changes of the source were tested on generated inputs (3 x 1,000,000 mandates
  and 3 x 3,001 log-file cases: 3,000 generated files and 1 missing file per seed), not proven equivalent; the
  sentence now says so.

## 14. More tests of the proofs

- Negative rows for 3 more groups of properties. Before this item, 3 groups had no negative row: the encoders, the
  decoders and the integer reader (P-R1 to P-R4: rows `hex-*`, `b64u-*`, `b64u_enc-*`, `int_value-full`), the body
  and signed-bytes builders and the action-line reader (P-J1, P-C1 to P-C4, P-E1: rows `jb`, `jb_put`, `jb_put-huge`,
  `cose`, `emitter_statics-*`), and the chain step (P-S1 to P-S5: row `fold-from-parse`). Each group now has 1 seeded
  defect: a patch under `proofs/cbmc/neg/`, applied to a copy of `src/v2`, run with the harness, files, defines and
  unwind spec of 1 PROVEN row of that group.
  - `neg-b64u-sym-accepts-plus` (`neg/b64u-accepts-plus.patch`, the harness of `b64u-sym`): `b64u_dec` reads `+`, a
    character of the standard base 64 alphabet, as `-`, so it accepts 1 more character. Expect: "P-R3 b64u_dec
    accepts exactly: length multiple of 4, alphabet [A-Za-z0-9_-]". It also breaks "P-R3 b64u_enc(b64u_dec(x)) == x".
  - `neg-jb_put-fills-buffer` (`neg/jb-put-fills-buffer.patch`, the harness of `jb_put`): `jb_put` refuses an append
    only when `n + l > 1400` instead of `n + l >= 1400`, so the buffer can be filled to its last byte and no room is
    left for the NUL that `jb_end` writes. Expect: "P-J1 jb_put: n stays below 1400". It also breaks "P-J1 jb_put: an
    overflow sets err and writes nothing".
  - `neg-fold-from-parse-equal-mseq-resets` (`neg/fold-equal-mseq-resets.patch`, the harness and `-DFROM_PARSE` of
    `fold-from-parse`): `fold_line` takes over on an accepted op check with `mseq >= H` instead of `mseq > H`, so a
    check that repeats the current mandate sets the action count `cnt` back to 0. Expect: "P-S4 any other check
    changes neither H, Hb nor cnt"; nothing else fails.

  In both machine models each of the 3 rows fails on exactly the properties named above and on no memory or
  arithmetic check, and the 3 rows they are built on (`b64u-sym`, `jb_put`, `fold-from-parse`) are PROVEN with every
  reachability point reached. Each of these runs (9 per model) took at most 16 s; the 3 new rows meet the rule of item
  12 and are in `proofs/cbmc/ci-rows.txt`.
- A reachability run for every member row of `gram_match`. Before this item only 1 member per grammar table (9 rows)
  had one; the other 110 `gram_match-*` rows had `sanity` = `no`. All 119 rows now have their number of points,
  written per row in `tools/mk-modular-tsv.py` (`MEMBER_POINTS`). The numbers are measured, not assumed: the
  properties whose description starts with "SANITY " in `cbmc --show-properties` on the `-DB05_SANITY` goto binary of
  each row, built as `tools/run-modular.sh` builds it, in both machine models. Every row has 2 points ("gram_match
  accepted" and "end") in both models, the 9 rows with an earlier run included. 3 of the new runs were run in
  both models through the runner, and each reached 2 of 2 points with no other failure: `gram_match-G_CK-03` (236 s
  in x86_64, 215 s in arm), `gram_match-G_RS-11` (1,061 s and 611 s) and `gram_match-G_M-18` (2,757 s and 3,055 s).
  All 110 new runs then ran in part 2 of the first full run (item 15) and again in the full run of item 16: each
  reached 2 of 2 points with no other failure, in both models.
- The inputs digest of `tools/row-inputs.py` is the same as before for every run that existed before, in both models:
  the new patches are not headers, and the generator, the point counts and `ci-rows.txt` are not inputs of a run. Only
  the 3 new rows and the 110 new reachability runs have new digests.
- Counts after this item: 219 rows, 26 negative rows, 22 rows with a patch (19 seeded defects and the 3 rows of the
  proposed fix of item 10), 191 reachability runs. Item 15 changes these counts. The rows of
  `proofs/cbmc/ci-rows.txt`: item 12.

## 15. The line counter made 64-bit in the source

The table of items 1 to 14 (219 rows, on the source of 1.2.0) was run in full in both machine models from 11 to 13
December 2026, in 2 parts: 216 rows with 81 reachability runs first, then the 3 negative rows and the 110 reachability
runs of item 14. Every row met its expect. In the arm model the row `scan_chunk` failed on the counter of item 10 and
on nothing else, as its expect said. Then the fix proposed in item 10 was applied to the source, and the rows about
the counter were rearranged. No log of that first full run is part of the record: item 16 is a new run of every row.

- **Source.** `src/v2/store2.c`, line 194: `struct chunk_st { uint64_t ll; ... }` instead of `size_t ll`. No other
  line of the 14 files changes. The source checksum of the 8 files (README, "What is proven") is `9dc5a961b277169e`
  (1.2.0: `3baf0573d1f502e6`).
- **Behaviour.** The change is not meant to alter what the program does, and the evidence for the 32-bit board is in
  the arm model. The 2 counters can differ only once more than 2^32 - 1 bytes follow the last line feed. For that case
  the rows on the copy with the old counter (below) show that the scan returned 2, and the rows `log_scan` and
  `log_scan-term-assume-finite-eintr` prove the same result with the new counter. Tests on x86-64 cannot tell the 2
  sources apart: `size_t` has 8 bytes there, and the 2 object files of `store2.c` are byte-identical (item 10). They
  were run all the same, to see that nothing else changed: the side-by-side test of 1.1.0 (3 x 3,001 generated
  log-file cases with random read sizes and interrupted reads, lines of up to 7,000 bytes and tails of up to 9,000)
  gave the same trace, byte for byte, and the native tests of the board program (453) pass. The armhf build of the
  board program gives 0 warnings, and the stripped program has 42,320 bytes with either counter. The rehearsals of the
  experiment, which are not part of this repository, ran each of the 2 armhf programs under QEMU user emulation
  (16 runs of the package and 16 of its fast twin) with the same exit codes, refusals and verifier outputs.
  The same side-by-side test was then built for 32-bit ARM (armhf, 4-byte `size_t`, gcc 14.2.0 and musl in the
  image of `tools/armhf/Dockerfile`) and run under QEMU user emulation: the 2 sources gave the same trace, byte for
  byte, on all 3 x 3,001 cases, and the same trace as on x86-64. Of the 3,000 files of a set, 1,383 to 1,437 hold a
  complete line of more than 5,693 bytes and 810 to 815 a tail of more than 5,693 bytes (1,789 to 1,839 hold either),
  so the branch of line 201 runs; the longest run without a line feed is 9,000 bytes. No test can make a line of 2^32
  bytes: that case rests on the proofs above.
- **Rows about the source.** `scan_chunk` expects PROVEN in both models. The 3 rows `*-fix-ll64` and
  `proofs/cbmc/fix/ll-counter-64bit.patch` are removed: what they proved on a patched copy, the rows `scan_chunk`,
  `log_scan` and `log_scan-term-assume-finite-eintr` now prove on the source. The 3 negative rows of `scan_chunk`
  (item 10) no longer fail on the counter in addition.
- **Rows about the old counter.** `proofs/cbmc/old/ll-counter-size_t.patch` puts `size_t ll` back into a copy of
  `src/v2`, through the column `patch`; the patched `store2.c` is that of 1.2.0, byte for byte. 4 rows run on that
  copy, so that the finding of item 10 and its analysis can be recomputed from this release:
  - `neg-scan_chunk-old-ll32`: what row `scan_chunk` was in item 10, with the same expect per model
    (`x86_64=PROVEN; arm=FAILEDONLY~` and the expression of item 10). In the arm model 2 of 689 checks fail, both the
    addition at line 201.
  - `scan_chunk-old-ll32-run-below-2e32` and `neg-scan_chunk-old-ll32-run-bound-2e32`: the rows
    `scan_chunk-run-below-2e32` and `neg-scan_chunk-run-bound-2e32` of item 10, with the same defines and expects, now
    on the copy. On the source they would say nothing: a 64-bit counter cannot wrap below the bound of 2^40 bytes.
  - `log_scan-old-ll32`: row `log_scan` on the copy, PROVEN in both models with its 2 assertions on the size of a
    scan and its 4 reachability points.
- **What stays as it was.** The 2 assertions on the size of a scan in the rows of `log_scan`, the ghost
  `b05_long_run`, and the negative rows `neg-log_scan-no-total-check` and `neg-log_scan-no-size-check`: they hold for
  the program with either counter.
- **Counts.** 218 rows: 189 about `src/v2`, 2 on the copy with the old counter that expect PROVEN, and 27 negative
  rows (3 wrong invariants, 3 wrong or incomplete measures, 19 seeded defects, 2 on the copy with the old counter).
  23 rows have a patch. 189 rows have a reachability run, with 409 points in all.
- **Digests.** The inputs digest of a run covers every file of `src/v2` and every header of `proofs/cbmc` (item 11).
  `store2.c` changed, and so did comments in `b05_scan_stubs.h`, `s2_chunk_harness.c` and `s2_logscan_harness.c`, so
  every log of the first full run is STALE against this
  tree, and none is used.

## 16. The full run

The whole table was run in both machine models in one folder on one machine (Intel Core i9-12900K, 16 cores, 126 GiB
of memory, Ubuntu 24.04, Linux 6.8), next to other work: both models at the same time, `JOBS=4` each, with the default
memory cap of 24 GiB per cbmc run. CBMC 6.11.0 came from the release package pinned in `tools/get-cbmc.sh`; its logs
name MiniSat 2.2.1 and CaDiCaL 3.0.0. The arm preprocessor ran in the image of `tools/armhf/Dockerfile`, built with
the
pins of item 1. Each model was 1 plain call of `tools/run-modular.sh`, started 2026-12-13 11:56 UTC: after the model
probe, 407 runs per model (218 proof runs and 189 reachability runs). The call took 16.1 hours in the x86_64 model
and 15.0 hours in the arm model.

| | x86_64 | arm |
|---|---|---|
| rows | 218 | 218 |
| meet their expect | 218 | 218 |
| PROVEN | 193: the 189 rows about `src/v2`, the 2 rows on the copy with the old counter that expect PROVEN, and the 2 negative rows on that copy, which expect PROVEN in this model | 191: the 189 rows about `src/v2` and the 2 rows on the copy with the old counter that expect PROVEN |
| fail as their expect says | 25 negative rows | 27 negative rows |
| reachability runs with every point reached, the expected number of points and no other failure | 189 of 189 | 189 of 189 |
| reachability points reached | 409 of 409 | 409 of 409 |
| CPU time of the cbmc processes of the 218 proof runs | 33.2 hours | 29.9 hours |
| CPU time of the cbmc processes of the 189 reachability runs | 31.0 hours | 29.6 hours |
| longest run (wall-clock time of the row) | 6,429 s (`gram_match-G_M-14`) | 6,178 s (`gram_match-G_M-11`, reachability run) |
| highest peak memory of a cbmc run | 12.7 GiB (`b64u-4412-mem`) | 12.3 GiB (`b64u-4412-mem`) |
| table step of the runner | exit 0 (218 rows looked at, 0 not ok) | exit 0 (218 rows looked at, 0 not ok) |

`tools/recompute-table.py`, run on each table with its log folder, the source checksum of the tree and the cbmc
version
line, finds 0 differences in both models: 218 rows, every row with a log, none STALE; for the arm table the 450 lines
of `preprocessed.sha256` agree with the step logs.

After the run, before the tables were recorded. The run itself wrote both `RESULTS.md` files with the tree id of the
source of 1.2.0 in their header line (`tools/run-modular.sh` still carried it; the checksum beside it was already
`9dc5a961b277169e`, that of this source). That id and comments in 4 files of `tools/` were then corrected, and
`tools/get-cbmc.sh` got 1 more line of output. A call of the runner that runs no row (`ONLY='^$'`) then wrote the 2
tables again from the same logs: each `results.tsv` is, byte for byte, the one the run wrote, and each `RESULTS.md`
differs from the one the run wrote in its header line only (time and tree id). None of the changed files is an input
of a run (item 11), so no log became STALE. `jobs.txt` and the 4 files of the model probe in the log folders are those
of the run, not of that later call.

Timeouts. The timeouts of this run are those set by the rule of item 11 after part 1 of the first full run (item 15):
48 rows of `gram_match` got a longer timeout then: 25 rows of G_RS (4,200 to 8,400 s), 4 of G_CK (3,000 to 4,800 s),
`G_RF-07` (3,000 s) and 18 of G_M (20,400 to 41,400 s). In this run no run took more than 22% of the timeout of its
row (the largest share: the reachability run of
`receipt_parse-t2` in the x86_64 model, 1,206 s of 5,400 s). A timeout is not an input of a run.

The raw logs of this run are published with the release as a second archive,
`exp4060-receipt-emitter-1.3.0-logs.tar.xz`. `jobs.txt` in each of its 2 log folders lists the 407 runs in the order
in which they started.
