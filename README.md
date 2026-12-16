# exp4060 receipt emitter: source and CBMC proofs

This repository holds the board program of **exp4060**, a research experiment on **OPS-SAT PRETTY** hosted by the
**ESA OPS-SAT Space Lab**, together with machine-checked proofs about the parts of that program that read and write
receipts. The experiment is registered as *Bounded mandates and verifiable action receipts on a payload computer*.

This is research code. It carries test keys only. The work is the experimenters' own: ESA has not reviewed it, and
nothing here is a statement about any binary that flies. A proof is about one revision of the source (the one in
`src/v2/`), within the limits written below.

## In one minute

- **What.** A C program for the payload computer of a satellite (`src/v2/`, 6 C files, 2,277 lines). Before every
  action it checks a signed, time-limited permission from the ground, a *mandate*. It then performs the action or
  refuses it, and writes a signed *receipt* either way. Every receipt carries the hash of the one before it.
- **Proven.** For the functions of the table in "What is proven" (parsing and building receipts and mandates, the
  chain step, the scan of the log): no read or write outside a buffer, no invalid pointer, no integer overflow, and
  the properties of that table, for every input up to a stated size. The tool is
  [CBMC](https://github.com/diffblue/cbmc) 6.11.0, the C Bounded Model Checker. A test shows that a
  program behaves on the inputs somebody chose. CBMC shows that a property holds for every input within a stated size
  limit, or prints a counterexample.
- **Twice.** Every proof runs in 2 machine models of CBMC: x86_64 and 32-bit ARM, the word size of the board.
- **How much.** 242 rows in `proofs/cbmc/modular.tsv`; each row is one proof with its own log. 204 rows are about the
  source: 189 prove properties of the program, and 15 check the stubs of the proofs (next point). 36 are negative
  tests: a wrong invariant or a seeded defect that the proof must catch, so these rows must fail. 2 are proofs on a
  copy of the source with an older line counter (F-2, below); 2 of the negative tests run on that copy too. 204 rows
  have a second run, which shows that the proof is not empty.
- **Stubs checked (new in 1.4.0).** A proof by parts replaces a called function by a stub: a short text that says
  what the function may do. If a stub promised more than its function keeps, every proof above it would be wrong,
  and no row would fail. For 8 functions this agreement rested on reading 2 texts side by side. 15 rows now check
  it: each replays the text of the stub against the function itself. All 15 hold in both models: none of these stubs
  was wrong.
- **Found and fixed.** F-2: a line counter that could wrap on 32-bit ARM. Only the 32-bit model could show it.
  Version 1.3.0 changed 1 line of the source (`store2.c` line 194). The source of 1.4.0 is that of 1.3.0.
- **Not proven.** The decision whether a mandate allows an action (`mandate_check`), signing a receipt and appending
  it to the log, the state file, the cryptographic libraries, `main()`, and the link between this source and any
  binary. The experiment's tests, which are not in this repository, exercise these functions; no proof covers any
  item of this list. See "What is not proven".
- **Try it.** Get CBMC 6.11.0 and run the 141 quick rows: section "Reproduce".
- **Results.** `results/modular-6.11.0-x86_64/` and `results/modular-6.11.0-arm/`. The raw logs are a file of the
  Zenodo record of this version (section "Citing").

## What the program does

The board program does one thing. Before every action it checks a signed, time-bounded *mandate* from the ground. If
the mandate allows the action, the program performs it and writes a signed *receipt*; if not, it refuses and writes a
signed receipt of the refusal. Every receipt carries the hash of the one before it, so the log is a chain that a
third party can check later with the public keys alone.

## What is proven

Source revision: `src/v2/`, SHA-256 of the 8 files `config2.h receipt2.h receipt2.c store2.h store2.c mandate2.h
mandate2.c emitter2.c` concatenated in that order begins `9dc5a961b277169e` (version 1.2.0: `3baf0573d1f502e6`;
version 1.1.0: `b554031640781dcf`; version 1.0.0: `41998c02516dc08d`).
Tool: CBMC 6.11.0, in 2 machine models: x86_64 (8-byte `size_t`, `long` and pointers, signed `char`) and arm (32-bit
little-endian ARM: 4-byte `size_t`, `long` and pointers, unsigned `char`). Checks switched on in every run: array
bounds, pointer validity, pointer overflow, signed and unsigned integer overflow, division by zero, undefined shifts,
unwinding assertions on every loop that is not replaced by an invariant, and a termination measure on 11 of the 12
loops that are.

| Code | Functions | Property | Status |
|---|---|---|---|
| P-R1, P-R2 | `hexdec`, `hexenc` | memory safety; success exactly on `[0-9a-f]`; the round trip returns the same text | proven in both models |
| P-R3 | `b64u_dec`, `b64u_enc` | memory safety up to 4,412 characters; refusal of a bad length or a foreign character | proven in both models |
| P-R4 | `int_value` | no overflow for 1 to 16 digits; the answer is at most 2^53 - 1 or a refusal | proven in both models |
| P-R5 | `quoted`, `value`, `gram_match`, `actions_split` | memory safety on any line up to 5,694 bytes; an accepted line lies wholly in the grammar | proven in both models (151 rows: every kind of `value`, every member of every grammar table, the action array) |
| P-R6 | `receipt_parse` | a successful parse gives everything the chain step relies on | proven in both models (all 7 receipt types and the refusal case) |
| P-J1 | `jb_*` (receipt builder) | the 1,400-byte buffer never overflows; an oversized body is refused | proven in both models |
| P-C1 to P-C4 | `cose_prefix`, `signed_bytes` | the internal 96-byte buffer never overflows; the prefix written to the output is 97 to 101 bytes long; refusal on a small buffer | proven in both models |
| P-E1 | static helpers of `emitter2.c` | memory safety; name and argument length limits; radio bounds without overflow | proven in both models |
| P-S1 to P-S5 | `fold_line` (the chain step) | the sequence number advances by 1; the previous-hash link is kept; counters stay within their limit; an open intent is closed only by its own outcome | proven in both models, on exactly what `receipt_parse` returns |
| P-S6 | `parse_line` | any line up to 5,693 bytes; on refusal no byte of the state changes; the file size in the state is kept | proven in both models |
| P-S6 | `scan_chunk` (one chunk of the file) | memory safety on any chunk of 1 to 65,536 bytes and any state `log_scan` can hand it; no integer overflow | proven in both models, with the 64-bit line counter of this version (F-2) |
| P-S6 | `log_scan` (reads the file in chunks) | memory safety on any file the stubs can give (up to 2^40 bytes, any read sizes, read errors); return code in {0, 2, 5}; on 0 the last line and the torn tail fit their bounds; a scan in which more than 2^32 - 1 bytes may follow the last line feed returns 2 | proven in both models |
| P-S6 | `log_scan`, the read loop | it ends, under 2 assumptions on the environment: `read()` fails with `EINTR` only finitely often, and one scan reads at most 2^40 bytes | proven in both models under these 2 assumptions only |
| P-M1 | `mandate_parse`, `bytewise_less`, `mandate_lists` | memory safety on any bundle up to 65,535 bytes; refusal above 8,639; every integer at most 2^53 - 1; the action list is exactly the names of the array, each 1 to 32 bytes, strictly increasing | proven in both models |
| P-ST | the stubs of 8 functions (9 stub texts): `int_value` (2), `f_rules`, `quoted`, `hexdec`, `bytewise_less`, `mandate_lists`, `parse_line`, `scan_chunk` | in every state in which the stub accepts a call, the function is memory safe, and what it returns and leaves in the objects of its arguments is a result that the stub can give | proven in both models (15 rows), within the limits of "What is not proven" |

In numbers: the table `proofs/cbmc/modular.tsv` has 242 rows. 204 are about the source in `src/v2/` and expect
PROVEN in both models: the 189 rows of 1.3.0, and the 15 rows of P-ST, new in 1.4.0. 2 are about a copy of the
source with the 4-byte line counter of 1.2.0 put back (F-2) and expect PROVEN in both models too. 36 are negative
tests (a wrong invariant or measure, a defect seeded into a copy of the source, or that old counter), each of which
must fail on the property it was written to break (2 of them only in the arm model). 204 rows have a reachability
run, a second run that must reach marked points of the harness: the 206 rows that are not negative tests, except the
2 rows that check the memory safety of the base64url decoder and encoder at full size (`b64u-4412-mem`,
`b64u_enc-3309`). That this count is also 204 is a coincidence. Every row runs in both models.

The 218 rows of 1.3.0 are unchanged, and so is every file that they read: their results are those of the full run
of 1.3.0, in which all 218 met their expect in each model. The 24 rows of 1.4.0 were run on top of the logs of that
run, and each meets its expect in each model. All 204 reachability runs reach every point, 438 of 438. The 2 tables
are `results/modular-6.11.0-x86_64/` and `results/modular-6.11.0-arm/`. The property list with more detail is in
`docs/PROPERTIES.md`.

On the source of 1.2.0 the row `scan_chunk` failed in the arm model on a property of the program: F-2, fixed in
1.3.0. 4 rows keep the finding in the table: they put the old counter back into a copy of the source
(`proofs/cbmc/old/ll-counter-size_t.patch`). `neg-scan_chunk-old-ll32` fails in the arm model on that property only,
and the 4 rows together show that a scan in which the old counter could wrap returned 2 (`docs/FINDINGS.md`, F-2). No
run on the source of
1.3.0 found an error that the program can reach. That sentence is not "the program has no errors": it covers only the
rows of the tables, within their limits.

## What is not proven

- **Functions of the program that no row covers.** The decision whether a mandate allows an action (`mandate_check`
  in `mandate2.c`). Signing a receipt and appending it to the log (`emit` in `emitter2.c`; the `ed_*` wrappers in
  `receipt2.c`). The state file and the write discipline that is meant to survive a crash (`state_read`,
  `state_write`, `p_int`, `p_h64`, `bstate_eq` and the `dur_*` functions in `store2.c`). The clock, the control file,
  the configuration and the actions in `emitter2.c`. The call of the verifier child (`ml_child_verify`, `tbody` in
  `mandate2.c`) and the test hooks that are built only with `EXP4060_TEST_HOOKS`. All of `pq65.c` and
  `child_verify.c`. The experiment tests these
  with its native tests on x86-64, which are not part of this repository; no row proves anything about them.
- **Bounds that rest on proofs or on reading, not on a check of CBMC.** CBMC checks an access to an array inside a
  structure that is reached through a pointer only against the whole object (`docs/FINDINGS.md`, H-28). `mandate_parse`
  writes the terminating NUL of an action name at `act[i][len]`, in a row of 33 bytes; that `len` is at most 32
  follows from the proven contract of `actions_split` (a seeded write 1 byte past the row is not caught). The copy of
  a name into its row is checked by the model of `memcpy` in the proof. For the other arrays of this kind, H-28 names
  what bounds each access: an assertion of a harness, a check against the size of the member, or a constant length.
- **What a row of P-ST does not show.** It does not show that the function computes the right value: a stub that lets
  its function return any 0 or 1 is satisfied by a function that returns the wrong one. What a function computes is
  the claim of its own row; a row of P-ST shows that the callers were told no more than the function keeps. Further,
  each pointer that the function gets points to the start of an object of its own (only `bytewise_less` is also run
  with 1 pointer for both arguments), and the row compares the objects that are reached through the arguments. Beyond
  them a function of these rows could change only `errno` (through `strtoull`) and the internal state of libcrypto
  (through `sha256`, which `parse_line` calls), and no proof reads either: the 3 program files of these rows define no
  writable object at file scope in the proof build, and libcrypto is a stub without state there. 4 functions have no
  row of P-ST: `value`, `gram_match`, `receipt_parse` and `actions_split`. For each of them the stub assumes the very
  predicate that the row of the function asserts, 1 C function used on both sides. That the stub accepts no call
  outside what that row assumes, and leaves unconstrained everything that the function may write, still rests on
  reading. `proofs/cbmc/refine_common.c` states the method and its limits.
- **A known defect of CBMC 6.11.0 is not triggered, by reading.** CBMC 6.11.0 can lose a write through a pointer into
  an inner array of an array of arrays when the outer index is symbolic (CBMC issue 9391). The only such array of the program is the action list of a mandate. By our reading, the proofs read and
  write through pointers to its rows only in unwound loops, where the index is a constant, and 1 stub compares such
  pointers at a symbolic index and accesses nothing through them (`docs/tool-notes/README.md`, H-23). The table was not run on a CBMC with the fix.
- **Termination of the read loop of `log_scan` without the 2 assumptions** above: a file that keeps growing would
  keep the loop running.
- **The board's compiler output.** The arm model is CBMC's model with the C library headers of the docker image; the
  runner drops musl's asm labels of `fstat` and other calls, so they bind to CBMC's models of the POSIX names (only
  `fstat` is reached, and it is stubbed).
- **Everything outside the receipt code**: libcrypto (replaced by contract stubs), mldsa-native (its authors publish
  their own proofs; we call it through `pq65.c`), the verifier child process (`fork`, `pipe`, `poll`), and `main()`.
- **The link between this source and any binary.**

`docs/FINDINGS.md` describes the hardening patch F-1 (applied in 1.2.0), the finding F-2 with its fix (applied in
1.3.0) and the 2 changes S-1 and S-2 (applied in 1.1.0).

## Follow one proof

Take `scan_chunk` of `src/v2/store2.c`, the loop over the bytes of one chunk of the log file.

1. **The row.** The line whose id is exactly `scan_chunk` in `proofs/cbmc/modular.tsv`. Its columns name the harness,
   the
   loop invariant, the functions replaced by stubs and the expected verdict, `PROVEN`. `tools/mk-modular-tsv.py`
   writes the table; the runner refuses a table edited by hand.
2. **The harness.** `proofs/cbmc/s2_chunk_harness.c` builds any chunk of 1 to 65,536 bytes and any state that the
   caller can hand over, calls the real `scan_chunk` and asserts what must hold afterwards. Files that start with
   `s1_` or `s2_` belong to the source changes S-1 and S-2 of version 1.1.0.
3. **The invariant and the stub.** `proofs/cbmc/inv/scan_chunk.json` holds the loop invariant and the termination
   measure; `tools/gen-loop-contracts.py` writes it. `parse_line`, which `scan_chunk` calls, is replaced by a stub
   that assumes only what the row `parse_line` proves (`proofs/cbmc/b05_scan_stubs.h`). Row `refine-parse_line`
   checks that stub against `parse_line` itself (P-ST).
4. **The result.** The line `scan_chunk` of `results/modular-6.11.0-x86_64/results.tsv` and of
   `results/modular-6.11.0-arm/results.tsv` (`RESULTS.md` beside each is the same table for reading): verdict PROVEN,
   0 of 689 checks failed, and the reachability run reached 3 of 3 points, in both models.
5. **The raw output.** `logs-<model>/scan_chunk.log` and `scan_chunk.sanity.log` in the logs archive of the Zenodo
   record. `tools/recompute-table.py` rebuilds the line of the table from these logs.
6. **A test of this proof.** Row `neg-scan_chunk-decreases-wrong` runs the same harness with a wrong termination
   measure. Its expected verdict is a failure of exactly that check.

## Reproduce

You need Linux on x86_64, `gcc`, the OpenSSL headers (`libssl-dev`), `bc`, `python3` and CBMC 6.11.0; `/usr/bin/time`
fills the resource columns. Run every command from the root of the repository.

**1. Get CBMC 6.11.0.** Download the release package, then either install it or unpack it into a folder of your own:

```bash
curl -fLO https://github.com/diffblue/cbmc/releases/download/cbmc-6.11.0/ubuntu-24.04-cbmc-6.11.0-Linux.deb
# either install it, as the automatic check does:
sudo apt-get install ./ubuntu-24.04-cbmc-6.11.0-Linux.deb
# or check its SHA-256 against the pinned value and unpack it without installing:
tools/get-cbmc.sh ubuntu-24.04-cbmc-6.11.0-Linux.deb "$HOME/cbmc-6.11.0"
export LD_LIBRARY_PATH="$HOME/cbmc-6.11.0/usr/lib" PATH="$HOME/cbmc-6.11.0/usr/bin:$PATH"
```

**2. The quick check, x86_64 model.** It runs the 141 rows of `proofs/cbmc/ci-rows.txt`, the rows of the
automatic check, and then checks the table against its logs and the tree:

```bash
ONLY="^($(paste -sd'|' proofs/cbmc/ci-rows.txt))\$" STRICT_ONLY=1 JOBS=2 MEMKB=6291456 \
  LOGDIR=/tmp/exp4060-logs OUT=/tmp/exp4060-results tools/run-modular.sh
python3 -I -B tools/recompute-table.py proofs/cbmc/modular.tsv /tmp/exp4060-results/results.tsv /tmp/exp4060-logs \
  "$(python3 -I -B tools/row-inputs.py --source-sum)" --cbmc-line "$(cbmc --version | head -1)"
```

The first command ends with the line `RESULT_EXIT rows looked at 141, not ok 0` and exit status 0. The second ends
with `differences 0`. In the rehearsal of this check for 1.4.0 (with 141 rows, `refine-f_rules-t4` in place of
`refine-f_rules-t1`), on the machine of the recorded runs, the first command took 67 minutes, with 3 runs of the same
size beside it.

**3. The same in the arm model.** It needs docker and, on a host that is not ARM, QEMU user emulation for 32-bit ARM.
The 2 models write files of the same names, so the arm run gets its own `LOGDIR` and `OUT`:

```bash
docker run --privileged --rm tonistiigi/binfmt --install arm        # once, on a host that is not ARM
docker build --platform linux/arm/v6 -t exp4060-armhf-cpp:3.21 tools/armhf
ARCH=arm ONLY="^($(paste -sd'|' proofs/cbmc/ci-rows.txt))\$" STRICT_ONLY=1 JOBS=2 MEMKB=6291456 \
  LOGDIR=/tmp/exp4060-logs-arm OUT=/tmp/exp4060-results-arm tools/run-modular.sh
```

**4. The whole table, once per model.** Give `OUT`: without it the run replaces the recorded tables in `results/`.

```bash
# Recorded run of 1.3.0 (218 rows and 189 reachability runs per model): 64.1 CPU-hours in the x86_64 model and
# 59.5 in the arm model. Both models ran at the same time, 4 jobs each, on a 16-core machine with other work on
# it, in about 16 hours of wall-clock time (CHANGES-1.3.0.md, item 16). The 24 rows of 1.4.0 with their 15
# reachability runs add 18 CPU-minutes in the x86_64 model and 17 in the arm model (CHANGES-1.4.0.md).
JOBS=4 LOGDIR=/tmp/exp4060-full-logs OUT=/tmp/exp4060-full-results tools/run-modular.sh
ARCH=arm JOBS=4 LOGDIR=/tmp/exp4060-full-logs-arm OUT=/tmp/exp4060-full-results-arm tools/run-modular.sh
```

Every run of a row may use up to 24 GiB of memory (the default cap, `MEMKB`), so choose `JOBS` so that `JOBS` times
24 GiB fits the machine; the runner's default is 6.

```bash
# the whole-function table, recorded on the source of 1.0.0 (50 runs, about 4 CPU-hours):
# SRC names a folder that holds src/v2 of the tag v1.0.0. The script writes results/results.tsv and
# results/RESULTS.md in place, so run it in a copy of the repository. On that source it exits 1, because not
# every run is proven there ("How the proofs are built").
SRC=<src/v2 of v1.0.0> JOBS=6 tools/run-proofs.sh
```

Each script exits 0 only if every row it looked at meets its expected verdict and every reachability run reaches the
expected number of points. `tools/run-modular.sh` takes `CBMC_DIR=<folder>`, the folder with `cbmc`, `goto-cc` and
`goto-instrument`, when they are not on `PATH`; `tools/run-proofs.sh` takes `CBMC=<path of cbmc>`. On the recorded
logs (the full run of 1.3.0 and the run of the 24 rows of 1.4.0) the table step of `tools/run-modular.sh` exits 0 in
both models.

To compile the program itself (tier 1: Ed25519 and SHA-256 from libcrypto):

```bash
gcc -std=c11 -D_GNU_SOURCE -O2 -Isrc/v2 -o emitter2 \
  src/v2/emitter2.c src/v2/receipt2.c src/v2/mandate2.c src/v2/store2.c -lcrypto
```

Tier 2 (ML-DSA-65) also needs `pq65.c` and `child_verify.c`, which are in `src/v2/`, and mldsa-native 2.1.0, which
this repository does not carry.

## How the proofs are built

- **Whole functions first.** Each function is given any input within its size limit. On the source of 1.0.0 this
  proved 42 of 50 runs; 5 ran out of time and 1 out of memory on lines of up to 5,694 bytes; 2 failed for the reason
  of F-1 and are proven on the source of 1.2.0.
- **Then by parts.** Each function is proven against its own contract. In its caller, a stub takes its place
  (`goto-instrument --replace-calls`; the source is not edited). A stub checks the precondition of the call and
  assumes no more than what was proven for the function it replaces. Since 1.4.0 that sentence is checked for the 8
  functions whose stub restates the contract by hand: a refinement row assumes the precondition of the stub, runs
  the function, and replays the text of the stub with every choice taken from what the function did and every
  assumption turned into an assertion (`proofs/cbmc/refine_common.c`). Long loops are replaced by loop invariants and
  measures from `proofs/cbmc/inv/` (written by `tools/gen-loop-contracts.py`); the source carries no text for CBMC.
  A row may expect a different result in each machine model (2 rows do).
- **Reachability runs.** 204 rows have a second run, built with `-DB05_SANITY`, which must reach each marked point,
  and exactly the number of points the table gives. A proof that holds only because its assumptions contradict each
  other fails this run.
- **Negative tests.** 36 rows: 3 wrong invariants, 3 wrong or incomplete termination measures (the incomplete one is
  the measure of the read loop without its `EINTR` part), 28 rows with a defect seeded into a copy of the source (27
  defects), and 2 rows on the copy with the `size_t` line counter of 1.2.0 (the counter as it was, and a bound one too
  high). Each must fail on the property it was written to break. 9 of these 28 rows test the rows of P-ST, with 8
  defects (the one of `int_value` runs against both of its stub texts): a function that no longer matches its stub
  (another return value, a write that the stub does not make, an output that the stub assumes unchanged). Each of
  the 9 must fail on its refinement assertion and on nothing else. The 2 rows on the copy must fail in the arm model
  only, where that counter has 4 bytes; they expect PROVEN in the x86_64 model, which cannot show the defect.
- **Tables checked against logs.** `tools/recompute-table.py` rebuilds every row from the raw CBMC logs without the
  runner, and recomputes the inputs digest of every run from the tree. On the 2 tables of 1.4.0 it gives 0
  differences (242 rows each, every row with a log, none stale): 218 rows with the logs of the full run of 1.3.0 and
  24 rows with the logs of the run of 1.4.0. The raw logs are the second file of the Zenodo record of 1.4.0,
  `exp4060-receipt-emitter-1.4.0-logs.tar.xz`. A separate script gave 0 differences in 191 rows (1.2.0 and 1.1.0)
  and in 177 rows (1.0.0).
- **Solver options.** Most rows use MiniSat, the default solver of CBMC. 18 rows use CaDiCaL, which ships in the same
  CBMC package: 12 rows of S-1 (5 proofs, 7 negative tests), the rows `value-ENUM-RFR` and `value-ENUM-CHR`, and the 4
  refinement rows of `parse_line` and `scan_chunk`; the 7 rows of `log_scan` need `--slice-formula`; 20 rows use
  `--object-bits 12`: the 12 rows of `receipt_parse` and `mandate_parse` and the 8 refinement rows of `f_rules`. Each
  row names its options in the `xflags` column of `proofs/cbmc/modular.tsv`.

## Words and names

- **Row**: one line of `proofs/cbmc/modular.tsv`, that is, one proof: a harness, its options and the verdict that is
  expected of it.
- **Harness**: a small C function that builds every input within the size limit, calls the function under proof and
  asserts what must hold. CBMC checks the assertions and its own checks (bounds, pointers, overflow) for all of them.
- **Expect**: the expected verdict of a row: `PROVEN`, or a failure of a named check for a negative test.
- **Stub**: a stand-in for a called function. It asserts the precondition of the call and assumes no more than what
  the row of the called function proves.
- **Refinement row** (code P-ST): a row that checks a stub against the function it stands for. It replays the text
  of the stub on the state in which the function was called, with every free choice of the stub taken from what the
  function did. The stub is right if the replay ends as the function ended.
- **Loop invariant**: a statement that holds on every step of a loop. With it CBMC checks a long loop in 1 step
  instead of unrolling it.
- **Reachability run**: a second run of a row that must reach marked points of the harness. A proof that holds only
  because its assumptions contradict each other fails this run.
- **Negative test**: a row with a wrong invariant or with a defect seeded into a copy of the source. It must fail on
  the property it was written to break.
- **Machine model**: the sizes that CBMC gives the C types. `x86_64`: 8-byte `size_t`, `long` and pointers. `arm`:
  4 bytes for each, as on the board.

- `B05` and the prefix `b05_` are the internal label of this proof effort; file names and comments keep it, some as
  "bet B05" of "Tyche 2027", the work programme it belongs to. `S-1` and `S-2` name the 2 changes of 1.1.0 ("Changes
  in 1.1.0"). `x86_64` and `arm` name the 2 machine models; rows whose id contains `old-ll32`
  run on a copy of the source with the 4-byte line counter of 1.2.0 (F-2).
- Comments in `src/v2/` name "lanes" (parallel lines of work) and section numbers of the format specification. The
  specification is not part of this release. Other codes in those comments (for example `R7B-01`, `R7-05`, `D14`)
  name entries of the experiment's private records.
- "The vault" in a script comment is the private repository where the work is done; `labs/opssat-exp4060` in the 2
  runners is the folder of the experiment there, and `origin/main` with a hash is a commit of it. `s1-prototype/` and
  `s2-prototype/` in comments are folders there, where S-1 and S-2 were first proven on a copy of the source; "lab
  revision 15" is the revision of the experiment's private repository that took them into the board program, and
  "lab revision 16" the one that took F-1, and "lab revision 17" the one that took the fix of F-2.
- `H-<number>` in a comment names an entry of the private work log, and "README" next to it means the README of a
  prototype folder, not this file. The entries a reader of this release needs are in `docs/FINDINGS.md`, H-27 (unwind
  limits name loops by function) and H-28 (a bound that CBMC does not check), and in `docs/tool-notes/`, H-23, H-28
  and H-30 with a small C file each.

## Layout

| Path | What it is |
|---|---|
| `src/v2/` | the board program, format version 2: 6 C files (2,277 lines) and 8 headers; test keys only |
| `proofs/cbmc/` | harnesses, contract stubs, the refinement harnesses that check 9 stub texts (`refine_*`), loop invariants and measures (`inv/`), seeded defects for the negative tests (`neg/`), the line counter of 1.2.0 as a patch (`old/`), the model probe, the row tables `modular.tsv` and `proofs.tsv` (the record of 1.0.0), and the rows of the automatic check (`ci-rows.txt`) |
| `tools/` | the scripts that run the rows, write the tables and check them against the logs; `armhf/` holds the Dockerfile of the arm preprocessor |
| `results/` | the recorded tables: the table of 1.4.0 (the full run of 1.3.0 and the run of the 24 rows of 1.4.0), 1 folder per model (`results/modular-6.11.0-x86_64/` and `results/modular-6.11.0-arm/`, the second with the hashes of the preprocessed files in `preprocessed.sha256`); the modular run on the source of 1.2.0 (`results/modular-6.11.0-src-36c1d936/`, with the 4 whole-function rows of F-1 in `f1-whole-function.tsv`) and of 1.1.0 (`results/modular-6.11.0-src-54287781/`); for the source of 1.0.0, the modular run (`results/modular-6.11.0/`) and the whole-function runs on CBMC 5.95.1 (`results/`) and 6.11.0 (`results/cbmc-6.11.0/`) |
| `docs/` | the property list, the findings, and `tool-notes/` (the 2 machine models; 3 small C files on behaviours of CBMC) |
| `CHANGES-1.4.0.md`, `CHANGES-1.3.0.md` | the changes of 1.4.0 and of 1.3.0 in full |
| `MANIFEST.sha256` | the SHA-256 of every other file of the release (`sha256sum -c MANIFEST.sha256`) |
| `.github/workflows/cbmc.yml` | the automatic check, 1 job per model |

## History

**Documentation on `main` after 1.4.0 (16 December 2026).** No source, proof or result changed. H-28 in
`docs/FINDINGS.md` now covers every array inside a structure that the proven functions reach through a pointer, with
what bounds each access; the tool note of H-28 shows the limit also for a 1-dimensional member; the note on the open
defect of CBMC (issue 9391) says how the proofs use pointers into the action list. The release of record stays 1.4.0
(doi:10.5281/zenodo.25202472).

**Version 1.4.0:** 9 stub texts of the proofs are checked. A proof by parts is only as good as its stubs, and for 8
functions the stub was a second text of the contract, written by hand. 15 new rows replay each of these 9 stub texts
against its function, in both machine models, and 9 negative rows show that the replay catches a function that no
longer matches its stub. All 15 hold: none of these stubs was wrong. The source is that of 1.3.0, and no file of the
218 rows of 1.3.0 changes, so their results stand as recorded.

### Changes in 1.4.0

`CHANGES-1.4.0.md` describes each item in full, with the checks made on it.

- **Refinement rows (P-ST).** `proofs/cbmc/refine_common.c` and 7 harnesses. A row assumes the precondition of the
  stub by running the text of the stub with its assertions read as assumptions; it runs the function; it runs the
  text of the stub again on a copy of the first state, with every free choice of the stub taken from what the
  function did and every assumption of the stub read as an assertion; it asserts that this replay returns what the
  function returned and leaves every object as the function left it. The text of the stub is included from the file
  that the callers' rows use. It is not copied.
- **15 rows, 9 stub texts, 8 functions:** `int_value` (2 texts), `f_rules` (1 row per receipt type), `quoted`,
  `hexdec`, `bytewise_less`, `mandate_lists`, `parse_line`, `scan_chunk`. Each row runs the function as the row of
  the function does: the same stubs for its own callees, the loop invariant of that row (for `quoted` with 1 more
  conjunct) and the same bounds for the loops of the function (`refine-quoted` also names `quoted:2`, H-30).
- **9 negative rows.** A defect seeded into the function, 1 for each stub text. Each fails on 1 property, its
  refinement assertion, and on no other check of the run, in both models.
- **What is left to reading** is stated under "What is not proven": arguments that share an object, state beyond the
  arguments, and the stubs of the 4 functions whose stub shares its predicate with the row of the function.
- **A behavior of the tool (H-30).** A loop that `goto-instrument` has replaced by its invariant can be left in a
  caller as a loop of 2 passes; whether it is left depends on an internal order of the functions. With unwinding
  assertions, which every run here has, such a row fails; it cannot pass. `docs/tool-notes/README.md` has a small
  example.

**Version 1.3.0:** every row of the proof table now runs in 2 machine models of CBMC: the x86_64 model of the host
and a 32-bit ARM model, the word size of the board. The 32-bit model showed 1 finding, F-2: a line counter of
`scan_chunk` could wrap (section "Changes in 1.3.0"). The source of 1.3.0 differs from that of 1.2.0 in 1 line, the
fix of F-2, and with it every proof holds in both models. The source also carries 2 changes made for the proofs in
1.1.0 (S-1 and S-2) and the hardening patch F-1 of 1.2.0. None of the 4 changes is meant to alter what the program
does; the evidence for each is given with it below.

### Changes in 1.3.0

The source changes in 1 line (F-2, below). `CHANGES-1.3.0.md` describes each item in full, with the checks made on
it.

- **2 machine models.** `tools/run-modular.sh` takes `ARCH=x86_64` (default) or `ARCH=arm`. For arm, every C file is
  preprocessed for armhf beforehand (gcc 14.2.0 and the musl headers of Alpine 3.21, in the pinned docker image of
  `tools/armhf/Dockerfile`), and `goto-cc -mcpu=cortex-a9` selects CBMC's 32-bit ARM model. A probe
  (`proofs/cbmc/model_probe.c`) measures the model before the rows. Details: `docs/tool-notes/machine-model.md`.
- **Termination.** 11 of the 12 loops replaced by an invariant carry a `decreases` measure, checked on every step. The
  read loop of `log_scan` is proven to end only under 2 stated assumptions (`read()` fails with `EINTR` only finitely
  often; one scan reads at most 2^40 bytes), in row `log_scan-term-assume-finite-eintr`. This is not unconditional
  termination.
- **F-2, found and fixed.** Up to 1.2.0 `scan_chunk` counted the bytes of the open line in a `size_t`, declared at
  `store2.c` line 194 and incremented at line 201. In the arm model that counter wraps at the 2^32-th byte after the
  last line feed; under the bound of 2^40 bytes per scan the x86_64 model cannot show this. Version 1.3.0 makes the
  counter 64-bit in every model (line 194, `uint64_t ll`, 1 line): `scan_chunk` is proven in both models. 4 rows on a
  copy with the old counter (their ids contain `old-ll32`) keep the finding reproducible and show that a scan in which
  the old counter could wrap returned 2, as it does with the new counter: so the change is not meant to alter what the
  program does. The evidence for the 32-bit board is these rows of the arm model. The side-by-side test (3 x 3,001
  generated log-file cases) and the native tests of the board program (453) were run again on x86-64 and agree, but
  there the 2 sources compile to the same object code, so they show only that nothing else changed.
  The same test was then built for 32-bit ARM (armhf, 4-byte `size_t`) and run under QEMU user emulation: the 2
  sources gave the same trace on all 3 x 3,001 cases, and the same trace as on x86-64. In each set of 3,000 files
  between 1,789 and 1,839 hold a line or a tail of more than 5,693 bytes, so the changed code runs. No test can make
  a line of 2^32 bytes: that case rests on the proofs.
- **One table, more checks.** The 14 whole-function rows of P-R1 to P-R3, P-J1, P-C1 to P-C4 and P-E1 are now rows of
  `modular.tsv`. 3 stubs also assert that the bytes they are handed are readable. The point "receipt accepted" of
  `receipt_parse`, compiled out until 1.2.0, is now in its reachability runs.
- **More tests of the proofs.** 3 groups of properties had no negative row: the encoders, decoders and the integer
  reader; the builders and the action-line reader; the chain step. Each now has 1 seeded defect
  (`neg-b64u-sym-accepts-plus`, `neg-jb_put-fills-buffer`, `neg-fold-from-parse-equal-mseq-resets`), on P-R3, P-J1
  and P-S4; the other properties of these 3 groups have no negative row of their own. Every member row of
  `gram_match` (119 rows) now has a reachability run; before, 9 had one.
- **Table tools.** New expects `FAILED:expr=<text>`, `FAILEDONLY~<regex>` and `x86_64=<e>; arm=<e>`; the column
  `sanity` gives the number of points each reachability run must reach; a digest of the inputs of each run marks a
  stale log; `tools/recompute-table.py` rebuilds every row from the raw logs. New columns give CPU time, peak memory,
  formula size, solver and model. Memory cap 24 GiB per run; timeouts by 1 rule; jobs start in descending order of
  timeout.
- **Continuous integration.** 2 jobs, 1 per model, each on the 119 rows of `proofs/cbmc/ci-rows.txt` (the rows
  whose proof run and reachability run each took 120 s or less in both models in the full run) and each checked by
  `tools/recompute-table.py`. The arm job is new; this release records no run of it on GitHub.

### Changes in 1.2.0

The hardening patch F-1 is now in the source (`receipt2.c`, 2 lines). `value()` checked 2 lengths as `q + 3 <= n`
and `q + 9 <= n`; for a start position `q` close to 2^64 the sum wraps around. The checks now read
`q <= n && n - q >= 3` and `q <= n && n - q >= 9`. The only caller, `gram_match()`, gives `*p <= n`, and for
`q <= n` the old and the new form agree, so the behaviour does not change (`docs/FINDINGS.md`, F-1). The side-by-side
tests of 1.1.0 gave byte-identical results for both sources, and the native tests of the board program (453) pass.

### Changes in 1.1.0

Version 1.0.0 left 3 proofs open: the action-array kind of `value`, the grammar row that rests on it, and
`log_scan`. 2 changes of the source close them, so that these rows can be proven by parts. The 2 versions gave the
same
results on every generated input (3 x 1,000,000 mandates and 3 x 3,001 log-file cases: 3,000 generated files and 1
missing file per seed).

- **S-1** (`receipt2.c`, `receipt2.h`, `mandate2.c`). The new function `actions_split()` is the only walk over the
  action array of a mandate. `value()` calls it, and `mandate_parse()` copies the names by the bounds it returns. On a
  refusal, `value()` no longer writes half a span, which no caller can see.
- **S-2** (`store2.c`). The loop over the bytes of one chunk moves out of `log_scan()` into `scan_chunk()`, with the
  state of the scan in 1 structure.

Evidence: both versions were compiled side by side and given the same inputs: 3 x 1,000,000 generated mandates (the
whole `struct mandate` after each call is the same, byte for byte) and 3 x 3,001 generated log files with random read
sizes and interrupted reads (the same trace, byte for byte). The native tests of the board program (453) pass.

## Citing

Every version is archived on Zenodo. To cite the work as a whole, use the concept DOI
[10.5281/zenodo.24971082](https://doi.org/10.5281/zenodo.24971082), which resolves to the latest version. Version
1.4.0 is [10.5281/zenodo.25202472](https://doi.org/10.5281/zenodo.25202472); the second file of that record,
`exp4060-receipt-emitter-1.4.0-logs.tar.xz`, holds the raw logs in both machine models: those of the full run of 1.3.0
for its 218 rows and those of the run of 1.4.0 for the 24 new rows. Version 1.3.0 is
[10.5281/zenodo.25178796](https://doi.org/10.5281/zenodo.25178796); the second file of that record,
`exp4060-receipt-emitter-1.3.0-logs.tar.xz`, holds the raw logs of its full run in both machine models. Version 1.2.0
is [10.5281/zenodo.25070439](https://doi.org/10.5281/zenodo.25070439); version 1.1.0 is
[10.5281/zenodo.25014510](https://doi.org/10.5281/zenodo.25014510); version 1.0.0 is
[10.5281/zenodo.24971083](https://doi.org/10.5281/zenodo.24971083).

## License

MIT, see `LICENSE`. CBMC is a separate tool under its own license and is not included.

Tyche Institute, Tallinn, Estonia.
