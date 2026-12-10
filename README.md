# exp4060 receipt emitter: source and CBMC proofs

This repository holds the board program of **exp4060**, a research experiment on **OPS-SAT PRETTY** hosted by the
**ESA OPS-SAT Space Lab**, together with machine-checked proofs about the parts of that program that read and write
receipts. The experiment is registered as *Bounded mandates and verifiable action receipts on a payload computer*.

**Version 1.2.0:** every row of the proof table holds; no row is open. The source carries 2 changes made for the
proofs in 1.1.0 (S-1 and S-2) and, since 1.2.0, the hardening patch F-1 (section "Changes in 1.2.0"); the behaviour
of the program does not change.

The board program does one thing. Before every action it checks a signed, time-bounded *mandate* from the ground. If
the mandate allows the action, the program performs it and writes a signed *receipt*; if not, it refuses and writes a
signed receipt of the refusal. Every receipt carries the hash of the one before it, so the log is a chain that a
third party can check later with the public keys alone.

The proofs are made with [CBMC](https://github.com/diffblue/cbmc), the C Bounded Model Checker. A test shows that a
program behaves on the inputs somebody chose. CBMC shows that a property holds for every input within a stated size
limit, or prints a counterexample.

This is research code. It carries test keys only. The work is the experimenters' own: ESA has not reviewed it, and
nothing here is a statement about any binary that flies. A proof is about one revision of the source (the one in
`src/v2/`), within the limits written below.

## What is proven

Source revision: `src/v2/`, SHA-256 of the 8 files `config2.h receipt2.h receipt2.c store2.h store2.c mandate2.h
mandate2.c emitter2.c` concatenated in that order begins `3baf0573d1f502e6` (version 1.1.0: `b554031640781dcf`;
version 1.0.0: `41998c02516dc08d`).
Tool: CBMC 6.11.0. Checks switched on in every run: array bounds, pointer validity, pointer overflow, signed and
unsigned integer overflow, division by zero, undefined shifts, and unwinding assertions on every loop that is not
replaced by an invariant.

| Code | Functions | Property | Status |
|---|---|---|---|
| P-R1, P-R2 | `hexdec`, `hexenc` | memory safety; success exactly on `[0-9a-f]`; the round trip returns the same text | proven |
| P-R3 | `b64u_dec`, `b64u_enc` | memory safety up to 4,412 characters; refusal of a bad length or a foreign character | proven |
| P-R4 | `int_value` | no overflow for 1 to 16 digits; the answer is at most 2^53 - 1 or a refusal | proven |
| P-R5 | `quoted`, `value`, `gram_match`, `actions_split` | memory safety on any line up to 5,694 bytes; an accepted line lies wholly in the grammar | proven (151 rows: every kind of `value`, every member of every grammar table, the action array) |
| P-R6 | `receipt_parse` | a successful parse gives everything the chain step relies on | proven (all 7 receipt types and the refusal case) |
| P-J1 | `jb_*` (receipt builder) | the 1,400-byte buffer never overflows; an oversized body is refused | proven |
| P-C1 to P-C4 | `cose_prefix`, `signed_bytes` | the 96-byte prefix buffer never overflows; length 97 to 101; refusal on a small buffer | proven |
| P-E1 | static helpers of `emitter2.c` | memory safety; name and argument length limits; radio bounds without overflow | proven |
| P-S1 to P-S5 | `fold_line` (the chain step) | the sequence number advances by 1; the previous-hash link is kept; counters stay within their limit; an open intent is closed only by its own outcome | proven, on exactly what `receipt_parse` returns |
| P-S6 | `parse_line` | any line up to 5,693 bytes; on refusal no byte of the state changes | proven |
| P-S6 | `scan_chunk`, `log_scan` (reads the file in chunks) | memory safety on any chunk and on any file the stubs can give (up to 2^40 bytes, any read sizes, read errors); return code in {0, 2, 5}; on 0 the last line and the torn tail fit their bounds | proven |
| P-M1 | `mandate_parse`, `bytewise_less`, `mandate_lists` | memory safety on any bundle up to 65,535 bytes; refusal above 8,639; every integer at most 2^53 - 1; the action list is exactly the names of the array, each 1 to 32 bytes, strictly increasing | proven |

In numbers: the modular run on this source has 191 rows, 174 proofs and 17 negative tests. All 174 proofs hold. Each
of the 17 negative tests (a wrong invariant or a defect seeded into a copy of the source) failed on the property it
was written to break, as it must. Each of the 64 reachability runs reached every one of its points. The table is in
`results/modular-6.11.0-src-36c1d936/`; the property list with more detail is in `docs/PROPERTIES.md`.

No run found an error that the program can reach. That sentence is not "the program has no errors": it covers only
the rows of the tables, within their limits.

## Changes in 1.2.0

The hardening patch F-1 is now in the source (`receipt2.c`, 2 lines). `value()` checked 2 lengths as `q + 3 <= n`
and `q + 9 <= n`; for a start position `q` close to 2^64 the sum wraps around. The checks now read
`q <= n && n - q >= 3` and `q <= n && n - q >= 9`. The program never calls `value()` with such a `q`: its only caller,
`gram_match()`, gives `*p <= n`, and for `q <= n` the old and the new form agree. So the behaviour does not change;
what changes is that the proof of `value()` no longer needs that precondition from its caller (`docs/FINDINGS.md`,
F-1).

Evidence that the behaviour is the same: the side-by-side tests of 1.1.0 (3 x 1,000,000 generated mandates, 3 x 3,001
generated log files) gave byte-identical results for the source of 1.1.0 and that of 1.2.0, and the native tests of
the board program (453) pass. The 2 whole-function rows that recorded the finding, `value-EXPLIT` and
`value-NAMEDASH`, are now proven without the precondition
(`results/modular-6.11.0-src-36c1d936/f1-whole-function.tsv`). The modular table was run again on this source: the
same 191 rows, each with its expected result.

## Changes in 1.1.0

Version 1.0.0 left 3 proofs open: the action-array kind of `value`, the grammar row that rests on it, and
`log_scan`. Two changes of the source, made so that these rows could be proven by parts, close them. The program
does the same thing on every input.

- **S-1** (`receipt2.c`, `receipt2.h`, `mandate2.c`). The new function `actions_split()` is the only walk over the
  action array of a mandate. `value()` calls it for that kind, and `mandate_parse()` copies the names by the bounds it
  returns instead of walking the array a second time with `memchr`. One difference that no caller can see: on a
  refusal, `value()` no longer writes half a span (`gram_match()` returns 0 at once, and its caller drops the spans).
- **S-2** (`store2.c`). The loop over the bytes of one chunk that `read()` returned moves out of `log_scan()` into
  `scan_chunk()`, with the state of the scan in 1 structure.

Evidence that the behaviour is the same: both versions were compiled side by side and given the same inputs. For S-1,
3 x 1,000,000 generated mandates; the whole `struct mandate` after each call is the same, byte for byte. For S-2,
3 x 3,001 generated log files with random read sizes and interrupted reads; the trace is the same, byte for byte.
The native tests of the board program (453) pass. The loop invariants of the new proofs are in `proofs/cbmc/inv/`,
written by `tools/gen-loop-contracts.py`; the source carries no text for CBMC.

The whole-function tables (`results/`, `results/cbmc-6.11.0/`) were recorded on the source of 1.0.0 and were not run
again. The functions that only they cover (`hexdec`, `hexenc`, `b64u_*`, the receipt builder, `cose_prefix`,
`signed_bytes`, the static helpers of `emitter2.c`) are byte for byte the same in 1.1.0 and 1.2.0.

## What is not proven

- **One bound rests on a proven contract, not on a check of CBMC.** `mandate_parse` writes the terminating NUL of an
  action name at `act[i][len]`, in a row of 33 bytes. That `len` is at most 32 follows from the proven contract of
  `actions_split`; CBMC itself does not check the bound of a row of a 2-dimensional array inside a structure reached
  through a pointer (a seeded write 1 byte past the row is not caught: `docs/FINDINGS.md`, H-28). The copy of a name into its row is checked by the model of `memcpy` in the proof.
- **Termination** of the loops that are replaced by an invariant. For those loops the proof says "on every step and
  after the exit", not "the exit comes".
- **Everything outside the receipt code**: libcrypto (replaced by contract stubs), mldsa-native (proven by its own
  authors; we call it through `pq65.c`), the verifier child process (`fork`, `pipe`, `poll`), and `main()`.
- **The link between this source and any binary.**

`docs/FINDINGS.md` describes the 1 hardening patch the proofs led to (F-1, applied in 1.2.0) and the 2 changes S-1
and S-2 (applied in 1.1.0).

## Layout

| Path | What it is |
|---|---|
| `src/v2/` | the board program, format version 2: 6 C files (2,277 lines) and 8 headers; test keys only |
| `proofs/cbmc/` | harnesses, contract stubs, loop invariants (`inv/`), seeded defects for the negative tests (`neg/`), and the 2 row tables `proofs.tsv` and `modular.tsv` |
| `tools/` | the scripts that run the rows and write the tables |
| `results/` | the recorded tables: the modular run on the source of 1.2.0 (`results/modular-6.11.0-src-36c1d936/`, with the 4 whole-function rows of F-1 in `f1-whole-function.tsv`) and on the source of 1.1.0 (`results/modular-6.11.0-src-54287781/`); for the source of 1.0.0, the modular run (`results/modular-6.11.0/`) and the whole-function runs on CBMC 5.95.1 (`results/`) and 6.11.0 (`results/cbmc-6.11.0/`) |
| `docs/` | the property list and the findings |
| `.github/workflows/cbmc.yml` | the automatic check |

## Reproduce

You need Linux, `gcc`, the OpenSSL headers (`libssl-dev`), `bc`, `python3`, and CBMC 6.11.0.

```bash
# the automatic check: 98 rows, each 120 s or less in the recorded run of 1.1.0 (the same set in 1.2.0)
ONLY="^($(paste -sd'|' proofs/cbmc/ci-rows.txt))\$" STRICT_ONLY=1 JOBS=2 MEMKB=6291456 \
  LOGDIR=/tmp/exp4060-logs OUT=/tmp/exp4060-results tools/run-modular.sh
```

```bash
# the whole modular table: about 21 CPU-hours for the proofs (76,512 s in the recorded run of 1.1.0, which took
# 5 hours on 5 jobs with the reachability runs), with a cap of 24 GB per run; keep JOBS at 5 or below
JOBS=5 MEMKB=25165824 tools/run-modular.sh
```

```bash
# the whole-function table, recorded on the source of 1.0.0 (50 runs, about 4 CPU-hours):
# SRC names a folder that holds src/v2 of the tag v1.0.0
SRC=<src/v2 of v1.0.0> JOBS=6 tools/run-proofs.sh
```

Each script exits 0 only if every row it looked at meets its expected verdict and every reachability run reaches each
of its points. `CBMC_DIR=<folder>` names the folder with `cbmc`, `goto-cc` and `goto-instrument` when they are not on
`PATH`. The whole modular table exits 0 on the source of 1.2.0, as it did on that of 1.1.0.

To compile the program itself (tier 1: Ed25519 and SHA-256 from libcrypto):

```bash
gcc -std=c11 -D_GNU_SOURCE -O2 -Isrc/v2 -o emitter2 \
  src/v2/emitter2.c src/v2/receipt2.c src/v2/mandate2.c src/v2/store2.c -lcrypto
```

Tier 2 (ML-DSA-65) also needs `pq65.c`, `child_verify.c` and mldsa-native 2.1.0, which this repository does not
carry.

## How the proofs are built

- **Whole functions first.** Each function is given any input within its size limit. On the source of 1.0.0 this
  proved 42 of 50 runs. 5 ran out of time and 1 out of memory on lines of up to 5,694 bytes; 2 failed for the reason
  given in `docs/FINDINGS.md` (F-1). With the patch, on the source of 1.2.0, those 2 are proven.
- **Then by parts.** Each function is proven against its own contract. In its caller, a stub takes its place
  (`goto-instrument --replace-calls`; the source is not edited). A stub checks the precondition of the call and
  assumes no more than what was proven for the function it replaces. Long loops are replaced by loop invariants.
- **Reachability runs.** Every harness has a second run, built with `-DB05_SANITY`, in which each marked point must
  be reachable. A proof that holds only because its assumptions contradict each other fails this run.
- **Negative tests.** 3 wrong invariants and 14 seeded defects in a copy of the source. Each must fail on the
  property it was written to break.
- **Tables checked against logs.** A separate script recomputed every row of the tables from the raw CBMC logs:
  0 differences in 191 rows (1.2.0 and 1.1.0) and in 177 rows (1.0.0).
- **Solver options.** Most rows use MiniSat, the default solver of CBMC. 12 rows of S-1 (5 proofs, 7 negative tests)
  use CaDiCaL, which ships in the same CBMC package; the 2 rows of `log_scan` need `--slice-formula`; the rows of
  `receipt_parse` and `mandate_parse` use `--object-bits 12`. Each row names its options in the `xflags` column of
  `proofs/cbmc/modular.tsv`.

## Names you will meet

- `B05` and the prefix `b05_` are the internal label of this proof effort; file names and comments keep it. `S-1` and
  `S-2` name the two changes above.
- Comments in `src/v2/` name "lanes" (parallel lines of work) and section numbers of the format specification. The
  specification is not part of this release.
- "The vault" in a script comment is the private repository where the work is done. `s1-prototype/` and
  `s2-prototype/` in comments are folders there, where S-1 and S-2 were first proven on a copy of the source; "lab
  revision 15" is the revision of the experiment's private repository that took them into the board program, and
  "lab revision 16" the one that took F-1.
- `H-<number>` in a comment names an entry of the private work log, and "README" next to it means the README of a
  prototype folder, not this file. The 2 entries a reader of this release needs are in `docs/FINDINGS.md`: H-27
  (unwind limits name loops by function) and H-28 (a bound that CBMC does not check).

## Citing

Every version is archived on Zenodo. To cite the work as a whole, use the concept DOI
[10.5281/zenodo.24971082](https://doi.org/10.5281/zenodo.24971082), which resolves to the latest version. Version
1.2.0 is [10.5281/zenodo.25070439](https://doi.org/10.5281/zenodo.25070439); version 1.1.0 is
[10.5281/zenodo.25014510](https://doi.org/10.5281/zenodo.25014510); version 1.0.0 is
[10.5281/zenodo.24971083](https://doi.org/10.5281/zenodo.24971083).

## License

MIT, see `LICENSE`. CBMC is a separate tool under its own license and is not included.

Tyche Institute, Tallinn, Estonia.
