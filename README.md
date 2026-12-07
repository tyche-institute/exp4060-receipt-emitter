# exp4060 receipt emitter: source and CBMC proofs

This repository holds the board program of **exp4060**, a research experiment on **OPS-SAT PRETTY** hosted by the
**ESA OPS-SAT Space Lab**, together with machine-checked proofs about the parts of that program that read and write
receipts. The experiment is registered as *Bounded mandates and verifiable action receipts on a payload computer*.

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
mandate2.c emitter2.c` concatenated in that order begins `41998c02516dc08d`. Tool: CBMC 6.11.0. Checks switched on in
every run: array bounds, pointer validity, pointer overflow, signed and unsigned integer overflow, division by zero,
undefined shifts, and unwinding assertions on every loop that is not replaced by an invariant.

| Code | Functions | Property | Status |
|---|---|---|---|
| P-R1, P-R2 | `hexdec`, `hexenc` | memory safety; success exactly on `[0-9a-f]`; the round trip returns the same text | proven |
| P-R3 | `b64u_dec`, `b64u_enc` | memory safety up to 4,412 characters; refusal of a bad length or a foreign character | proven |
| P-R4 | `int_value` | no overflow for 1 to 16 digits; the answer is at most 2^53 - 1 or a refusal | proven |
| P-R5 | `quoted`, `value`, `gram_match` | memory safety on any line up to 5,694 bytes; an accepted line lies wholly in the grammar | proven for 148 of 150 rows; the action-array kind is open |
| P-R6 | `receipt_parse` | a successful parse gives everything the chain step relies on | proven (all 7 receipt types and the refusal case) |
| P-J1 | `jb_*` (receipt builder) | the 1,400-byte buffer never overflows; an oversized body is refused | proven |
| P-C1 to P-C4 | `cose_prefix`, `signed_bytes` | the 96-byte prefix buffer never overflows; length 97 to 101; refusal on a small buffer | proven |
| P-E1 | static helpers of `emitter2.c` | memory safety; name and argument length limits; radio bounds without overflow | proven |
| P-S1 to P-S5 | `fold_line` (the chain step) | the sequence number advances by 1; the previous-hash link is kept; counters stay within their limit; an open intent is closed only by its own outcome | proven, on exactly what `receipt_parse` returns |
| P-S6 | `parse_line` | any line up to 5,693 bytes; on refusal no byte of the state changes | proven |
| P-S6 | `log_scan` (reads the file in chunks) | memory safety; return code in {0, 2, 5} | **not proven** |
| P-M1 | `mandate_parse` | memory safety up to 8,639 bytes; refusal above that; strictly increasing action list | **not proven** |

In numbers: the modular run has 177 rows, 169 proofs and 8 negative tests. 166 of the 169 proofs hold. 6 of the 8
negative tests were run, and each failed on the property it was written to break, as it must. 5 rows are open: 2
proofs that the solver did not finish, and `log_scan` with its 2 negative tests, which were not run. The tables are
in `results/`; the property list with more detail is in `docs/PROPERTIES.md`.

No run found an error that the program can reach. That sentence is not "the program has no errors": it covers only
the rows of the tables, within their limits.

## What is not proven

- **The action-array kind of `value`** and the grammar row that rests on it. In its right form
  (`proofs/cbmc/value_actions_harness.c`, see `docs/FINDINGS.md`) the formula has 51.6 million variables and 251
  million clauses. MiniSat keeps it within 35 GB and gave no answer in 6 hours. CaDiCaL ran out of memory at 80 GB.
  The row in the table still records an earlier form, which ran out of memory.
- **`mandate_parse`** as a whole. It parses the action array a second time, so it waits for the row above.
- **`log_scan`**. The formula is too large in every form we tried (23.5 to 30.1 million variables).
- **Termination** of the loops that are replaced by an invariant. For those loops the proof says "on every step and
  after the exit", not "the exit comes".
- **Everything outside the receipt code**: libcrypto (replaced by contract stubs), mldsa-native (proven by its own
  authors; we call it through `pq65.c`), the verifier child process (`fork`, `pipe`, `poll`), and `main()`.
- **The link between this source and any binary.**

`docs/FINDINGS.md` describes the 1 hardening patch the proofs led to, and 2 proposals that would make the open
places provable.

## Layout

| Path | What it is |
|---|---|
| `src/v2/` | the board program, format version 2: 6 C files (2,260 lines) and 8 headers; test keys only |
| `proofs/cbmc/` | harnesses, contract stubs, loop invariants (`inv/`), seeded defects for the negative tests (`neg/`), and the 2 row tables `proofs.tsv` and `modular.tsv` |
| `tools/` | the scripts that run the rows and write the tables |
| `results/` | the recorded tables: whole-function runs on CBMC 5.95.1 (`results/`) and 6.11.0 (`results/cbmc-6.11.0/`), and the modular run on 6.11.0 (`results/modular-6.11.0/`) |
| `docs/` | the property list, the findings, and the hardening patch |
| `.github/workflows/cbmc.yml` | the automatic check |

## Reproduce

You need Linux, `gcc`, the OpenSSL headers (`libssl-dev`), `bc`, `python3`, and CBMC 6.11.0.

```bash
# the automatic check: 74 rows, each 120 s or less in the recorded run
ONLY="^($(paste -sd'|' proofs/cbmc/ci-rows.txt))\$" STRICT_ONLY=1 JOBS=2 MEMKB=6291456 \
  LOGDIR=/tmp/exp4060-logs OUT=/tmp/exp4060-results tools/run-modular.sh
```

```bash
# the whole modular table: about 40 CPU-hours, up to 12 GB per run; keep JOBS at 6 or below
JOBS=6 tools/run-modular.sh
```

```bash
# the whole-function table (50 runs, about 4 CPU-hours)
JOBS=6 tools/run-proofs.sh
```

Each script exits 0 only if every row it looked at meets its expected verdict and every reachability run reaches each
of its points. `CBMC_DIR=<folder>` names the folder with `cbmc`, `goto-cc` and `goto-instrument` when they are not on
`PATH`. The whole modular table does not exit 0 today, because 5 rows are open.

To compile the program itself (tier 1: Ed25519 and SHA-256 from libcrypto):

```bash
gcc -std=c11 -D_GNU_SOURCE -O2 -Isrc/v2 -o emitter2 \
  src/v2/emitter2.c src/v2/receipt2.c src/v2/mandate2.c src/v2/store2.c -lcrypto
```

Tier 2 (ML-DSA-65) also needs `pq65.c`, `child_verify.c` and mldsa-native 2.1.0, which this repository does not
carry.

## How the proofs are built

- **Whole functions first.** Each function is given any input within its size limit. This proved 42 of 50 runs. 5
  ran out of time and 1 out of memory on lines of up to 5,694 bytes; 2 failed for the reason given in
  `docs/FINDINGS.md` (F-1).
- **Then by parts.** Each function is proven against its own contract. In its caller, a stub takes its place
  (`goto-instrument --replace-calls`; the source is not edited). A stub checks the precondition of the call and
  assumes no more than what was proven for the function it replaces. Long loops are replaced by loop invariants.
- **Reachability runs.** Every harness has a second run, built with `-DB05_SANITY`, in which each marked point must
  be reachable. A proof that holds only because its assumptions contradict each other fails this run.
- **Negative tests.** 3 wrong invariants and 5 seeded defects in a copy of the source. Each must fail on the property
  it was written to break.
- **Tables checked against logs.** A separate script recomputed every row of the tables from the raw CBMC logs
  before they were recorded: 0 differences in 177 rows.

## Names you will meet

- `B05` and the prefix `b05_` are the internal label of this proof effort; file names and comments keep it.
- Comments in `src/v2/` name "lanes" (parallel lines of work) and section numbers of the format specification. The
  specification is not part of this first release.
- "The vault" in a script comment is the private repository where the work is done.

## License

MIT, see `LICENSE`. CBMC is a separate tool under its own license and is not included.

Tyche Institute, Tallinn, Estonia.
