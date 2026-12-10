# Findings

No run found an error that the program can reach. The proofs did lead to 1 hardening patch, 1 observation, 2
changes of the source and 1 limit of the tool. S-1 and S-2 are applied in version 1.1.0, F-1 in version 1.2.0 (the
source in `src/v2/`).

## F-1: `value()` relied on its caller for `*p <= n` (applied in 1.2.0)

Up to version 1.1.0, `value()` in `receipt2.c` checks a length as `q + 9 <= n` (line 138 in 1.1.0; line 121 in 1.0.0)
and `q + 3 <= n` (line 124 in 1.1.0; line 107 in 1.0.0). If the start position `q` is close to 2^64 the sum wraps around, the check passes, and the
function reads outside the buffer. CBMC gives the counterexample `q = 2^64 - 6`, `n = 0`.

The program cannot reach this. The only caller, `gram_match`, establishes `*p <= n` before every call. With that
precondition both rows are proven (`value-EXPLIT-pre`, `value-NAMEDASH-pre`). The rows without the precondition
(`value-EXPLIT`, `value-NAMEDASH`) failed on the source of 1.0.0, and they stay in the whole-function tables of 1.0.0
as FAILED, as the record of this finding. The 2 lines were the same in 1.1.0.

Version 1.2.0 applies the hardening patch: the 2 lines read `q <= n && n - q >= 9` and `q <= n && n - q >= 3`, the
same logic with no wrap-around for any `q`. On the source of 1.2.0 all 4 rows are proven on CBMC 6.11.0, without and
with the precondition (`results/modular-6.11.0-src-36c1d936/f1-whole-function.tsv`): `value-EXPLIT` with 0 of 2,810
checks failed, `value-NAMEDASH` with 0 of 2,811; each reachability run reached its 2 points. Versions 1.0.0 and 1.1.0
carry the patch as `docs/F-1-value-length-checks.patch`; 1.2.0 does not need it.

## O-1: the early length check of `receipt_parse` does not protect memory

`receipt_parse` refuses a body longer than 1,280 bytes before it parses. The longest body the grammar accepts is 1,085
bytes, so the check never refuses a line that would have passed the grammar. It is an early, cheap refusal. A copy of
the source without it is still proven. Nothing to change.

## S-1: `mandate_parse` proven by parts (applied in 1.1.0)

In 1.0.0, after the grammar had matched, `mandate_parse` walked the action array a second time with its own loop
(`memchr` for each closing quote). That the walk was safe followed from the shape of the array, and the shape was
proven only together with the action-array kind of `value()`, whose formula (51.6 million variables) the solver did
not finish: MiniSat gave no answer in 6 hours, CaDiCaL ran out of memory at 80 GB.

In 1.1.0 the new function `actions_split()` is the only walk over the array; `value()` calls it, and `mandate_parse`
copies the names by the bounds it returns. `actions_split` is proven against a contract in witness form (row
`actions_split`); the contract of `value()` for this kind then states only the brackets (row `value-ACTIONS`, 23 s);
the grammar row of the member `actions` is proven on that contract (`gram_match-G_M-00`); `mandate_parse` is proven
at full size with every callee replaced by its proven contract (row `mandate_parse`), and its 2 helpers on their own
(`bytewise_less`, `mandate_lists`). 8 seeded defects, at least 1 for each of these proofs, fail on their properties.

## S-2: `log_scan` proven by parts (applied in 1.1.0)

In 1.0.0 the loop over the bytes of a chunk sat inside `log_scan`, next to 2 static buffers of 65,536 and 5,694 bytes,
so CBMC saw them only as a whole: 8 attempts gave 23.5 to 30.1 million variables and ran out of memory or time.

In 1.1.0 the chunk loop is the function `scan_chunk()`, with its state in 1 structure. Proof A (row `scan_chunk`):
any chunk of 1 to 65,536 bytes and any state `log_scan` can hand it, with `parse_line` replaced by its proven
contract. Proof B (row `log_scan`): any file the stubs of `b05_io_stubs.h` can produce, with `scan_chunk` replaced by
the contract of A; it needs the CBMC option `--slice-formula` (without it no answer in 30 minutes). 3 negative tests
fail on their properties.

## H-28: a bound that CBMC does not check

A write through a pointer into a row of a 2-dimensional array inside a structure (`m->act[i][k]`) is checked only
against the bounds of the whole object, not of the row. A seeded defect that writes the terminating NUL 1 byte past
a name row is therefore not caught. In `mandate_parse` that bound rests on the contract of `actions_split` (a name is
1 to 32 bytes, a row 33 bytes); the copy of a name into its row is checked by the model of `memcpy` in the proof, and
a seeded copy of 34 bytes is caught.

## Notes on the method

- **Loop invariants from a file.** All loop invariants, those of S-2 included, are given to `goto-instrument` in
  `proofs/cbmc/inv/*.json`; the file can state `assigns` clauses and `__CPROVER_loop_entry`. The board source carries
  no text for CBMC. The cost: an invariant names variables by the internal names of CBMC (for example
  `scan_chunk::1::1::i`), so a change of the source that moves them stops the run at the contract step.
- **Unwind limits name loops by function (H-27).** A change of the source moves its lines, so `tools/mk-modular-tsv.py`
  names each loop by the function it is in, not by its line.
- **A single-witness invariant cannot prove "every byte at once".** The loop of `quoted()` is replaced by an invariant
  that speaks about 1 witness byte. That proves "every byte is in its class" for 1 call. In 1.0.0 the contract of the
  action-array kind walks every byte of every name, and under that invariant CBMC reports a counterexample that the
  real program cannot produce. The right form replaces `quoted()` in the caller by a stub that grants the class of
  every byte (`proofs/cbmc/value_actions_harness.c`).
- **A harness wider than the caller gives a failure that looks like a bug.** F-1 is the example. Every FAILED row was
  read through its counterexample trace, and the callers were checked, before the word "error" was used.
- **A checksum-gated tool.** CBMC is installed from 1 file whose SHA-256 is pinned (`tools/get-cbmc.sh`, the CI
  job). The recorded runs used that file.
- **`b64u_enc` and lengths that are not a multiple of 3.** The function drops the last 1 or 2 bytes silently. Its
  header requires a multiple of 3, and the program calls it only with 3,309 bytes. The behaviour is proven as it is.
