# Findings

No run on the source of this version found an error that the program can reach, in either machine model. Version
1.4.0 adds no finding about the program: its 15 refinement rows check the 9 stub texts that restate a contract by
hand (8 of the 12 functions of the program with a stub), and none was wrong ("Notes on the method"). The 32-bit
arm model, new in version 1.3.0, showed 1 finding on the source of 1.2.0: F-2, a line counter that could wrap; rows
show that a scan in which it could wrap returned 2. The proofs led to 1 hardening patch, 1 fix of a counter, 1
observation, 2 changes of the source and 1 limit of the tool. S-1 and S-2 are applied in version 1.1.0, F-1 in
version 1.2.0, and the fix of F-2 in version 1.3.0 (1 line; the rest of `src/v2/` is the same as in 1.2.0).

## F-1: `value()` relied on its caller for `*p <= n` (applied in 1.2.0)

Up to version 1.1.0, `value()` in `receipt2.c` checks a length as `q + 9 <= n` (line 138 in 1.1.0; line 121 in 1.0.0)
and `q + 3 <= n` (line 124 in 1.1.0; line 107 in 1.0.0). If the start position `q` is close to 2^64 the sum wraps
around. With `q = 2^64 - 6`, `q + 9` wraps to 3:
CBMC reports this overflow with a trace that has `n = 0`, and for every `n >= 3` the wrapped check passes and the
function reads from `s + q`, 6 bytes before `s` (CBMC reports pointer and dereference failures in `value` and
`memcmp`). Up to version 1.2.0 this file said that `q = 2^64 - 6`, `n = 0` passes the check; it does not (3 > 0).

The program cannot reach this. The only caller, `gram_match`, establishes `*p <= n` before every call. With that
precondition both rows are proven (`value-EXPLIT-pre`, `value-NAMEDASH-pre`). The rows without the precondition
(`value-EXPLIT`, `value-NAMEDASH`) failed on the source of 1.0.0, and they stay in the whole-function tables of 1.0.0
as FAILED, as the record of this finding. The 2 lines were the same in 1.1.0.

Version 1.2.0 applies the hardening patch: the 2 lines read `q <= n && n - q >= 9` and `q <= n && n - q >= 3`, the
same logic with no wrap-around for any `q`. On the source of 1.2.0 all 4 rows are proven on CBMC 6.11.0, without and
with the precondition (`results/modular-6.11.0-src-36c1d936/f1-whole-function.tsv`): `value-EXPLIT` with 0 of 2,810
checks failed, `value-NAMEDASH` with 0 of 2,811; each reachability run reached its 2 points. Versions 1.0.0 and 1.1.0
carry the patch as `docs/F-1-value-length-checks.patch` (a file of those 2 versions only); 1.2.0 does not need it.

## F-2: the line counter of `scan_chunk` wrapped in the 32-bit model (fixed in 1.3.0)

Up to version 1.2.0 `store2.c` kept the length of the open line in `struct chunk_st { size_t ll; ... }`. For every
byte of a line longer than `MAX_RLINE - 1` (5,693) bytes, line 201 does `cs->ll++`. In the arm model `size_t` has 4
bytes, so that counter wrapped to 0 at the 2^32-th byte after the last line feed. CBMC reports `arithmetic overflow on
unsigned + in cs->ll + 1u` at line 201, under 2 property ids (`scan_chunk.overflow.2` and `scan_chunk.overflow.5`, the
2 copies of the loop body that the loop-contract step makes); a trace starts a chunk with `cs->ll = 4294967295` and
`over = 1`. In the x86_64 model `size_t` has 8 bytes, and the proofs allow at most 2^40 bytes in one scan, so the
counter cannot wrap there: no run in the host model could show this.

Version 1.3.0 changes 1 line of `store2.c` (line 194): `uint64_t ll`. The counter has 8 bytes in every model, and the
row `scan_chunk` is proven in both. The evidence that the change does not alter what the program does on the 32-bit
board is in the rows of the arm model, below: with the old counter a scan in which it could wrap returned 2, and with
the new counter the rows of `log_scan` prove the same result. Tests on x86-64 cannot show this: there the 2 sources
compile to the same object code (`CHANGES-1.3.0.md`, item 15).

The finding stays in the table. `proofs/cbmc/old/ll-counter-size_t.patch` puts the `size_t` back into a copy of the
source, as the negative tests apply their seeded defects; the patched `store2.c` is that of 1.2.0, byte for byte. In
the x86_64 model that copy is the same program as the source (both types have 8 bytes there), so the 4 rows on it say
something new only in the arm model. What the rows of `proofs/cbmc/modular.tsv` show about that copy:

- `neg-scan_chunk-old-ll32`: proven in the x86_64 model. In the arm model it fails on those 2 checks and on nothing
  else (expect `FAILEDONLY~` with the property id and the line); every other property holds there, on wrapped states
  too, so the writes stay inside `line[]`.
- `scan_chunk-old-ll32-run-below-2e32`: with at most 2^32 - 1 bytes after the last line feed, proven in both models,
  the addition at line 201 included. `neg-scan_chunk-old-ll32-run-bound-2e32` (the bound 2^32) fails in the arm model
  on line 201 only: the bound is tight.
- `log_scan-old-ll32`: proven in both models, with 2 assertions: a scan in which more than 2^32 - 1 bytes may follow
  the last line feed returns 2, and a scan that does not return 2 has read at most `MAX_LOG - MAX_RUN_BYTES` bytes.
  The rows `log_scan` and `log_scan-term-assume-finite-eintr` prove the same 2 assertions on the source.
  `neg-log_scan-no-total-check` and `neg-log_scan-no-size-check` remove one check each from a copy of `log_scan`
  (lines 225 and 213); each then fails on both assertions, so both checks are needed.

So with the old counter the program stayed memory safe on the path of the wrap, and a scan in which the counter could
wrap returned 2: in the arm model of CBMC, within the bounds of these rows.

From reading the code, not from a row: `log_scan` refuses a file larger than 65,264,008 bytes before it reads, and
returns 2 when the number of bytes read differs from that size (line 225). More than 2^32 - 1 bytes after the last
line feed therefore means a file that grew by at least 4,229,703,288 bytes (2^32 - 65,264,008) while it was read. The
counter is copied into the result (`sc->cut`, line 227) only after that check.

With `gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -Wno-unused-parameter -O2` the new `store2.c` gives no new
warning on x86_64 (gcc 13.3.0; the object file is byte-identical to that of 1.2.0) or armhf (gcc 14.2.0; the text
section grows by 48 bytes). With `-Wconversion` added, the armhf build reports 1 narrowing at line 198, where `ll` is
passed as the `size_t` length to `parse_line`; that call happens only when `over == 0`, and then `ll` is at most
5,693.
Details: `docs/tool-notes/machine-model.md`.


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
`actions_split`); the contract of `value()` for this kind then states only the brackets (row `value-ACTIONS`, 23 s in
1.1.0);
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

**The same holds for every array inside a structure that is reached through a pointer (added 16 December 2026).** For
an access through a pointer, CBMC 6.11.0 compares the offset only with the size of the whole object (`dynamic object
upper bound`; `docs/tool-notes/README.md`, H-28). The tool note shows it for a row of a 2-dimensional member and for a
1-dimensional member, through a pointer to the structure and through a pointer to the member itself, as `cpy` in
`receipt_parse` uses it. In the 49 functions that the proofs run, these are the arrays of this kind and what bounds
each access. The table is our reading of the code; no row checks it as a whole.

| Structure: members | Where (file: lines) | What bounds the access |
|---|---|---|
| `mandate`: `act[16][33]` | `mandate2.c`: 132-133 (copy of a name and its NUL), 148 (`mandate_lists`, reads) | the proven contract of `actions_split` (above); the reads stop at the NUL |
| `mandate`: `hash[32]`, `ed[64]` | `mandate2.c`: 86 (`sha256`), 102 (`hexdec` of 64 bytes) | constant lengths, equal to the sizes of the members |
| `rline`: `prev[65]`, `mandate[65]`, `mlk[65]`, `reason[24]`, `role[8]`, `decision[8]` | `receipt2.c`: 326-331 through `cpy` (231-234); `store2.c`: 75-92 and 172-179 (reads) | `cpy` copies at most `cap - 1` bytes and writes the NUL at index `l <= cap - 1`, with `cap` the size of the member; the reads stop at that NUL, or take 64 characters of a 65-byte member (`hexdec(..., 32, ...)`) |
| `jb`: `b[1400]` | `receipt2.c`: 341-342 (`jb_put`), 363 (`jb_end`) | the check `j->n + l >= sizeof j->b` in `jb_put`, and the assertion P-J1 "n stays below 1400" (`proofs/cbmc/jb_put_harness.c`, line 28) |
| `bstate`: `prev[32]`, `Hb[32]` | `store2.c`: 75, 78, 80, 87, 92, 101 (`fold_line`) | constant lengths of 32 bytes |
| `scan`: `line1_prev[32]`, `last[MAX_RLINE]` | `store2.c`: 176 (`hexdec` of 32 bytes), 187 (copy of the line), 232 (read) | 32 bytes; the copy into `last` rests on `len <= MAX_RLINE - 1`, the precondition of the stub of `parse_line`, which the row of its caller checks (`proofs/cbmc/b05_scan_stubs.h`, line 35) and the row of `parse_line` assumes (`proofs/cbmc/parseline_harness.c`, line 18) |
| `chunk_st`: `prevhash[32]` | `store2.c`: 198 (`scan_chunk`, handed to `parse_line`: 180, 186) | constant length of 32 bytes |

`mcheck_ctx` (`Hb[32]`) and `common` in `emitter2.c` (`prev[32]`) are used only by functions that no row proves.

## Notes on the method

- **A stub is a second text of a contract, and it can be checked (1.4.0).** A proof by parts trusts every stub: a
  stub that assumes more than its function delivers makes every proof above it wrong, and no row fails. Until 1.3.0
  the stubs of 8 functions restated the proven contract by hand, and their agreement with the function rested on
  reading. The 15 rows of P-ST replay each of these 9 stub texts against its function
  (`proofs/cbmc/refine_common.c`). All 15 hold in both models, so the reading had been right. 9 seeded defects show
  that the replay sees a mismatch: each fails on 1 property, the refinement assertion, and on no other check. 2
  things came out on the way, neither a defect. The stub of `int_value` for the proof of `mandate_parse` and the stub
  of `mandate_lists` read memory inside their own precondition, so a caller owes them that read as well; in a
  caller's row CBMC checks it, like every other access. And the first harnesses of these rows assumed that a witness
  offset lies inside its buffer, which silently removed the empty buffer from the proof; the rows now read the
  witness byte only when the offset is inside.
- **A loop replaced by its invariant can stay a loop (H-30).** `goto-instrument` unwinds a replaced loop twice in the
  function where it replaced it. A copy that it inlined into a caller afterwards stays a loop of 2 passes, and
  whether that happens depends on an internal order of the functions, which in the small example of
  `docs/tool-notes/README.md` changed with 1 word of an assertion message. Every run of this tree has unwinding
  assertions, so such a row fails; without them CBMC 6.11.0 reported a false claim as successful in that example.
- **Loop invariants from a file.** All loop invariants, those of S-2 included, are given to `goto-instrument` in
  `proofs/cbmc/inv/*.json`; the file can state `assigns` clauses, `__CPROVER_loop_entry` and, since 1.3.0,
  `decreases` measures. The board source carries
  no text for CBMC. The cost: an invariant names variables by the internal names of CBMC (for example
  `scan_chunk::1::1::i`), so a change of the source that moves them stops the run at the contract step.
- **Unwind limits name loops by function (H-27).** A change of the source moves its lines, so
  `tools/mk-modular-tsv.py`
  names each loop by the function it is in, not by its line.
- **A single-witness invariant cannot prove "every byte at once".** The loop of `quoted()` is replaced by an invariant
  that speaks about 1 witness byte. That proves "every byte is in its class" for 1 call. In 1.0.0 the contract of the
  action-array kind walks every byte of every name, and under that invariant CBMC reports a counterexample that the
  real program cannot produce. The right form replaces `quoted()` in the caller by a stub that grants the class of
  every byte (`proofs/cbmc/value_actions_harness.c`).
- **A harness wider than the caller gives a failure that looks like a bug.** F-1 is the example. Every FAILED row was
  read through its counterexample trace, and the callers were checked, before the word "error" was used.
- **A checksum-gated tool.** CBMC is installed from 1 file whose SHA-256 is pinned (`tools/get-cbmc.sh`, the CI
  job). The recorded runs used that file. The arm model also depends on the docker image of `tools/armhf/Dockerfile`
  (base image by digest, 4 packages by version); an arm table records the SHA-256 of every preprocessed file.
- **The host model hides 32-bit wraps.** Until 1.2.0 every run used the x86_64 model, where `size_t` has 8 bytes. F-2
  shows only in the 32-bit model of the board, so since 1.3.0 every row runs in both. A model probe
  (`proofs/cbmc/model_probe.c`) runs before the rows and stops the run when the model is not the one asked for.
- **`b64u_enc` and lengths that are not a multiple of 3.** The function drops the last 1 or 2 bytes silently. Its
  header requires a multiple of 3, and the program calls it only with 3,309 bytes. The behaviour is proven as it is.
