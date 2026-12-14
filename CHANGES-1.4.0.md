# Changes in 1.4.0

The source in `src/v2/` is that of 1.3.0, byte for byte (SHA-256 of the 8 files begins `9dc5a961b277169e`, as
before). No file that a row of 1.3.0 reads has changed either, so the 218 rows of 1.3.0 keep their inputs digests,
their logs and their results. What is new is a check of the proofs themselves: 24 rows that test the stubs. Each
item below says what changed, why, and what was run to show it.

The table has 242 rows: 36 negative rows (ids `neg-*`), 32 rows with a patch (28 seeded defects and the 4 rows on a
copy with the line counter of 1.2.0), and 204 reachability runs; `proofs/cbmc/ci-rows.txt` holds 141 of the rows. The
24 new rows were run in both machine models (item 8): every row meets its expect, every reachability run reaches every
point, and `tools/recompute-table.py` finds 0 differences between the 2 tables of 242 rows and their raw logs.

## 1. What was open

A proof by parts replaces a called function by a stub in the proof of its caller (`goto-instrument
--replace-calls`). A stub asserts the precondition of the call, makes the outputs of the function unconstrained and
assumes the postcondition. That is sound only if the stub allows everything that the function can do: in every state
in which the stub accepts the call, every result of the function must be a result that the stub can give. A stub
that assumes more than its function delivers makes every proof above it wrong, and no row fails.

12 functions of the program have a stub in some row. For 4 of them (`value`, `gram_match`, `receipt_parse`,
`actions_split`) the stub assumes the very predicate that the row of the function asserts: 1 C function, used on
both sides. For the other 8 the text of the stub restates the proven contract by hand, in 9 stub texts (`int_value`
has 2, one for the proof of `receipt_parse` and one for the proof of `mandate_parse`). Until 1.3.0 their agreement
with the function rested on reading 2 texts side by side.

## 2. The method: replay

A row `refine-<function>` has a harness of its own (`proofs/cbmc/refine_*_harness.c`). The harness

1. builds any state and assumes the precondition of the stub, by running the text of the stub in a mode in which its
   assertions are assumptions and its own assumptions are skipped;
2. runs the function;
3. runs the text of the stub again, on a copy of the first state, in a mode in which every nondeterministic choice of
   the stub is taken from what the function did and every assumption of the stub is an assertion;
4. asserts that this replay returns what the function returned and leaves every object as the function left it.

If 3 and 4 hold in every state, the choices of step 3 are a run of the stub that ends exactly as the function ended,
so the result of the function is one of the results of the stub. The harness may feed any choices to the replay: a
wrong one can only make an assertion fail, never pass.

How it is built (`proofs/cbmc/refine_common.c`, which every refine harness includes before the file that holds the
stub):

- **The text of the stub is the text that the callers' rows use.** It is included from its file (`s1_contracts.h`,
  `b05_scan_stubs.h`, or the harness file that defines the stub), not copied. No existing proof file is edited.
- **Steering by macros.** In the text included after it, `refine_common.c` redefines `__CPROVER_assert`,
  `__CPROVER_assume`, `__CPROVER_havoc_slice`, `nondet_int`, `nondet_u64` and `nondet_u16` so that they follow a mode
  variable: the mode of step 1, the mode of step 3, or the normal mode, in which everything is as it is. The mode is
  normal except inside the calls of the stub under test (1 in step 1, or 16 for the 2 stubs of `int_value`, 1 per
  witness offset; and 1 in step 3), so the function and the other stubs that it calls behave as in every other row.
- **Outputs made unconstrained through a local without a value.** The stubs of `parse_line` and `scan_chunk` write
  `struct scan xs; *sc = xs;`. Their harnesses turn these local names into macros, so that in the replay each reads
  what the function left in the object, and otherwise an unconstrained value, as the text says.
- **A precondition at a witness offset.** The 2 stubs of `int_value` ask for a digit at the offset `b05_wit_k` of the
  span. Their callers leave that offset arbitrary, which means: a digit at every offset. So the row assumes the
  precondition for each of the 16 offsets that a span can have.
- **The same setting as the row of the function.** A refinement row runs its function as the row of the function
  does: `refine-parse_line` with `receipt_parse` replaced by its stub; `refine-scan_chunk` with `parse_line` and
  `receipt_parse` replaced by their stubs and the byte loop replaced by its invariant (DFCC); `refine-quoted` with
  the loop of `quoted` replaced by its invariant; `refine-f_rules-t<k>` with the contract model of `strtoull` of the
  rows `f_rules-t<k>`, word for word.

## 3. The 15 rows

| Row | Stub text | Its file | Used by the rows of | Checks | Wall-clock s (x86_64, arm) |
|---|---|---|---|---|---|
| `refine-hexdec` | `b05_hexdec_stub` | `s1_contracts.h` | `mandate_parse` | 4,120 | 12, 12 |
| `refine-int_value` | `b05_int_value_stub` | `receipt_parse_harness.c` | `receipt_parse` | 3,866 | 12, 6 |
| `refine-int_value-s1` | `b05_int_value_stub_s1` | `s1_contracts.h` | `mandate_parse` | 3,574 | 15, 36 |
| `refine-f_rules-t0` | `b05_f_rules_stub` | `receipt_parse_harness.c` | `receipt_parse` | 4,560 | 55, 50 |
| `refine-f_rules-t1` | `b05_f_rules_stub` | `receipt_parse_harness.c` | `receipt_parse` | 4,560 | 110, 109 |
| `refine-f_rules-t2` | `b05_f_rules_stub` | `receipt_parse_harness.c` | `receipt_parse` | 4,560 | 3, 3 |
| `refine-f_rules-t3` | `b05_f_rules_stub` | `receipt_parse_harness.c` | `receipt_parse` | 4,560 | 11, 13 |
| `refine-f_rules-t4` | `b05_f_rules_stub` | `receipt_parse_harness.c` | `receipt_parse` | 4,561 | 39, 41 |
| `refine-f_rules-t5` | `b05_f_rules_stub` | `receipt_parse_harness.c` | `receipt_parse` | 4,560 | 2, 2 |
| `refine-f_rules-t6` | `b05_f_rules_stub` | `receipt_parse_harness.c` | `receipt_parse` | 4,560 | 2, 2 |
| `refine-quoted` | `b05_quoted_stub` | `s1_split_harness.c` | `actions_split` | 69,154 | 18, 17 |
| `refine-bytewise_less` | `b05_bytewise_less_stub` | `s1_contracts.h` | `mandate_parse` | 3,548 | 1, 2 |
| `refine-mandate_lists` | `b05_mandate_lists_stub` | `s1_contracts.h` | `mandate_parse` | 3,586 | 27, 17 |
| `refine-parse_line` | `b05_parse_line_stub` | `b05_scan_stubs.h` | `scan_chunk`, `log_scan` | 4,186 | 74, 61 |
| `refine-scan_chunk` | `b05_scan_chunk_stub` | `s2_logscan_harness.c` | `log_scan` | 1,336 | 48, 48 |

"Checks" is the number of properties of the proof run in the x86_64 model; the arm model has 188 fewer in
`refine-quoted` and 1 fewer in 14 rows. All 15 rows are PROVEN in both models, and their reachability runs reach 29 of
29 points: each row marks the 2 ways in which its function can end (accepted and refused, or their like), and
`refine-f_rules-t6` 1, because `f_rules` has no rule for the fault type and cannot refuse it.

## 4. The 9 negative rows

1 for each stub text: a defect seeded into the FUNCTION (`proofs/cbmc/neg/refine-*.patch`), so that the function no
longer matches its stub. Each must fail on its refinement assertion and on nothing else (expect `FAILEDONLY~`), in
both models.

| Row | The seeded defect | The 1 failed property |
|---|---|---|
| `neg-refine-hexdec-returns-minus-2` | `hexdec` returns -2 on a character that is not hexadecimal | `REFINE hexdec: the replayed stub returns what hexdec returned` |
| `neg-refine-int_value-accepts-2e53` | `int_value` accepts 2^53, one above the largest value | `REFINE int_value: the replayed stub returns what int_value returned` |
| `neg-refine-int_value-s1-accepts-2e53` | the same defect, against the stub of the proof of `mandate_parse` | the same |
| `neg-refine-f_rules-t5-returns-1` | `f_rules` returns 1 for a `run_end` receipt that breaks its rule | `REFINE f_rules: the replayed stub returns what f_rules returned` |
| `neg-refine-quoted-moves-p-on-refusal` | `quoted` moves `*p` when it refuses a value | `REFINE quoted: the replayed stub leaves *p and the span as quoted left them` |
| `neg-refine-bytewise_less-returns-2` | `bytewise_less` returns 2 for "less" | `REFINE bytewise_less: the replayed stub returns what bytewise_less returned` |
| `neg-refine-mandate_lists-returns-index` | `mandate_lists` returns the index of the name plus 1 | `REFINE mandate_lists: the replayed stub returns what mandate_lists returned` |
| `neg-refine-parse_line-sets-linkbad-on-refusal` | `parse_line` sets `*linkbad` before it refuses a line | `REFINE parse_line: the replayed stub leaves *prevseq and *linkbad as parse_line left them` |
| `neg-refine-scan_chunk-clears-size` | `scan_chunk` clears `sc->size` before it returns 0 | `REFINE replay: this assumption of the stub holds for what the real function did: sc->size == sz0` |

In each of the 18 runs (9 rows, 2 models) exactly 1 property fails, the refinement assertion: no memory check and
no overflow check of the run sees the defect.

Further defects were tried outside the table, in a separate pass whose only aim was to make a row pass wrongly: 49
in all. 28 changed the text of a stub (an assumption made stronger, an output no longer made unconstrained, a
precondition dropped, a return value changed) and 21 changed a function (a write or a read past an object, a write to
an input, a changed return value or output on a rare path). Each ran through the refinement row of its function in the
x86_64 model; 1 defect of `int_value` ran through both of its rows. 4 defects of `parse_line` and `scan_chunk` gave
no answer within 600 s with MiniSat and other runs beside them; run again in full with CaDiCaL, the solver of their
rows, each failed as it should.

| Defects | Tried | The row failed | The row passed |
|---|---|---|---|
| in the text of a stub | 28 | 28 | 0 |
| in a function | 21 | 18 | 3 |

The 3 that passed are not mismatches that a row could or should catch. 1 made `hexdec` increment a file-scope counter
that the patch itself adds: state beyond the arguments, a stated limit (item 6). 2 changed a value that the stub
leaves free: `int_value` dropped its 16th digit, and `bytewise_less` called 2 equal names of 31 characters "less".
Both functions still do only what their stubs allow, so these are not refinement failures (item 6, "Not the value").
Not every failure was on a refinement assertion: a dropped precondition fails on a check that it protected, a memory
or overflow check (without `*prevseq <= 2^53-1` the row of `parse_line` fails on the addition `*prevseq + 1`), the
precondition of a stub that the function calls, a loop invariant or an unwinding assertion; and a write past an
object fails on the pointer check as well. These runs are a record of a check, not rows: their patches are not in
this tree.

## 5. What the rows found

- **No stub was wrong.** All 15 rows hold in both models: for these 9 stub texts the reading had been right.
- **2 stubs read memory inside their precondition.** The stub of `int_value` for the proof of `mandate_parse`
  forms the pointer `s + sp->off` before it asserts that the span is readable, and the stub of `mandate_lists` calls
  `strlen(name)` inside its assertion. CBMC checks these accesses like any other, before the assertion that they
  belong to. So the harness gives the start of the span (`sp->off` at most the size of the object) and the end of
  the string (`name[nl]` is NUL, `nl` at most 32) first. Each of the 2 assumptions follows from the precondition
  that it precedes; they are stated in the harness. In a caller's row these accesses are checked properties of that
  row, so nothing was hidden.
- **A witness assumption that removed the empty buffer.** The first harnesses read a witness byte of an input
  buffer under the assumption "the offset is inside the buffer". For a buffer of 0 bytes no offset is inside, so the
  assumption removed every state with an empty buffer from the proof, silently. The harnesses now read the byte only
  when the offset is inside, and assume nothing. The reachability points could not show this: they were all reached
  through states with a buffer of 1 byte or more. It never reached a recorded run.
- **A loop that stays a loop (H-30).** See item 7.

## 6. Limits

- **Not the value.** A row shows that the stub allows what the function does. It does not show that the function
  computes the right value. The stubs of `int_value` let it store any number of up to 16 digits, and the stub of
  `bytewise_less` lets it return any 0 or 1: a function that dropped a digit, or compared 2 equal names as "less",
  still matches these stubs (both were tried: item 4). What a function computes is the claim of its own row. A
  refinement row shows the other half: that the callers were told no more than the function keeps.
- **Arguments.** Each pointer argument points to the start of an object of its own. `bytewise_less` is also run
  with 1 pointer for both arguments. In the callers the arguments are often parts of a larger object: `scan_chunk`
  hands `parse_line` 4 members of its state, `mandate_parse` hands `bytewise_less` 2 neighbouring rows of the action
  list and `hexdec` a place inside the bundle. A function that is memory safe on objects of exactly the stated size
  cannot tell the difference, which is the argument of every row of this tree that uses an object of exactly n
  bytes; the harnesses include objects of exactly that size.
- **Object sizes.** Buffers are objects of any size below 2^16 bytes, or of exactly the size that the stub asks
  for; the chunk buffer of `refine-scan_chunk` has any size up to 131,072 bytes, twice the largest chunk. Span
  members are 16-bit choices, as in the rows of the functions.
- **What is compared.** An output object at 1 arbitrary byte offset, so at every offset, or member by member; an
  input object at 1 arbitrary byte against its value before the call. Data behind a pointer that is a member of such
  an object is not compared; in these harnesses such a pointer is unconstrained, so a write through it fails a
  pointer check. State beyond the arguments is not compared. In the proof build the 3 program files of these rows
  (`receipt2.c`, `store2.c`, `mandate2.c`) define no writable object at file scope: the 3 variables of the test hooks
  are compiled out, and the 2 static buffers of `log_scan` reach `scan_chunk` as arguments. That leaves `errno`,
  which `strtoull` may set, and the internal state of libcrypto, which `sha256` in `parse_line` uses: the proofs
  replace libcrypto by a stub without state, no proof reads either, and the program reads `errno` only after a
  failed call of its own.
- **The chain of stubs.** `refine-parse_line` shows that the stub of `parse_line` allows everything that
  `parse_line` does when `receipt_parse` is replaced by its stub, and `refine-scan_chunk` the same one level up. The
  chain down to the real functions needs the stub of `receipt_parse` to be right, and that one is not replayed
  (next point).
- **The 4 functions without a refinement row.** `value`, `gram_match`, `receipt_parse` and `actions_split`: for each
  the stub assumes the predicate that the row of the function asserts, 1 C function used on both sides. That the stub
  accepts no call outside what that row assumes, and makes unconstrained everything that the function may write, still
  rests on reading. Refinement rows for them would be as heavy as their rows: the proof runs of their 158 rows took
  31.2 CPU-hours in the x86_64 model in the full run of 1.3.0, against 11 CPU-minutes for the proof runs of the 24
  rows of this version.
- **Termination.** A row compares the results of runs of the function that end. The loops of the functions are
  unwound with unwinding assertions or carry a measure, as in the rows of the functions.

## 7. A behavior of the tool: a replaced loop that stays a loop (H-30)

Row `refine-quoted` first failed on `[quoted.unwind.11] line 82 unwinding assertion loop 11`, although the loop of
`quoted` at `receipt2.c` line 82 is replaced by its invariant, as in row `quoted`, which needs no bound for it.

`goto-instrument --apply-loop-contracts` replaces a loop by 2 passes through the same code (base case, step case),
joined by 1 backward jump, and at the end unwinds twice every loop that it replaced, by the name it recorded. It works
function by function, and it first inlines every call into a function that holds a backward jump. The refine harness
holds some (the macros of `refine_common.c` expand to `do { } while (0)`), and in that run `quoted` was handled before
it. So the harness received the loop already replaced; that copy has no record, and its backward jump stays. The row
now names the bound `quoted:2`, which gives CBMC the 2 passes. The proof is the same proof. Of the recorded runs of
this version, the 3 runs of this harness in the arm model (the row, its reachability run and
`neg-refine-quoted-moves-p-on-refusal`) have that order, and without the bound each fails on that unwinding assertion;
the 3 runs of the x86_64 model handle the harness first and give the same results without the bound. Before the last
edit of the comments of `refine_common.c`, only the reachability run of the arm model had that order: an edit of
comments moved it.

The order of the functions is an internal one. In the small example of `docs/tool-notes/README.md`
(`inlined-contract-loop.c`) it changes with 1 earlier step over the binary and with 1 word of an assertion message.
With unwinding assertions, which every run of this tree has, a leftover loop fails the row. Without them CBMC 6.11.0
reports a false claim as successful in that example.

The 29 rows `value-<kind>` and row `value-ACTIONS` replace the same loop by its invariant (`inv/quoted.json`) and name
no bound for it. `value` is handled before `quoted` whatever the files: `value` is also a name inside CBMC, numbered
before any file is read. Their harness holds no backward jump. If an edit adds one to their harness, or a new version
of CBMC handles `quoted` first, the 7 of them whose kind calls `quoted` fail on the unwinding assertion of line 82,
and `quoted:2` in their unwind column repairs them; the other 23 never reach that loop. Nothing of this changes a
result of 1.3.0.

## 8. Table, tools and the run

- `tools/mk-modular-tsv.py`: the 24 rows, their timeouts and the property code `P-ST`. The other 218 rows come out as
  before, byte for byte. The 4 rows of `parse_line` and `scan_chunk` run with CaDiCaL: MiniSat took 369 to 470 s for
  `refine-parse_line` on the machine with other runs beside it, CaDiCaL 48 s alone and 61 to 74 s in the run below.
  The 8 rows of `f_rules` stay with MiniSat: on `refine-f_rules-t1` CaDiCaL reached the memory cap of 24 GiB, where
  MiniSat, run beside it, took 72 s and 2.7 GiB (109 and 110 s in the run below).
- `tools/gen-loop-contracts.py`: 1 more file, `proofs/cbmc/inv/quoted-2-witnesses.json`, the invariant of the loop of
  `quoted` with the 2 witness bytes whose class the stub of `quoted` assumes. The other 12 files come out as before.
- `tools/run-modular.sh`, `tools/row-inputs.py`, `tools/recompute-table.py`, every file of `src/v2/` and every
  existing file of `proofs/cbmc/` except the 2 row lists (`modular.tsv`: 24 rows added; `ci-rows.txt`: 22 ids added)
  are unchanged. `proofs/cbmc/refine_common.c` is a `.c` file, so it enters the inputs digest only of the rows whose
  harness includes it. The header comment of `.github/workflows/cbmc.yml` now names the recorded runs of this version;
  its steps are those of 1.3.0.
- **The run.** The 24 rows and their 15 reachability runs were run with `tools/run-modular.sh` in both models on 14
  December 2026 (14:07 to 14:12 UTC), 4 jobs per model, `ONLY='^(neg-)?refine-'`, with `LOGDIR` holding a copy of the
  logs of the full run of 1.3.0. The table step then lists all 242 rows: 218 from the logs of 1.3.0, none stale, and
  24 from this run. x86_64: 242 rows, 208 PROVEN and 34 failures that the table expects, 204 reachability runs, 438 of
  438 points. arm: 242 rows, 206 PROVEN and 36 failures that the table expects, 204 reachability runs, 438 of 438
  points. `tools/recompute-table.py` gives 0 differences for both tables. The 39 runs took 18 CPU-minutes in the
  x86_64 model and 17 in the arm model. The header of the arm table names the local id of the docker image of the arm
  preprocessor at this run (it begins `b62075cc`; at the full run of 1.3.0 it began `d2cc05ce`): the image was built
  again from the unchanged `tools/armhf/Dockerfile`, and the hashes of the preprocessed files of the 218 rows of 1.3.0
  in `preprocessed.sha256` are those of the run of 1.3.0.
- **Quick rows.** `proofs/cbmc/ci-rows.txt` has 141 rows: the 119 of 1.3.0 and 22 of the new rows. The rule of 1.3.0
  (the proof run and the reachability run each took 120 s or less in both models) leaves out `refine-parse_line`. 1
  row that meets it is left out as well: `refine-f_rules-t4`. On the GitHub runner, the first run of the 2 jobs on the
  release commit stopped its reachability run in the arm model at the timeout of its row, 600 s; here that run takes
  39 to 119 s. The solver spends most of it on 1 call, and the time of that call depends on the machine. The row stays
  in the table.
- **Logs.** The logs archive of the Zenodo record of 1.4.0 holds the logs of the full run of 1.3.0 for the 218 rows
  and the logs of this run for the 24 rows; `jobs-1.3.0.txt` and `jobs-1.4.0.txt` in each folder list the jobs of the
  2 runs.

Rehearsal of the automatic check: the `run:` blocks of the 2 jobs of `.github/workflows/cbmc.yml`, except the 3 that
install CBMC and build the armhf image (CBMC 6.11.0 and the image were already on the machine; `CBMC_DIR` named that
CBMC), were executed on the machine of the runs, on 2 copies of the tree, both jobs at the same time. The x86_64 job
took 67 minutes and the arm job 64 minutes, and no cbmc run used more than 3.2 GiB of resident memory under the cap of
6 GiB of virtual memory. The commands of the README ("Reproduce", items 1 to 3) were run word for word at the same
time on 2 more copies, in an empty environment with CBMC unpacked by `tools/get-cbmc.sh`, except 2 lines that set up
the machine (`sudo apt-get install`, the alternative to the unpacking, and the QEMU line, already in place): each
ended as the README says. After the rehearsal only comments and texts changed: the comments of
`proofs/cbmc/refine_common.c` and `tools/mk-modular-tsv.py`, the header comment of `.github/workflows/cbmc.yml` and
the documents. The 24 new rows were run again with them: that is the run above. In that run `refine-f_rules-t1` took
120 s or less in both models, so it joined the quick rows after the rehearsal; under the cap of 6 GiB of the jobs it
ran in 75 to 83 s, alone, in both models. The quick rows then took `refine-f_rules-t4` out (the bullet above).
