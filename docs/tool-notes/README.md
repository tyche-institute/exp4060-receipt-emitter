# Tool notes: 3 behaviors of CBMC 6.11.0 met in these proofs

Each note is a small self-contained C file. The commands below were run with CBMC 6.11.0 (`cbmc --version` prints
`6.11.0 (cbmc-6.11.0)`), in the default x86_64 model, from this folder. The output lines are copied from
those runs.

## H-23: a counterexample that no execution can produce (`row-pointer-counterexample.c`)

Row `j` of a 2-dimensional `char` array inside a heap structure is read once by indexing (`m->a[j][L]`) and once
through a pointer to the row (`len_of(m->a[j])`). Both reads see the same bytes in every execution, so the assertion
holds. Under the guard `j < m->n`, CBMC reports a trace in which the 2 reads disagree.

    goto-cc --function harness row-pointer-counterexample.c -o r.goto
    cbmc r.goto --unwind 34 --unwinding-assertions

Output (exit code 10):

    [harness.assertion.1] line 22 len_of(pointer to row j) == index loop over row j: FAILURE
    ** 1 of 52 failed (2 iterations)
    VERIFICATION FAILED

With `--trace` added, the failing trace ends with `return_value_len_of=4ul` for row 6. Without the guard on `m->n`
(line 20 changed to `if (j == 6) {`: `** 0 of 45 failed`, exit code 0), or with a constant `j` (line 19 changed to
`int j = 6;`: `** 0 of 51 failed`, exit code 0), the run is successful, with the same 2 commands. The harnesses of
this tree avoid the pattern: `proofs/cbmc/s1_aux_harness.c` reads the witness row by indexing only.

This matches the defect of CBMC issue 9391 (https://github.com/diffblue/cbmc/issues/9391, opened on 4 November 2026
and open on 12 December 2026, with a fix in the draft pull request 9627). For a pointer into an inner array at a byte
offset `C + K * i`, in which `K * i` selects an element of an outer array, CBMC 6.11.0 indexes the inner array at
offset `C` with `K * i`. Here the pointer to row `j` has the offset 4 + 33 * j: 4 bytes for the member `n` in front of
the array, 33 for each row. With the array as the first member (line 11 changed to
`struct S { char a[16][33]; int n; };`) the offset has no constant part, and the same 2 commands give
`** 0 of 52 failed`, exit code 0.

The defect has a second face: a write through such a pointer is lost, so it can also hide a failure. The example of
the issue, a false assertion, is reported as successful by CBMC 6.11.0, and so is this one, on the structure of this
note (`cbmc row-write.c`, with the 11 lines below as `row-write.c`):

    int nondet_int(void);
    struct S { int n; char a[16][33]; };
    int main(void) {
      struct S s; int j = nondet_int();
      __CPROVER_assume(j >= 0 && j < 16);
      s.a[1][0] = 0;
      char *row = s.a[j];
      row[0] = 5;
      __CPROVER_assert(s.a[1][0] != 5, "false for j == 1");
      return 0;
    }

Output: `[main.assertion.1] line 9 false for j == 1: SUCCESS`, `** 0 of 7 failed (1 iterations)`,
`VERIFICATION SUCCESSFUL`, exit code 0. Each of 3 changes makes the assertion fail as it must (`** 1 of 7 failed`, or
`** 1 of 4 failed` for the third, exit code 10): a constant row (`int j = 1;`), the array as the first member, and a
write by indexing (`s.a[j][0] = 5;` in place of lines 7 and 8).

What this means for the proofs of this release rests on reading, not on a check of the tool. The only array of the
program whose elements are arrays or hold arrays is `act[16][33]` of `struct mandate`, which has other members in
front of it. The program takes a pointer to one of its 16 name rows in 2 loops: `mandate2.c` lines 132 and 133 in
`mandate_parse`, and line 148 in `mandate_lists`. The proofs unwind both loops, so the index of the name row is a
constant in every iteration, the case that CBMC handles; the 5 loops of `mandate_parse` that are replaced by
invariants do not touch `act`. The harnesses read a name row with a symbolic index by indexing only; the stub of
`bytewise_less` forms 2 pointers to name rows with a symbolic index, but only to compare them with its arguments. One
assertion of the table row `mandate_parse` could not hold if the accesses of the copy through its pointer went wrong:
"P-M1 every byte of act[j] is the byte of the j-th name" compares, for an arbitrary `j`, a byte that the copy wrote
through a pointer to name row `j` with the byte of the source, and it holds in both machine models. Neither the note
nor the table was run on a CBMC with the fix.

## H-28: a row bound that is not checked through a pointer (`row-bound-through-pointer.c`)

Each of the first 4 functions writes 1 byte past a row of 33 bytes; the last 3, added on 16 December 2026, write 1
byte past a 1-dimensional member of 33 bytes that another member follows. By C, every write is out of bounds.

    cbmc row-bound-through-pointer.c --function <name> --bounds-check --pointer-check

| `<name>` | the write | result |
|---|---|---|
| `plain2d` | local `char a[16][33]`, `a[i][33] = 0` | `array 'a'[] upper bound in a[(signed long int)i][(signed long int)33]: FAILURE`, `** 1 of 25 failed`, exit code 10 |
| `struct_direct` | structure member, `mm.act[i][33] = 0` | `array 'mm'.act[] upper bound in mm.act[(signed long int)i][(signed long int)33]: FAILURE`, `** 1 of 25 failed`, exit code 10 |
| `struct_ptr` | the same member through a pointer, `m->act[i][33] = 0` | `** 0 of 25 failed (1 iterations)`, `VERIFICATION SUCCESSFUL`, exit code 0: not caught |
| `row1d` | 1-dimensional row `char r[33]`, `r[33] = 0` | `array 'r' upper bound in r[(signed long int)k]: FAILURE`, `** 1 of 25 failed`, exit code 10 |
| `member1d_direct` | 1-dimensional member, `s.a[33] = 0` | `array 's'.a upper bound in s.a[(signed long int)k]: FAILURE`, `** 1 of 25 failed`, exit code 10 |
| `member1d_ptr` | the same member through a pointer to the structure, `p->a[33] = 0` | `array.a dynamic object upper bound in p->a[(signed long int)k]: SUCCESS`, `** 0 of 25 failed`, exit code 0: not caught |
| `member1d_decayed` | the same member through a pointer to the member, `char *d = s.a; d[33] = 0` | `dereference failure: pointer outside object bounds in d[(signed long int)k]: SUCCESS`, `** 0 of 25 failed`, exit code 0: not caught |

CBMC counts the properties of the whole file, so the first 4 rows read "of 14" before the last 3 functions were added;
their results did not change.

Through a pointer, the write is checked only against the bounds of the whole object: index 33 of row `i < 15` is
still inside the object, and so is index 33 of a member that another member follows. This is how the tool is built,
not a defect of this version: for an array that is reached through a pointer, `--bounds-check` generates the property
`dynamic object upper bound`, which compares the offset with the size of the object (CBMC 6.11.0,
`src/ansi-c/goto-conversion/goto_check_c.cpp`, the branch for a dereferenced root object), and `--pointer-check`
compares a pointer to the member itself with the same object. In the output of `struct_ptr` it reads
`array.act[] dynamic object upper bound in m->act[(signed long int)i][(signed long int)33]: SUCCESS`.
`docs/FINDINGS.md` (H-28) lists the arrays inside structures that the proven functions reach through a pointer, and
what bounds each access.

## H-30: a loop replaced by its invariant can stay a loop in a caller (`inlined-contract-loop.c`)

`count` has a loop with an invariant and a measure. `with_jump` calls it and holds 1 backward jump of its own, a
do-while that runs once.

    goto-cc --function with_jump inlined-contract-loop.c -o a.goto
    goto-instrument --apply-loop-contracts a.goto b0.goto
    goto-instrument --show-loops b0.goto

`b0.goto` holds 1 loop, the do-while (`Loop with_jump.0:`, line 21), and `cbmc b0.goto --unwind 1` succeeds
(`** 0 of 28 failed`, exit code 0). Now 1 more step before the same command, as the runner of this tree has it:

    goto-instrument --add-library a.goto a1.goto
    goto-instrument --apply-loop-contracts a1.goto b1.goto
    goto-instrument --show-loops b1.goto

`b1.goto` holds a second loop: `Loop with_jump.1:`, `file inlined-contract-loop.c line 8 function count`.

| Command | Result |
|---|---|
| `cbmc b1.goto --unwind 1` (unwinding assertions are on by default) | `[count.unwind.1] line 8 unwinding assertion loop 1: FAILURE`, `** 1 of 25 failed`, exit code 10 |
| `cbmc b1.goto --unwind 1 --unwindset with_jump.1:2` | `** 0 of 24 failed (1 iterations)`, `VERIFICATION SUCCESSFUL`, exit code 0 |

What happens. `goto-instrument --apply-loop-contracts` replaces a loop by 2 passes through the same code: a base case
(the invariant holds on entry) and a step case (from any state that meets the invariant, 1 more iteration keeps it and
lowers the measure), joined by 1 backward jump and ended by `assume(false)`. At the end of the step it unwinds twice
every loop that it replaced, by the name it recorded then (`<function>.<loop number>`), so that no loop is left. It
works function by function, and before it looks at the loops of a function that holds a backward jump it inlines
every call into that function (CBMC 6.11.0, `src/goto-instrument/contracts/contracts.cpp`, `apply_loop_contract`). If
`with_jump` comes first, the loop of `count` is inlined with its contract, replaced inside `with_jump`, recorded and
unwound: `b0.goto`. If `count` comes first, `with_jump` receives the loop ALREADY replaced; that copy carries no
contract and no record, and its backward jump stays: `b1.goto`. With the bound 2 CBMC makes the 2 passes, and the
proof is the same proof.

The order is the order of the function map of CBMC, which is sorted by the internal numbers of the function names
(`std::map<irep_idt, ...>`; `dstringt` compares numbers, `src/util/dstring.h`), not by their spelling. Those numbers
follow the order in which the names are read, and here they changed with things that have nothing to do with the
loop:

- 1 earlier step that writes the binary again (`--add-library`, above);
- 1 word of an assertion message: with `"count returns n"` in place of `"count gives n"` (same file name, same
  commands) `b1.goto` holds only the do-while, and `cbmc b1.goto --unwind 1` succeeds;
- the name of the file: the same text under another file name gave the other order in our runs.

With unwinding assertions the leftover loop cannot be missed: the run fails. Without them it changes a verdict. With
the claim made false (line 22 changed to `__CPROVER_assert(count(n) == 0, "count gives 0");`), `b1.goto` again holds
`Loop with_jump.1:`, and:

| Command | Result |
|---|---|
| `cbmc b1.goto --unwind 1 --no-unwinding-assertions` | `**** WARNING: Use --unwinding-assertions to obtain sound verification results`, `[with_jump.assertion.1] line 22 count gives 0: SUCCESS`, `** 0 of 24 failed`, `VERIFICATION SUCCESSFUL`, exit code 0: the false claim passes |
| `cbmc b1.goto --unwind 1` | `[count.unwind.1] line 8 unwinding assertion loop 1: FAILURE`, `[with_jump.assertion.1] line 22 count gives 0: SUCCESS`, `** 1 of 25 failed`, exit code 10 |
| `cbmc b1.goto --unwind 1 --unwindset with_jump.1:2` | `[with_jump.assertion.1] line 22 count gives 0: FAILURE`, `** 1 of 24 failed`, exit code 10 |

With bound 1 only the executions that never enter the loop reach the assertion, and for them `count` gives 0.

Where this matters in the proofs of this tree. Every run has `--unwinding-assertions`, so a leftover loop fails a row;
it cannot pass one. Row `refine-quoted` met it: its harness holds backward jumps (the macros of
`proofs/cbmc/refine_common.c` expand to `do { } while (0)`), so where `quoted` is handled before the harness, the
harness holds a leftover copy of the loop of `receipt2.c` line 82. Its unwind column names `quoted:2` for that copy
(`tools/mk-modular-tsv.py`). Of the recorded runs of this version, the 3 runs of this harness in the arm model (the
row, its reachability run and `neg-refine-quoted-moves-p-on-refusal`) have that order, and without the bound each
fails on `[quoted.unwind.11] line 82 unwinding assertion loop 11`. In the 3 runs of the x86_64 model the harness is
handled first, and the results are the same without the bound. Before the last edit of the comments of
`proofs/cbmc/refine_common.c`, only the reachability run of the arm model had that order: an edit of comments moved
it. The bound is harmless in that order: it then matches only leftover copies in functions that the harness does not
call, such as `gram_match` and `receipt_parse`. The 29 rows `value-<kind>` and row `value-ACTIONS` name no bound for
`quoted`. They rest on 2 facts: `value`, which holds loops of its own, is handled before `quoted`, and their harness
holds no backward jump. The first does not depend on the files: `value` is also a name inside CBMC, numbered before
any file is read. The second holds until an edit adds a backward jump to their harness: the harness, handled after
`value`, then receives the loop already replaced. That edit, or a new version of CBMC that handles `quoted` first,
makes the 7 rows whose kind calls `quoted` (`value-H64`, `-LABEL`, `-MLV`, `-NAME`, `-NAMEDASH`, `-ARG`, `-ID`) fail
on the unwinding assertion of `receipt2.c` line 82, and `quoted:2` in their unwind column is the repair. The other 23
never reach that loop. We did not report the behavior to the CBMC project.
