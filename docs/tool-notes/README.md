# Tool notes: 2 behaviors of CBMC 6.11.0 met in these proofs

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

Each of the 4 functions writes 1 byte past a row of 33 bytes. By C, every write is out of bounds.

    cbmc row-bound-through-pointer.c --function <name> --bounds-check --pointer-check

| `<name>` | the write | result |
|---|---|---|
| `plain2d` | local `char a[16][33]`, `a[i][33] = 0` | `array 'a'[] upper bound in a[(signed long int)i][(signed long int)33]: FAILURE`, `** 1 of 14 failed`, exit code 10 |
| `struct_direct` | structure member, `mm.act[i][33] = 0` | `array 'mm'.act[] upper bound in mm.act[(signed long int)i][(signed long int)33]: FAILURE`, `** 1 of 14 failed`, exit code 10 |
| `struct_ptr` | the same member through a pointer, `m->act[i][33] = 0` | `** 0 of 14 failed (1 iterations)`, `VERIFICATION SUCCESSFUL`, exit code 0: not caught |
| `row1d` | 1-dimensional row `char r[33]`, `r[33] = 0` | `array 'r' upper bound in r[(signed long int)k]: FAILURE`, `** 1 of 14 failed`, exit code 10 |

Through a pointer, the write is checked only against the bounds of the whole object, and index 33 of row `i < 15` is
still inside the object. This is how the tool is built, not a defect of this version: for an array that is reached
through a pointer, `--bounds-check` generates the property `dynamic object upper bound`, which compares the offset
with the size of the object (CBMC 6.11.0, `src/ansi-c/goto-conversion/goto_check_c.cpp`, the branch for a dereferenced
root object). In the output of `struct_ptr` it reads `array.act[] dynamic object upper bound in m->act[(signed long
int)i][(signed long int)33]: SUCCESS`. `docs/FINDINGS.md` (H-28) says where this matters in the proof of
`mandate_parse` and what covers it there.
