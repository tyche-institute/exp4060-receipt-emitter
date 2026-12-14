/* row-pointer-counterexample.c -- tool note H-23 (met while proving mandate_lists): CBMC 6.11.0 reports a
 * counterexample that no execution can produce. Row j of a 2-dimensional char array inside a heap structure is read
 * once by indexing (m->a[j][L]) and once through a pointer to the row (len_of(m->a[j])); under the guard j < m->n the
 * 2 reads disagree in the trace (row 6 starts with 0: the index loop gives 0, the pointer loop gives 4).
 * Without the guard on m->n, or with a constant j, the run is SUCCESSFUL. Not changed by --no-array-field-sensitivity,
 * --refine-arrays or --arrays-uf-always. The harnesses of this tree avoid the pattern (proofs/cbmc/s1_aux_harness.c
 * reads the witness row by indexing only). Command and output: README.md in this folder. */
#include <stdlib.h>
#include <string.h>
int nondet_int(void);
struct S { int n; char a[16][33]; };
size_t len_of(const char *s) { size_t l = 0; while (s[l]) l++; return l; }
void harness(void) {
    struct S *m = malloc(sizeof *m);
    __CPROVER_assume(m != 0);
    __CPROVER_assume(m->n >= 0 && m->n <= 16);
    for (int i = 0; i < 16; i++) m->a[i][32] = 0;
    for (int i = 0; i < 16; i++) if (i < m->n) (void)len_of(m->a[i]);
    int j = nondet_int();
    if (j == 6 && j < m->n) {
        size_t L = 0; while (L < 33 && m->a[j][L]) L++;
        __CPROVER_assert(len_of(m->a[j]) == L, "len_of(pointer to row j) == index loop over row j");
    }
}
