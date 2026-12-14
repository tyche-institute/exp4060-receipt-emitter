/* row-bound-through-pointer.c -- tool note H-28: CBMC 6.11.0 checks the bound of a row of a 2-dimensional array inside
 * a structure when the structure is named directly, but not when it is reached through a pointer. Each function writes
 * 1 byte past a row of 33 bytes (index 33); run each with --function <name> --bounds-check --pointer-check. Expected
 * by C: every write is out of the row. Command and output: README.md in this folder. */
int nondet_int(void);
struct M { int nact; char act[16][33]; };
void plain2d(void) { char a[16][33]; int i = nondet_int(); __CPROVER_assume(i >= 0 && i < 15); a[i][33] = 0; }
void struct_direct(void) { struct M mm; int i = nondet_int(); __CPROVER_assume(i >= 0 && i < 15); mm.act[i][33] = 0; }
void struct_ptr(void) { struct M mm; struct M *m = &mm; int i = nondet_int(); __CPROVER_assume(i >= 0 && i < 15); m->act[i][33] = 0; }
void row1d(void) { char r[33]; int k = nondet_int(); __CPROVER_assume(k == 33); r[k] = 0; }
