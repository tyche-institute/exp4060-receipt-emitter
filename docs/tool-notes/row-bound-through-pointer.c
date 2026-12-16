/* row-bound-through-pointer.c -- tool note H-28: CBMC 6.11.0 checks the bound of a row of a 2-dimensional array inside
 * a structure when the structure is named directly, but not when it is reached through a pointer, and the same holds for
 * a 1-dimensional member (the last 3 functions, added 2026-12-16). Each function writes 1 byte past a row or a member
 * of 33 bytes (index 33); run each with --function <name> --bounds-check --pointer-check. Expected
 * by C: every write is out of the row. Command and output: README.md in this folder. */
int nondet_int(void);
struct M { int nact; char act[16][33]; };
void plain2d(void) { char a[16][33]; int i = nondet_int(); __CPROVER_assume(i >= 0 && i < 15); a[i][33] = 0; }
void struct_direct(void) { struct M mm; int i = nondet_int(); __CPROVER_assume(i >= 0 && i < 15); mm.act[i][33] = 0; }
void struct_ptr(void) { struct M mm; struct M *m = &mm; int i = nondet_int(); __CPROVER_assume(i >= 0 && i < 15); m->act[i][33] = 0; }
void row1d(void) { char r[33]; int k = nondet_int(); __CPROVER_assume(k == 33); r[k] = 0; }
/* added 2026-12-16: a 1-dimensional member of 33 bytes that another member follows; index 33 is still inside the object */
struct S { char a[33]; int x; };
void member1d_direct(void) { struct S s; int k = nondet_int(); __CPROVER_assume(k == 33); s.a[k] = 0; }
void member1d_ptr(void) { struct S s; struct S *p = &s; int k = nondet_int(); __CPROVER_assume(k == 33); p->a[k] = 0; }
void member1d_decayed(void) { struct S s; char *d = s.a; int k = nondet_int(); __CPROVER_assume(k == 33); d[k] = 0; }
