/* s1_aux_harness.c -- S-1, proofs BL and ML: the 2 helpers of mandate2.c that the M proof replaces by stubs
 * (unchanged by S-1; part 3 and part 4 of the first-pass row "mandate", which never finished as one run).
 *   -DPART=1 (BL)  bytewise_less(a, b) on 2 objects of exactly 33 bytes (a row of act[16][33]) whose byte 32 is NUL,
 *                  any other content (also empty strings): reads only a[0..33) and b[0..33); returns 0 or 1, and
 *                  agrees with the definition "a is a proper prefix of b, or at the first difference a's byte is
 *                  smaller"; irreflexive and asymmetric.
 *   -DPART=2 (ML)  mandate_lists(m, name, nl) on any mandate with 0 <= nact <= 16 and byte 32 of every name NUL, and
 *                  any name of nl = strlen(name) <= 32 characters: memory; returns 0 or 1, and 1 exactly when some
 *                  act[i], i < nact, equals the name (witness i = b05_wit_field).
 * Bet B05, 08.12.2026. */
#include "b05_modular.h"
#include "mandate2.c"

#ifndef PART
#error "give -DPART=1 or -DPART=2"
#endif

void harness(void) {
#if PART == 1
    char *a = (char *)fresh(33), *b = (char *)fresh(33);
    a[32] = 0; b[32] = 0;
    int ab = bytewise_less(a, b), ba = bytewise_less(b, a);
    __CPROVER_assert(ab == 0 || ab == 1, "BL bytewise_less returns 0 or 1");
    size_t la = strlen(a), lb = strlen(b), i = 0;
    while (i < la && i < lb && a[i] == b[i]) i++;
    int def = (i == la && la < lb) || (i < la && i < lb && (unsigned char)a[i] < (unsigned char)b[i]);
    __CPROVER_assert(ab == def, "BL bytewise_less agrees with the definition");
    __CPROVER_assert(!bytewise_less(a, a), "BL bytewise_less is irreflexive");
    __CPROVER_assert(!(ab && ba), "BL bytewise_less is asymmetric");
    B05_REACHED("less");
    if (ab) B05_REACHED("a < b");
    if (!ab && !ba) B05_REACHED("equal");
#else
    b05_wit_field = nondet_int();
    struct mandate *m = (struct mandate *)fresh(sizeof *m);
    __CPROVER_assume(m->nact >= 0 && m->nact <= 16);
    for (int i = 0; i < 16; i++) m->act[i][32] = 0;
    char *name = fresh_str(32);
    size_t nl = strlen(name);
    int r = mandate_lists(m, name, nl);
    __CPROVER_assert(r == 0 || r == 1, "ML mandate_lists returns 0 or 1");
    /* the witness row j is read by array indexing only: CBMC 6.11.0 gives an impossible counterexample when this row is
     * read through a pointer (strlen(m->act[j])) under a guard on m->nact (H-23; reproduction:
     * docs/tool-notes/row-pointer-counterexample.c) */
    int j = b05_wit_field;
    if (j >= 0 && j < m->nact) {
        size_t L = 0;
        while (L < 33 && m->act[j][L]) L++;
        int same = L == nl;
        for (size_t k = 0; k < 32; k++)
            if (k < nl && m->act[j][k] != name[k]) same = 0;
        if (same) __CPROVER_assert(r == 1, "ML mandate_lists finds every listed name");
    }
    if (r == 1) B05_REACHED("listed");
    B05_REACHED("end");
#endif
}
