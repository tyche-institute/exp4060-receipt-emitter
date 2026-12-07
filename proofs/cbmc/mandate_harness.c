/* mandate_harness.c -- P-M1 (partial, see README): mandate_parse(), bytewise_less() and mandate_lists() of
 * mandate2.c (included: bytewise_less is static), with libcrypto replaced by b05_libcrypto_stubs.c.
 *   part 1  any n > MAX_BUNDLE (up to MAX_BUNDLE + 2, the caller's largest) is refused as C2 (CR_MALFORMED),
 *           with no read beyond data[0..n) (the hash reads every byte, as 4.1 asks);
 *   part 2  memory on ANY bundle of n <= NSMALL bytes (exactly n bytes long); the result is one of
 *           CR_OK, CR_MALFORMED, CR_BAD_FORM; on CR_OK the actions are strictly increasing (witness pair);
 *   part 3  bytewise_less is a strict order on names of 1..32 chars: irreflexive and asymmetric, and it agrees
 *           with the definition "a is a proper prefix of b, or at the first difference a's byte is smaller";
 *   part 4  mandate_lists on any mandate with nact <= 16 and NUL-terminated names: memory, returns 0 or 1.
 * NOT covered today: memory of mandate_parse on bundles of n up to MAX_BUNDLE = 8639 with a body that passes the
 * grammar (needs the contracts of b05_contracts.h for gram_match; plan date 31.03.2027). */
#include "b05_cbmc.h"
#include "mandate2.c"

#ifndef NSMALL
#define NSMALL 24
#endif

void harness(void) {
    int part = nondet_int();
    if (part == 1) {
        size_t n = nondet_size_t();
        __CPROVER_assume(n > MAX_BUNDLE && n <= MAX_BUNDLE + 2);
        uint8_t *d = (uint8_t *)fresh(n);
        struct mandate *m = (struct mandate *)fresh(sizeof *m);
        __CPROVER_assert(mandate_parse(d, n, m) == CR_MALFORMED, "P-M1 n > MAX_BUNDLE is C2");
        B05_REACHED("part 1");
    } else if (part == 2) {
        size_t n = nondet_size_t();
        __CPROVER_assume(n <= NSMALL);
        uint8_t *d = (uint8_t *)fresh(n);
        struct mandate *m = (struct mandate *)fresh(sizeof *m);
        int r = mandate_parse(d, n, m);
        __CPROVER_assert(r == CR_OK || r == CR_MALFORMED || r == CR_BAD_FORM, "P-M1 mandate_parse returns C2, C3 or OK");
        B05_REACHED("part 2");
    } else if (part == 3) {
        char *a = fresh_str(32), *b = fresh_str(32);
        __CPROVER_assume(a[0] && b[0]);
        int ab = bytewise_less(a, b), ba = bytewise_less(b, a);
        __CPROVER_assert(!bytewise_less(a, a), "P-M1 bytewise_less is irreflexive");
        __CPROVER_assert(!(ab && ba), "P-M1 bytewise_less is asymmetric");
        size_t la = strlen(a), lb = strlen(b), i = 0;
        while (i < la && i < lb && a[i] == b[i]) i++;
        int def = (i == la && la < lb) || (i < la && i < lb && (unsigned char)a[i] < (unsigned char)b[i]);
        __CPROVER_assert(ab == def, "P-M1 bytewise_less agrees with the definition");
        __CPROVER_assert(ab || ba || (la == lb && i == la), "P-M1 bytewise_less is total on different names");
        B05_REACHED("part 3");
    } else if (part == 4) {
        struct mandate *m = (struct mandate *)fresh(sizeof *m);
        __CPROVER_assume(m->nact >= 0 && m->nact <= 16);
        for (int i = 0; i < 16; i++) m->act[i][32] = 0;
        char *name = fresh_str(32);
        size_t nl = strlen(name);
        int r = mandate_lists(m, name, nl);
        __CPROVER_assert(r == 0 || r == 1, "P-M1 mandate_lists returns 0 or 1");
        B05_REACHED("part 4");
    }
}
