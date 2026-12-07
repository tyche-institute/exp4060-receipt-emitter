/* b64u_harness.c -- P-R3: b64u_dec() and b64u_enc() of receipt2.c (RFC 4648 section 5, no padding). 2 runs:
 *   -DNC_EXACT=4412   4412 characters = 3309 bytes, the ML-DSA-65 signature, the only size the program uses;
 *   -DNC_EXACT=4412 -DMEMONLY   the same size, memory and the accept rule only (the full run took 21 million
 *                     variables and was stopped at 18 GB of memory on 06.12.2026);
 *   (no define)       every nchars <= NC_SYM = 18 (so lengths that are not a multiple of 4 are covered).
 * In both runs every buffer has exactly the needed size.
 *   memory: b64u_dec reads exactly nchars chars and writes exactly nchars/4*3 bytes; b64u_enc reads n bytes and
 *           writes exactly 4*(n/3) + 1 chars (every buffer below has exactly that size);
 *   b64u_dec returns 0 iff nchars is a multiple of 4 and every char is in [A-Za-z0-9_-], else -1;
 *   b64u_enc(b64u_dec(x)) == x. */
#include "b05_cbmc.h"
#include "config2.h"
#include "receipt2.h"

void harness(void) {
#ifdef NC_EXACT
    size_t nchars = NC_EXACT;
#else
    size_t nchars = nondet_size_t();
    __CPROVER_assume(nchars <= 18);
#endif
    size_t nb = nchars / 4 * 3;
    char *in = (char *)fresh(nchars);
    uint8_t *out = (uint8_t *)fresh(nb);

    int r = b64u_dec(in, nchars, out);

    int ok = nchars % 4 == 0;
    for (size_t i = 0; i < nchars; i++) if (!spec_b64u(in[i])) ok = 0;
    __CPROVER_assert(r == 0 || r == -1, "P-R3 b64u_dec returns 0 or -1");
    __CPROVER_assert((r == 0) == (ok == 1), "P-R3 b64u_dec accepts exactly: length multiple of 4, alphabet [A-Za-z0-9_-]");

#ifdef MEMONLY
    /* full-size run: memory safety and the accept rule only (the round trip at 4412 ran out of memory) */
    B05_REACHED("end");
    return;
#endif
    if (r == 0) {
        char *back = (char *)fresh(nchars + 1);
        b64u_enc(out, nb, back);
        for (size_t i = 0; i < nchars; i++) __CPROVER_assert(back[i] == in[i], "P-R3 b64u_enc(b64u_dec(x)) == x");
        __CPROVER_assert(back[nchars] == 0, "P-R3 b64u_enc terminates the string");
        B05_REACHED("b64u_dec accepted");
    }
    B05_REACHED("end");
}
