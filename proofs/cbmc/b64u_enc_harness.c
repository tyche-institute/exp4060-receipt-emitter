/* b64u_enc_harness.c -- P-R3 (second part): b64u_enc() alone. 2 runs:
 *   -DNB_EXACT=3309   the only size the program uses (the ML-DSA-65 signature);
 *   (no define)       every n <= 14, also one that is not a multiple of 3 (the header asks for a multiple of 3).
 *   memory: reads only in[0..n), writes exactly 4*(n/3) + 1 chars; the output is in the alphabet and terminated. */
#include "b05_cbmc.h"
#include "config2.h"
#include "receipt2.h"

void harness(void) {
#ifdef NB_EXACT
    size_t n = NB_EXACT;
#else
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= 14);
#endif
    uint8_t *in = (uint8_t *)fresh(n);
    size_t olen = 4 * (n / 3);
    char *out = (char *)fresh(olen + 1);
    b64u_enc(in, n, out);
    for (size_t i = 0; i < olen; i++) __CPROVER_assert(spec_b64u(out[i]), "P-R3 b64u_enc writes only [A-Za-z0-9_-]");
    __CPROVER_assert(out[olen] == 0, "P-R3 b64u_enc terminates the string");
    B05_REACHED("end");
}
