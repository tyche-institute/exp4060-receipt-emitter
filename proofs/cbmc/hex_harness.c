/* hex_harness.c -- P-R1, P-R2: hexdec() and hexenc() of receipt2.c.
 * The program calls both with 32 bytes (hashes, kid) and with 64 bytes (the Ed25519 signature: mandate2.c
 * hexdec(.., 64, ..), emitter2.c hexenc(sig, 64, ..)); the night draft used 32 only. 3 runs:
 *   -DNB_EXACT=32, -DNB_EXACT=64   the 2 sizes of the program, every buffer of exactly the needed size;
 *   (no define)                    every nbytes <= NB_SYM = 8, again with buffers of exactly the needed size
 *                                  (a heap object of symbolic size is costly for the solver, hence the small bound).
 *   P-R1  memory: hexdec reads exactly 2*nbytes chars and writes exactly nbytes bytes; hexenc reads n bytes and
 *         writes exactly 2*n + 1 chars (every buffer below has exactly that size).
 *   P-R2  hexdec returns 0 iff every char is in [0-9a-f], else -1; hexenc(hexdec(x)) == x; hexdec(hexenc(b)) == b. */
#include "b05_cbmc.h"
#include "config2.h"
#include "receipt2.h"

#ifdef NB_EXACT
enum { NB = NB_EXACT };
#else
enum { NB = 8 };
#endif

void harness(void) {
#ifdef NB_EXACT
    size_t nbytes = NB;
#else
    size_t nbytes = nondet_size_t();
    __CPROVER_assume(nbytes <= NB);
#endif
    char *in = (char *)fresh(2 * nbytes);
    uint8_t *out = (uint8_t *)fresh(nbytes);

    int r = hexdec(in, nbytes, out);

    int all_hex = 1;
    for (size_t i = 0; i < 2 * nbytes; i++) if (!spec_hex(in[i])) all_hex = 0;
    __CPROVER_assert(r == 0 || r == -1, "P-R2 hexdec returns 0 or -1");
    __CPROVER_assert((r == 0) == (all_hex == 1), "P-R2 hexdec accepts exactly the lower-case hex alphabet");

    if (r == 0) {
        char *back = (char *)fresh(2 * nbytes + 1);
        hexenc(out, nbytes, back);
        for (size_t i = 0; i < 2 * nbytes; i++) __CPROVER_assert(back[i] == in[i], "P-R2 hexenc(hexdec(x)) == x");
        __CPROVER_assert(back[2 * nbytes] == 0, "P-R1 hexenc terminates the string");
        B05_REACHED("hexdec accepted");
    }

    /* the other direction, from any bytes */
    size_t n2 = nbytes;
    uint8_t *raw = (uint8_t *)fresh(n2);
    char *txt = (char *)fresh(2 * n2 + 1);
    uint8_t *raw2 = (uint8_t *)fresh(n2);
    hexenc(raw, n2, txt);
    for (size_t i = 0; i < 2 * n2; i++) __CPROVER_assert(spec_hex(txt[i]), "P-R2 hexenc writes only [0-9a-f]");
    __CPROVER_assert(hexdec(txt, n2, raw2) == 0, "P-R2 hexdec accepts every hexenc output");
    for (size_t i = 0; i < n2; i++) __CPROVER_assert(raw2[i] == raw[i], "P-R2 hexdec(hexenc(b)) == b");
    B05_REACHED("end");
}
