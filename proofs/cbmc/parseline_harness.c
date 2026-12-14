/* parseline_harness.c -- P-S6 (part): parse_line() of store2.c on ANY line of len <= MAX_RLINE - 1 bytes (in an
 * object of exactly len bytes, so larger buffers are covered) and any state that log_scan can pass (*prevseq <=
 * 2^53-1, nlines < 2^64-1). receipt_parse() is replaced by its contract stub (P-R6, b05_scan_stubs.h), sha256 by the
 * libcrypto stub; fold_line, hexdec, strcmp, memcmp and memcpy are the real code.
 *   memory: no read or write outside line[0..len), *sc, prevhash[0..32), *prevseq, *linkbad, *cur; no overflow;
 *   result: -1 with every byte of *sc, *cur, prevhash[0..32), *prevseq and *linkbad unchanged (checked at a witness
 *   index, i.e. for every index), or 0 with nlines + 1, lastlen = len, *prevseq <= 2^53-1 and sc->size unchanged: what
 *   b05_parse_line_stub assumes. That parse_line writes no object other than these is read off its 25 lines (store2.c
 *   165-189). */
#include "b05_modular.h"
#include "store2.c"
#include "receipt2.c"
#include "b05_libcrypto_stubs.c"
#include "b05_scan_stubs.h"

void harness(void) {
    size_t len = b05_nd16();
    __CPROVER_assume(len <= MAX_RLINE - 1);
    const char *line = (const char *)fresh(len);
    struct scan *sc = (struct scan *)fresh(sizeof *sc);
    uint8_t *prevhash = (uint8_t *)fresh(32);
    uint64_t *prevseq = (uint64_t *)fresh(sizeof *prevseq);
    int *linkbad = (int *)fresh(sizeof *linkbad);
    struct bstate *cur = (struct bstate *)fresh(sizeof *cur);
    __CPROVER_assume(*prevseq <= INT_MAX53 && sc->nlines < UINT64_MAX);
    uint64_t n0 = sc->nlines, ps0 = *prevseq, sz0 = sc->size;
    int lb0 = *linkbad;
    struct scan sc0 = *sc; struct bstate cur0 = *cur; uint8_t ph0[32];
    memcpy(ph0, prevhash, 32);
    size_t k = b05_nd16();                            /* witness index for "every byte unchanged" */

    int rc = parse_line(sc, line, len, prevhash, prevseq, linkbad, cur);

    __CPROVER_assert(rc == 0 || rc == -1, "P-S6 parse_line returns 0 or -1");
    if (rc == 0) {
        __CPROVER_assert(sc->nlines == n0 + 1 && sc->lastlen == len, "P-S6 parse_line counts the line and records its length");
        __CPROVER_assert(*prevseq <= INT_MAX53, "P-S6 parse_line records a seq <= 2^53-1");
        __CPROVER_assert(sc->size == sz0, "P-S6 parse_line keeps sc->size");     /* assumed by b05_parse_line_stub */
        B05_REACHED("line accepted");
    } else {
        __CPROVER_assert(sc->nlines == n0 && *prevseq == ps0 && *linkbad == lb0, "P-S6 parse_line writes nothing on -1");
        if (k < sizeof *sc) __CPROVER_assert(((const unsigned char *)sc)[k] == ((const unsigned char *)&sc0)[k], "P-S6 parse_line leaves *sc unchanged on -1");
        if (k < sizeof *cur) __CPROVER_assert(((const unsigned char *)cur)[k] == ((const unsigned char *)&cur0)[k], "P-S6 parse_line leaves *cur unchanged on -1");
        if (k < 32) __CPROVER_assert(prevhash[k] == ph0[k], "P-S6 parse_line leaves prevhash unchanged on -1");
    }
    B05_REACHED("end");
}
