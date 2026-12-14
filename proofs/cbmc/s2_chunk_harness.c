/* s2_chunk_harness.c -- S-2 proof A: scan_chunk() (the byte loop of one chunk, moved out of log_scan by S-2)
 * on ANY chunk of up to 65,536 bytes and ANY state that log_scan can hand it. parse_line() is replaced by its contract
 * stub (b05_scan_stubs.h; proved by row parse_line). The byte loop is replaced by its invariant (inv/scan_chunk.json, DFCC).
 *   memory: reads only buf[0..n), writes only line[0..MAX_RLINE-1), *sc and *cs; no overflow;
 *   result: 0 or 2; on 0 the state still meets the precondition, and ll and nlines grew by at most n; on 0 and on 2
 *   sc->size is unchanged.
 * -DB05_RUN_BELOW_2E32 (row scan_chunk-old-ll32-run-below-2e32, on a copy of src/v2 with the size_t line counter of
 * version 1.2.0): only states in which B05_LONG_RUN(ll0, n) of b05_scan_stubs.h is false, that is, at most 2^32 - 1
 * bytes after the last line feed at the end of this chunk; the contract stub of scan_chunk in s2_logscan_harness.c sets
 * its ghost by the same macro. Row neg-scan_chunk-old-ll32-run-bound-2e32 sets the bound one higher
 * (-DB05_RUN_LIMIT=4294967296ull). These assumptions exist only under these defines and narrow no other row. */
#include "b05_modular.h"
#include "b05_io_stubs.h"
extern int __CPROVER_errno;                 /* CBMC's errno (the library's __errno_location returns its address) */
#include "store2.c"
#include "receipt2.c"
#include "b05_libcrypto_stubs.c"
#include "b05_scan_stubs.h"

void harness(void) {
    struct scan *sc = (struct scan *)fresh(sizeof *sc);
    struct chunk_st *cs = (struct chunk_st *)fresh(sizeof *cs);
    char *line = (char *)fresh(MAX_RLINE);
    size_t n = nondet_size_t();
    __CPROVER_assume(n >= 1 && n <= 65536);
    char *buf = (char *)fresh(n);
    __CPROVER_assume(cs->over == 0 || cs->over == 1);
    __CPROVER_assume(cs->over != 0 || cs->ll <= MAX_RLINE - 1);
    __CPROVER_assume(cs->ll <= B05_MAX_FILE && sc->nlines <= B05_MAX_FILE);
    __CPROVER_assume(cs->prevseq <= INT_MAX53 && sc->lastlen <= MAX_RLINE - 1);
    /* ll0 and the sums below are 64-bit in every machine model, so the arithmetic of the proof cannot overflow (ll0 <=
     * 2^40, n <= 65536); only the program's own arithmetic on cs->ll is checked for overflow */
    uint64_t ll0 = cs->ll; uint64_t nl0 = sc->nlines; uint64_t sz0 = sc->size;
#if defined(B05_RUN_BELOW_2E32)
    __CPROVER_assume(!B05_LONG_RUN(ll0, n));   /* the negation of the condition of the ghost of log_scan */
#elif defined(B05_RUN_LIMIT)
    __CPROVER_assume(ll0 + (uint64_t)n <= (uint64_t)B05_RUN_LIMIT);
#endif
    int rc = scan_chunk(sc, cs, line, buf, n);
    __CPROVER_assert(rc == 0 || rc == 2, "S2-A scan_chunk returns 0 or 2");
    if (rc == 0) {
        __CPROVER_assert((cs->over == 0 || cs->over == 1) && (cs->over != 0 || cs->ll <= MAX_RLINE - 1),
                         "S2-A over in {0,1}; without over the open line fits MAX_RLINE - 1");
        __CPROVER_assert((uint64_t)cs->ll <= ll0 + (uint64_t)n && sc->nlines <= nl0 + (uint64_t)n, "S2-A ll and nlines grow by at most n");
        __CPROVER_assert(cs->prevseq <= INT_MAX53 && sc->lastlen <= MAX_RLINE - 1, "S2-A prevseq and lastlen keep their bounds");
        B05_REACHED("chunk ok");
    } else B05_REACHED("chunk refused");
    __CPROVER_assert(sc->size == sz0, "S2-A scan_chunk keeps sc->size");     /* assumed by b05_scan_chunk_stub */
    B05_REACHED("end");
}
