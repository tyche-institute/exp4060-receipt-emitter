/* s2_logscan_harness.c -- S-2 proof B: log_scan() of store2.c (S-2, lab revision 15) on ANY file the stubs of b05_io_stubs.h
 * can produce (any length up to 2^40 bytes, any bytes, any read sizes, read errors and EINTR), with scan_chunk() replaced
 * by the contract stub below (proved by proof A) and receipt_parse() by its contract stub (P-R6). The read loop is
 * replaced by its invariant (inv/log_scan.json, DFCC); no file length is unwound.
 *   memory: no read or write outside the buffers, *sc and the locals; no overflow;
 *   result: 0, 2 or 5; on 0 the last line and the torn tail fit their bounds (the property of row log_scan, P-S6). */
#include "b05_modular.h"
#include "b05_io_stubs.h"
extern int __CPROVER_errno;                 /* CBMC's errno (the library's __errno_location returns its address) */
#include "store2.c"
#include "receipt2.c"
#include "b05_libcrypto_stubs.c"
#include "b05_scan_stubs.h"

/* scan_chunk(): what proof A proves. On 2 log_scan returns 2 at once; on 0 the state meets the bounds below. Every
 * output is made unconstrained first, so the stub assumes no more than proof A shows. */
int b05_scan_chunk_stub(struct scan *sc, struct chunk_st *cs, char *line, const char *buf, size_t n) {
    __CPROVER_assert(n >= 1 && n <= 65536, "stub scan_chunk: precondition 1 <= n <= 65536");
    __CPROVER_assert(__CPROVER_r_ok(buf, n), "stub scan_chunk: precondition buf[0..n) readable");
    __CPROVER_assert(__CPROVER_w_ok(line, MAX_RLINE - 1), "stub scan_chunk: precondition line[0..MAX_RLINE-1) writable");
    __CPROVER_assert(__CPROVER_w_ok(sc, sizeof *sc) && __CPROVER_w_ok(cs, sizeof *cs), "stub scan_chunk: precondition outputs writable");
    __CPROVER_assert((cs->over == 0 || cs->over == 1) && (cs->over != 0 || cs->ll <= MAX_RLINE - 1),
                     "stub scan_chunk: precondition over in {0,1}, open line fits");
    __CPROVER_assert(cs->ll <= B05_MAX_FILE && sc->nlines <= B05_MAX_FILE, "stub scan_chunk: precondition ll, nlines <= 2^40");
    __CPROVER_assert(cs->prevseq <= INT_MAX53 && sc->lastlen <= MAX_RLINE - 1, "stub scan_chunk: precondition prevseq, lastlen bounds");
    size_t ll0 = cs->ll; uint64_t nl0 = sc->nlines;
    struct scan xs; struct chunk_st xc; char xl[MAX_RLINE - 1];      /* unconstrained */
    *sc = xs; *cs = xc; memcpy(line, xl, MAX_RLINE - 1);
    if (nondet_int()) return 2;
    __CPROVER_assume((cs->over == 0 || cs->over == 1) && (cs->over != 0 || cs->ll <= MAX_RLINE - 1));
    __CPROVER_assume(cs->ll <= ll0 + n && sc->nlines <= nl0 + n);
    __CPROVER_assume(cs->prevseq <= INT_MAX53 && sc->lastlen <= MAX_RLINE - 1);
    return 0;
}

void harness(void) {
    b05_read_total = 0;
    struct scan *sc = (struct scan *)fresh(sizeof *sc);
    int rc = log_scan("receipts.log", sc);
    __CPROVER_assert(rc == 0 || rc == 2 || rc == 5, "P-S6 log_scan returns 0, 2 or 5");
    if (rc == 0) {
        __CPROVER_assert(sc->lastlen <= MAX_RLINE - 1 && sc->cut <= MAX_RLINE - 1, "P-S6 the last line and the torn tail fit MAX_RLINE - 1");
        B05_REACHED("scan ok");
    }
    if (rc == 5) B05_REACHED("scan 5");
    B05_REACHED("end");
}
