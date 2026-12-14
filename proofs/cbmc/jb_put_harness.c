/* jb_put_harness.c -- P-J1 (the writer): jb_put() of receipt2.c, the ONLY function that writes into struct jb.
 * receipt2.c is included because jb_put is static. From ANY state with n < 1400 and ANY err. 2 runs:
 *   (no define)  ANY length l <= 1500 from a source of exactly l bytes (a first run with l < 2^32 ran the SAT
 *                solver out of memory on 06.12.2026);
 *   -DHUGE       ANY length 1400 <= l <= PTRDIFF_MAX (the largest object C allows): refused, nothing read or written.
 *   memory: nothing is written outside b[0..1400) and nothing is read outside the source;
 *   n < 1400 afterwards; an error state is sticky and writes nothing;
 *   without an earlier error: n0 + l < 1400 ==> n = n0 + l, err = 0, and the copy writes b[n0 .. n0+l) only
 *                             (b05_memcpy_stub.h: memcpy itself is the C library's);
 *                             n0 + l >= 1400 ==> err = 1, n = n0 (nothing written). */
#include "b05_cbmc.h"
#include "b05_memcpy_stub.h"
#include "receipt2.c"

void harness(void) {
    struct jb *j = (struct jb *)fresh(sizeof *j);
    __CPROVER_assume(j->n < sizeof j->b);
    size_t n0 = j->n; int err0 = j->err;
    size_t l = nondet_size_t();
#ifdef HUGE
    __CPROVER_assume(l >= sizeof j->b && l <= (size_t)PTRDIFF_MAX);
    char *src = (char *)fresh(1);                     /* never read: the length alone decides */
#else
    __CPROVER_assume(l <= 1500);
    char *src = (char *)fresh(l);
#endif
    jb_put(j, src, l);
    __CPROVER_assert(j->n < sizeof j->b, "P-J1 jb_put: n stays below 1400");
    if (err0) __CPROVER_assert(j->err && j->n == n0, "P-J1 jb_put: an error is sticky and writes nothing");
    else if (n0 + l < sizeof j->b) {
        __CPROVER_assert(j->n == n0 + l && j->err == 0, "P-J1 jb_put: appends exactly l bytes (the copy range is checked by the memcpy contract)");
#ifndef HUGE
        B05_REACHED("jb_put appended");               /* -DHUGE: l >= 1400, so nothing is appended (the run checks the refusal) */
#endif
    } else {
        __CPROVER_assert(j->err == 1 && j->n == n0, "P-J1 jb_put: an overflow sets err and writes nothing");
        B05_REACHED("jb_put refused");
    }
}
